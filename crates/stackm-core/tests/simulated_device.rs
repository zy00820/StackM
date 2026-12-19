//! 用内存模拟手环做端到端测试：会话配置、AuthKey 认证、设备信息、rpk 安装、日志导出。

use std::io::{Cursor, Write};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use md5::{Digest as _, Md5};
use pb::xiaomi::protocol::{
    self as proto, account, app_installer, auth, companion_device, mass, report_data, system,
    thirdparty_app, wear_packet, Account, CompanionDevice, DeviceInfo, DeviceStatus, Mass,
    PrepareResponse, System, ThirdpartyApp, WearPacket,
};
use prost::Message;
use stackm_core::crypto;
use stackm_core::frame::{
    Channel, DataPacket, Frame, FrameKind, L1Cmd, OpCode, SessionConfig, StreamDecoder,
};
use stackm_core::install::{build_mass_payload, install_rpk};
use stackm_core::mock::{mock_pair, MockDevice};
use stackm_core::report::export_device_logs;
use stackm_core::session::{Session, SessionOptions};
use tokio::sync::Mutex;

const AUTHKEY: [u8; 16] = [0x42; 16];
const WATCH_NONCE: [u8; 16] = [0x77; 16];
const LOG_FILE_NAME: &str = "device_log.bin";
const LOG_FILE_DATA: &[u8] = b"StackM simulated device log: boot ok; auth ok; install ok.";

#[derive(Default)]
struct SimState {
    companion: Option<CompanionDevice>,
    install_package: Option<String>,
    install_bytes: Option<Vec<u8>>,
    encrypted_pb_requests: u32,
    plain_pb_requests: u32,
    logs_sent: bool,
}

struct SimDevice {
    state: Arc<Mutex<SimState>>,
    decoder: StreamDecoder,
    device_seq: u8,
    keys: Option<crypto::SessionKeys>,
    phone_nonce: Option<[u8; 16]>,
    encrypted: bool,
    authkey: [u8; 16],
    install_total: Option<u16>,
    install_fragments: Vec<(u16, Vec<u8>)>,
}

impl SimDevice {
    fn new(state: Arc<Mutex<SimState>>, authkey: [u8; 16]) -> Self {
        Self {
            state,
            decoder: StreamDecoder::new(),
            device_seq: 0,
            keys: None,
            phone_nonce: None,
            encrypted: false,
            authkey,
            install_total: None,
            install_fragments: Vec::new(),
        }
    }

    fn next_seq(&mut self) -> u8 {
        let seq = self.device_seq;
        self.device_seq = self.device_seq.wrapping_add(1);
        seq
    }

    async fn send_frame(&mut self, device: &MockDevice, frame: Frame) {
        let bytes = frame.encode().expect("encode frame");
        // 故意切成很小的块，顺带验证主机端的流式解包。
        for chunk in bytes.chunks(23) {
            device.send(chunk.to_vec());
        }
    }

    async fn send_ack(&mut self, device: &MockDevice, seq: u8) {
        device.send(Frame::ack(seq).encode().unwrap());
    }

    async fn send_data_pb(&mut self, device: &MockDevice, packet: WearPacket) {
        let encoded = packet.encode_to_vec();
        let (opcode, body) = if self.encrypted {
            let keys = self.keys.as_ref().expect("keys");
            // 手环 -> 手机使用 host 的 rx_key
            (
                OpCode::Encrypted,
                crypto::aes128_ctr_crypt(&keys.rx_key, &keys.rx_key, &encoded),
            )
        } else {
            (OpCode::Plain, encoded)
        };
        let data = DataPacket::new(Channel::PB, opcode, body);
        let seq = self.next_seq();
        let frame = Frame::data(seq, &data);
        self.send_frame(device, frame).await;
    }

    async fn send_data_raw(&mut self, device: &MockDevice, packet: DataPacket) {
        let seq = self.next_seq();
        let frame = Frame::data(seq, &packet);
        self.send_frame(device, frame).await;
    }

    async fn handle_frame(&mut self, device: &MockDevice, frame: Frame) -> Result<()> {
        match frame.kind {
            FrameKind::Ack | FrameKind::Nak => Ok(()),
            FrameKind::Cmd => {
                let cfg = SessionConfig::decode_payload(&frame.payload)?;
                if cfg.cmd == L1Cmd::StartReq {
                    let mut values = std::collections::BTreeMap::new();
                    values.insert(1u8, vec![2, 1, 9]);
                    values.insert(2u8, (0xfc00u16).to_le_bytes().to_vec());
                    values.insert(3u8, (8u16).to_le_bytes().to_vec());
                    values.insert(4u8, (4000u16).to_le_bytes().to_vec());
                    let resp = SessionConfig {
                        cmd: L1Cmd::StartRsp,
                        values,
                    };
                    let seq = self.next_seq();
                    self.send_frame(device, Frame::cmd(seq, &resp)).await;
                }
                Ok(())
            }
            FrameKind::Data => {
                let data = DataPacket::decode(&frame.payload)?;
                self.send_ack(device, frame.seq).await;

                let plain = match data.opcode {
                    OpCode::Plain => data.payload,
                    OpCode::Encrypted => {
                        let keys = self.keys.as_ref().expect("encrypted before auth");
                        // 手机 -> 手环使用 host 的 tx_key
                        crypto::aes128_ctr_crypt(&keys.tx_key, &keys.tx_key, &data.payload)
                    }
                };

                if data.channel == Channel::PB {
                    let packet = WearPacket::decode(plain.as_slice())?;
                    self.handle_pb(device, packet, data.opcode == OpCode::Encrypted)
                        .await?;
                } else if data.channel == Channel::MASS {
                    self.handle_install_part(device, &plain).await?;
                }
                Ok(())
            }
        }
    }

    async fn handle_pb(
        &mut self,
        device: &MockDevice,
        packet: WearPacket,
        was_encrypted: bool,
    ) -> Result<()> {
        {
            let mut state = self.state.lock().await;
            if was_encrypted {
                state.encrypted_pb_requests += 1;
            } else {
                state.plain_pb_requests += 1;
            }
        }

        if let Some(account::Payload::AuthAppVerify(verify)) = account_payload(&packet) {
            let mut pn = [0u8; 16];
            if verify.app_random.len() != 16 {
                return Ok(());
            }
            pn.copy_from_slice(&verify.app_random);
            self.phone_nonce = Some(pn);
            let keys = crypto::derive_session_keys(&self.authkey, &pn, &WATCH_NONCE);
            let sign = crypto::device_hmac(&keys.rx_key, &WATCH_NONCE, &pn).to_vec();
            self.keys = Some(keys);
            let resp = WearPacket {
                r#type: wear_packet::Type::Account as i32,
                id: account::AccountId::AuthVerify as u32,
                payload: Some(wear_packet::Payload::Account(Account {
                    payload: Some(account::Payload::AuthDeviceVerify(auth::DeviceVerify {
                        device_random: WATCH_NONCE.to_vec(),
                        device_sign: sign,
                    })),
                })),
            };
            self.send_data_pb(device, resp).await;
            return Ok(());
        }

        if let Some(account::Payload::AuthAppConfirm(confirm)) = account_payload(&packet) {
            let pn = self.phone_nonce.expect("phone nonce");
            let keys = self.keys.as_ref().expect("keys").clone();
            let expect_sign = crypto::phone_hmac(&keys.tx_key, &pn, &WATCH_NONCE);
            assert_eq!(confirm.app_sign.as_slice(), expect_sign.as_slice());
            let nonce = crypto::auth_ccm_nonce(&keys.tx_nonce);
            let companion_plain = crypto::aes128_ccm_decrypt(
                &keys.tx_key,
                &nonce,
                &[],
                &confirm.encrypt_companion_device,
            )
            .expect("decrypt companion device");
            let companion = CompanionDevice::decode(companion_plain.as_slice())?;
            self.state.lock().await.companion = Some(companion);
            let resp = WearPacket {
                r#type: wear_packet::Type::Account as i32,
                id: account::AccountId::AuthConfirm as u32,
                payload: Some(wear_packet::Payload::Account(Account {
                    payload: Some(account::Payload::AuthDeviceConfirm(auth::DeviceConfirm {
                        confirm_result: true,
                        device_capability: Some(0xffff_ffff),
                        device_capability_2: None,
                    })),
                })),
            };
            // 认证确认仍为明文，随后再切换到加密通道。
            self.send_data_pb(device, resp).await;
            self.encrypted = true;
            return Ok(());
        }

        // 无 payload 的 System 读请求（如 GET_DEVICE_INFO / GET_DEVICE_STATUS）
        if packet.payload.is_none() && packet.r#type == wear_packet::Type::System as i32 {
            let resp = match packet.id {
                id if id == system::SystemId::GetDeviceInfo as u32 => {
                    Some(system::Payload::DeviceInfo(DeviceInfo {
                        serial_number: "SIM-0001".into(),
                        firmware_version: "2.1.9".into(),
                        imei: String::new(),
                        model: "StackM Sim Band".into(),
                        product_device: "sim".into(),
                    }))
                }
                id if id == system::SystemId::GetDeviceStatus as u32 => {
                    Some(system::Payload::DeviceStatus(DeviceStatus {
                        battery: proto::device_status::Battery {
                            capacity: 87,
                            charge_status: Some(2),
                            charge_info: None,
                        },
                    }))
                }
                _ => None,
            };
            if let Some(payload) = resp {
                let resp = WearPacket {
                    r#type: wear_packet::Type::System as i32,
                    id: packet.id,
                    payload: Some(wear_packet::Payload::System(System {
                        payload: Some(payload),
                    })),
                };
                self.send_data_pb(device, resp).await;
            }
            return Ok(());
        }

        match packet.payload {
            Some(wear_packet::Payload::System(system)) => match system.payload {
                Some(system::Payload::ReportData(_)) => {
                    let result = WearPacket {
                        r#type: wear_packet::Type::System as i32,
                        id: system::SystemId::ReportDataResult as u32,
                        payload: Some(wear_packet::Payload::System(System {
                            payload: Some(system::Payload::ReportDataResult(
                                report_data::Result {
                                    r#type: report_data::Type::DeviceLog as i32,
                                    status: report_data::Status::Success as i32,
                                },
                            )),
                        })),
                    };
                    self.send_data_pb(device, result).await;
                    self.send_simulated_log(device).await;
                }
                _ => {
                    let resp = match packet.id {
                        id if id == system::SystemId::GetDeviceInfo as u32 => {
                            Some(system::Payload::DeviceInfo(DeviceInfo {
                                serial_number: "SIM-0001".into(),
                                firmware_version: "2.1.9".into(),
                                imei: String::new(),
                                model: "StackM Sim Band".into(),
                                product_device: "sim".into(),
                            }))
                        }
                        id if id == system::SystemId::GetDeviceStatus as u32 => {
                            Some(system::Payload::DeviceStatus(DeviceStatus {
                                battery: proto::device_status::Battery {
                                    capacity: 87,
                                    charge_status: Some(2),
                                    charge_info: None,
                                },
                            }))
                        }
                        _ => None,
                    };
                    if let Some(payload) = resp {
                        let resp = WearPacket {
                            r#type: wear_packet::Type::System as i32,
                            id: packet.id,
                            payload: Some(wear_packet::Payload::System(System {
                                payload: Some(payload),
                            })),
                        };
                        self.send_data_pb(device, resp).await;
                    }
                }
            },
            Some(wear_packet::Payload::ThirdpartyApp(app)) => {
                if let Some(thirdparty_app::Payload::InstallRequest(req)) = app.payload {
                    self.state.lock().await.install_package = Some(req.package_name.clone());
                    let resp = WearPacket {
                        r#type: wear_packet::Type::ThirdpartyApp as i32,
                        id: thirdparty_app::ThirdpartyAppId::PrepareInstallApp as u32,
                        payload: Some(wear_packet::Payload::ThirdpartyApp(ThirdpartyApp {
                            payload: Some(thirdparty_app::Payload::InstallResponse(
                                app_installer::Response {
                                    prepare_status: proto::PrepareStatus::Ready as i32,
                                    expected_slice_length: Some(128),
                                },
                            )),
                        })),
                    };
                    self.send_data_pb(device, resp).await;
                }
            }
            Some(wear_packet::Payload::Mass(mass_msg)) => {
                if let Some(mass::Payload::PrepareRequest(req)) = mass_msg.payload {
                    let resp = WearPacket {
                        r#type: wear_packet::Type::Mass as i32,
                        id: mass::MassId::Prepare as u32,
                        payload: Some(wear_packet::Payload::Mass(Mass {
                            payload: Some(mass::Payload::PrepareResponse(PrepareResponse {
                                data_id: req.data_id,
                                prepare_status: proto::PrepareStatus::Ready as i32,
                                select_compress_mode: None,
                                remained_data_length: None,
                                expected_slice_length: Some(128),
                            })),
                        })),
                    };
                    self.send_data_pb(device, resp).await;
                }
            }
            _ => {}
        }
        Ok(())
    }

    async fn handle_install_part(&mut self, device: &MockDevice, payload: &[u8]) -> Result<()> {
        if payload.len() < 4 {
            return Ok(());
        }
        let total = u16::from_le_bytes([payload[0], payload[1]]);
        let current = u16::from_le_bytes([payload[2], payload[3]]);
        self.install_total = Some(total);
        self.install_fragments
            .push((current, payload[4..].to_vec()));
        if self.install_fragments.len() != total as usize {
            return Ok(());
        }

        self.install_fragments.sort_by_key(|(current, _)| *current);
        let mut mass_payload = Vec::new();
        for (_, fragment) in &self.install_fragments {
            mass_payload.extend_from_slice(fragment);
        }
        // 校验 MASS 内层格式
        assert_eq!(mass_payload[0], 0);
        assert_eq!(mass_payload[1], 64);
        let file_len = u32::from_le_bytes(mass_payload[18..22].try_into().unwrap()) as usize;
        let file_data = mass_payload[22..22 + file_len].to_vec();
        assert_eq!(
            &mass_payload[2..18],
            Md5::digest(&file_data).as_slice(),
            "MASS md5 mismatch"
        );
        let declared_crc =
            u32::from_le_bytes(mass_payload[22 + file_len..].try_into().unwrap());
        let computed =
            crc::Crc::<u32>::new(&crc::CRC_32_ISO_HDLC).checksum(&mass_payload[..22 + file_len]);
        assert_eq!(declared_crc, computed, "MASS crc mismatch");

        let package = {
            let mut state = self.state.lock().await;
            state.install_bytes = Some(file_data);
            state.install_package.clone().unwrap_or_default()
        };
        let result = WearPacket {
            r#type: wear_packet::Type::ThirdpartyApp as i32,
            id: thirdparty_app::ThirdpartyAppId::ReportInstallResult as u32,
            payload: Some(wear_packet::Payload::ThirdpartyApp(ThirdpartyApp {
                payload: Some(thirdparty_app::Payload::InstallResult(
                    app_installer::Result {
                        code: app_installer::result::Code::InstallSuccess as i32,
                        payload: Some(app_installer::result::Payload::PackageName(package)),
                    },
                )),
            })),
        };
        self.send_data_pb(device, result).await;
        Ok(())
    }

    async fn send_simulated_log(&mut self, device: &MockDevice) {
        let chunks: Vec<&[u8]> = LOG_FILE_DATA.chunks(20).collect();
        let total = chunks.len() as u16;
        let header_meta = [0x01u8, 0x02, 0x03, 0x04, 0x05];
        let mut header = Vec::new();
        header.push(LOG_FILE_NAME.len() as u8);
        header.extend_from_slice(LOG_FILE_NAME.as_bytes());
        header.extend_from_slice(&header_meta);
        let mut all = header.clone();
        for part in &chunks {
            all.extend_from_slice(part);
        }
        let crc = crc::Crc::<u32>::new(&crc::CRC_32_ISO_HDLC).checksum(&all);

        for (i, part) in chunks.iter().enumerate() {
            let current = (i + 1) as u16;
            let mut payload = Vec::new();
            payload.push(0u8);
            payload.push(0u8);
            payload.extend_from_slice(&total.to_le_bytes());
            payload.extend_from_slice(&current.to_le_bytes());
            if i == 0 {
                payload.push(LOG_FILE_NAME.len() as u8);
                payload.extend_from_slice(LOG_FILE_NAME.as_bytes());
                payload.extend_from_slice(&header_meta);
            }
            payload.extend_from_slice(part);
            if current == total {
                payload.extend_from_slice(&crc.to_le_bytes());
            }
            self.send_data_raw(
                device,
                DataPacket::new(Channel::MASS, OpCode::Plain, payload),
            )
            .await;
        }
        self.state.lock().await.logs_sent = true;
    }
}

fn account_payload(packet: &WearPacket) -> Option<&account::Payload> {
    match &packet.payload {
        Some(wear_packet::Payload::Account(account)) => account.payload.as_ref(),
        _ => None,
    }
}

async fn run_sim_device(mut device: MockDevice, mut sim: SimDevice) {
    while let Some(chunk) = device.recv().await {
        sim.decoder.push(&chunk);
        while let Some(item) = sim.decoder.next_frame() {
            match item {
                Ok(frame) => {
                    if let Err(err) = sim.handle_frame(&device, frame).await {
                        eprintln!("sim device error: {err:#}");
                    }
                }
                Err(err) => eprintln!("sim decode error: {err}"),
            }
        }
    }
}

fn build_test_rpk() -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut cursor);
        let options: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default();
        writer.start_file("manifest.json", options).unwrap();
        writer
            .write_all(
                br#"{"package":"com.example.stackm.demo","name":"StackM Demo","versionName":"1.0.0","versionCode":3}"#,
            )
            .unwrap();
        writer.start_file("app.js", options).unwrap();
        writer.write_all(b"export default {};").unwrap();
        writer.finish().unwrap();
    }
    cursor.into_inner()
}

#[tokio::test]
async fn end_to_end_auth_info_install_and_logs() {
    let state = Arc::new(Mutex::new(SimState::default()));
    let (transport, device) = mock_pair(244);
    let sim = SimDevice::new(state.clone(), AUTHKEY);
    let device_task = tokio::spawn(run_sim_device(device, sim));

    let options = SessionOptions {
        device_name: "StackM-Sim".to_string(),
        ..Default::default()
    };
    let session = Session::start(transport, &AUTHKEY, options)
        .await
        .expect("session start + auth");
    assert!(session.is_encrypted().await);

    let peer = session.peer_config().await.expect("peer config");
    assert_eq!(peer.version(), Some((2, 1, 9)));
    assert_eq!(peer.mps(), Some(0xfc00));
    assert_eq!(peer.tx_win(), Some(8));

    let info = session.get_device_info().await.expect("device info");
    assert_eq!(info.model, "StackM Sim Band");
    assert_eq!(info.firmware_version, "2.1.9");

    let status = session.get_device_status().await.expect("device status");
    assert_eq!(status.battery.capacity, 87);

    let rpk_bytes = build_test_rpk();
    let rpk_path = std::env::temp_dir().join(format!("stackm-test-{}.rpk", std::process::id()));
    std::fs::write(&rpk_path, &rpk_bytes).unwrap();
    let mut last_progress = None;
    let outcome = install_rpk(&session, &rpk_path, |p| last_progress = Some(p))
        .await
        .expect("install rpk");
    let _ = std::fs::remove_file(&rpk_path);

    assert_eq!(outcome.package_name, "com.example.stackm.demo");
    assert_eq!(outcome.version_code, 3);
    let expected_parts = build_mass_payload(&rpk_bytes, 64).unwrap().len().div_ceil(128 - 6);
    assert_eq!(outcome.parts as usize, expected_parts);
    let progress = last_progress.unwrap();
    assert_eq!(progress.current_part, expected_parts as u32);
    assert_eq!(progress.total_parts, expected_parts as u32);

    let log = export_device_logs(&session, Duration::from_secs(10), |_, _, _| {})
        .await
        .expect("export logs");
    assert_eq!(log.file_name, LOG_FILE_NAME);
    assert_eq!(log.data, LOG_FILE_DATA);

    session.shutdown().await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    {
        let st = state.lock().await;
        let companion = st.companion.as_ref().expect("companion device captured");
        assert_eq!(companion.device_name, "StackM-Sim");
        assert_eq!(
            companion.device_type,
            companion_device::DeviceType::Android as i32
        );
        assert_eq!(
            st.install_package.as_deref(),
            Some("com.example.stackm.demo")
        );
        assert_eq!(st.install_bytes.as_deref(), Some(rpk_bytes.as_slice()));
        assert!(st.encrypted_pb_requests > 0);
        assert_eq!(st.plain_pb_requests, 2);
        assert!(st.logs_sent);
    }

    drop(session);
    device_task.abort();
}

#[tokio::test]
async fn wrong_authkey_is_rejected() {
    let state = Arc::new(Mutex::new(SimState::default()));
    let (transport, device) = mock_pair(244);
    let sim = SimDevice::new(state, AUTHKEY);
    let device_task = tokio::spawn(run_sim_device(device, sim));

    let mut wrong = AUTHKEY;
    wrong[0] ^= 0xff;
    let err = Session::start(transport, &wrong, SessionOptions::default())
        .await
        .err()
        .expect("wrong authkey must fail");
    let msg = format!("{err:#}");
    assert!(msg.contains("HMAC"), "unexpected error: {msg}");

    device_task.abort();
}
