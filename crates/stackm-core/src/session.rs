//! 会话层：L1 会话配置、AuthKey 认证、V2 帧收发与 protobuf 事件总线。

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use pb::xiaomi::protocol::{
    self as proto, account, auth, companion_device, wear_packet, Account, CompanionDevice, WearPacket,
};
use prost::Message;
use tokio::sync::{broadcast, oneshot, Mutex, Notify, RwLock};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::crypto::{self, SessionKeys};
use crate::frame::{
    Channel, DataPacket, Frame, FrameKind, L1Cmd, OpCode, SessionConfig, StreamDecoder,
};

/// 传输抽象：BLE GATT 或经典蓝牙 SPP 都实现它。
#[async_trait]
pub trait Transport: Send + Sync + 'static {
    async fn write(&self, data: &[u8]) -> Result<()>;
    /// 读取下一段通知/串口数据；断开时返回 Err。
    async fn read(&self) -> Result<Vec<u8>>;
    /// 单次写入允许的最大字节数（BLE 常见 244，SPP 常见 666）。
    fn max_write_len(&self) -> usize;
    fn description(&self) -> String {
        "transport".to_string()
    }
}

#[derive(Debug, Clone)]
pub struct SessionOptions {
    /// 握手时上报的伴侣设备类型。装快应用建议 Android（可解锁完整 capability）。
    pub device_type: companion_device::DeviceType,
    pub device_name: String,
    pub app_capability: Option<u32>,
    pub config_timeout: Duration,
    pub request_timeout: Duration,
    pub ack_timeout: Duration,
    pub max_retries: u8,
}

impl Default for SessionOptions {
    fn default() -> Self {
        Self {
            device_type: companion_device::DeviceType::Android,
            device_name: "StackM".to_string(),
            app_capability: Some(0xffff_ffff),
            config_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(20),
            ack_timeout: Duration::from_secs(6),
            max_retries: 2,
        }
    }
}

/// 解析命令行传入的伴侣设备类型（`android` / `ios`）。
pub fn parse_device_type(input: &str) -> Result<companion_device::DeviceType> {
    match input.trim().to_ascii_lowercase().as_str() {
        "android" => Ok(companion_device::DeviceType::Android),
        "ios" | "iphone" => Ok(companion_device::DeviceType::Ios),
        other => bail!("未知设备类型 `{other}`（可选 android / ios）"),
    }
}

struct AuthState {
    phone_nonce: Option<[u8; 16]>,
    keys: Option<SessionKeys>,
    encrypted: bool,
}

impl Default for AuthState {
    fn default() -> Self {
        Self {
            phone_nonce: None,
            keys: None,
            encrypted: false,
        }
    }
}

struct SessionInner {
    transport: Arc<dyn Transport>,
    options: SessionOptions,
    write_lock: Mutex<()>,
    seq: AtomicU8,
    auth: RwLock<AuthState>,
    decoder: Mutex<StreamDecoder>,
    pb_bus: broadcast::Sender<WearPacket>,
    raw_bus: broadcast::Sender<(Channel, Vec<u8>)>,
    ack_watermark: Mutex<Option<u8>>,
    ack_notify: Notify,
    config_waiter: Mutex<Option<oneshot::Sender<Result<SessionConfig>>>>,
    peer_config: Mutex<Option<SessionConfig>>,
}

impl SessionInner {
    async fn write_bytes(&self, bytes: &[u8]) -> Result<()> {
        let _guard = self.write_lock.lock().await;
        let max_len = self.transport.max_write_len().max(1);
        for chunk in bytes.chunks(max_len) {
            self.transport.write(chunk).await?;
        }
        Ok(())
    }

    async fn write_frame(&self, frame: &Frame) -> Result<()> {
        let bytes = frame.encode()?;
        self.write_bytes(&bytes).await
    }

    fn next_seq(&self) -> u8 {
        self.seq.fetch_add(1, Ordering::SeqCst)
    }

    async fn is_encrypted(&self) -> bool {
        self.auth.read().await.encrypted
    }

    /// 发送一个 Data 帧（不等待 ACK）。ACK 由 `ack_watermark` 累积跟踪。
    async fn send_data_packet(&self, packet: &DataPacket) -> Result<u8> {
        let seq = self.next_seq();
        let frame = Frame::data(seq, packet);
        let bytes = frame.encode()?;
        self.write_bytes(&bytes).await?;
        Ok(seq)
    }

    /// 等待累积 ACK 水位覆盖 `target`。
    async fn wait_ack_watermark(&self, target: u8, timeout_duration: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout_duration;
        loop {
            if let Some(current) = *self.ack_watermark.lock().await {
                let diff = target.wrapping_sub(current);
                // current == target 或 current 在 target 之后（窗口内回绕）
                if diff == 0 || diff >= 128 {
                    return true;
                }
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let notified = self.ack_notify.notified();
            // 创建 notified 后再检查一次，避免错过唤醒。
            if let Some(current) = *self.ack_watermark.lock().await {
                let diff = target.wrapping_sub(current);
                if diff == 0 || diff >= 128 {
                    return true;
                }
            }
            if timeout(remaining, notified).await.is_err() {
                return false;
            }
        }
    }

    async fn send_pb_packet(&self, packet: &WearPacket) -> Result<()> {
        let encoded = packet.encode_to_vec();
        let (opcode, body) = if self.is_encrypted().await {
            let guard = self.auth.read().await;
            let keys = guard
                .keys
                .as_ref()
                .ok_or_else(|| anyhow!("会话已加密但缺少密钥"))?;
            (OpCode::Encrypted, crypto::session_encrypt(keys, &encoded))
        } else {
            (OpCode::Plain, encoded)
        };
        let data = DataPacket::new(Channel::PB, opcode, body);
        // PB 命令不逐帧等 ACK，避免设备对部分命令不回 ACK 时卡死；结果由上层超时保护。
        self.send_data_packet(&data).await?;
        Ok(())
    }

    async fn handle_frame(&self, frame: Frame) -> Result<()> {
        match frame.kind {
            FrameKind::Ack => {
                let mut watermark = self.ack_watermark.lock().await;
                let advance = match *watermark {
                    None => true,
                    Some(current) => {
                        let diff = frame.seq.wrapping_sub(current);
                        diff > 0 && diff < 128
                    }
                };
                if advance {
                    *watermark = Some(frame.seq);
                    drop(watermark);
                    self.ack_notify.notify_waiters();
                }
            }
            FrameKind::Cmd => {
                let cfg = SessionConfig::decode_payload(&frame.payload)?;
                if cfg.cmd == L1Cmd::StartRsp {
                    let waiter = self.config_waiter.lock().await.take();
                    if let Some(tx) = waiter {
                        let _ = tx.send(Ok(cfg));
                    }
                } else {
                    log::debug!("收到 L1 命令 {:?}", cfg.cmd);
                }
            }
            FrameKind::Data => {
                let data = DataPacket::decode(&frame.payload)?;
                // 对收到的每个 Data 帧回 ACK。
                let ack = Frame::ack(frame.seq);
                if let Err(err) = self.write_frame(&ack).await {
                    log::warn!("回 ACK(seq={}) 失败: {err:#}", frame.seq);
                }

                let plain = match data.opcode {
                    OpCode::Plain => data.payload,
                    OpCode::Encrypted => {
                        let guard = self.auth.read().await;
                        let keys = guard
                            .keys
                            .as_ref()
                            .ok_or_else(|| anyhow!("收到加密数据帧，但会话尚未完成认证"))?;
                        crypto::session_decrypt(keys, &data.payload)
                    }
                };

                if data.channel == Channel::PB {
                    match WearPacket::decode(plain.as_slice()) {
                        Ok(packet) => {
                            let _ = self.pb_bus.send(packet);
                        }
                        Err(err) => log::warn!("解析 WearPacket 失败: {err}"),
                    }
                } else {
                    let _ = self.raw_bus.send((data.channel, plain));
                }
            }
            FrameKind::Nak => {
                log::warn!("设备返回 NAK（seq={}），可能序号错位", frame.seq);
            }
        }
        Ok(())
    }
}

async fn reader_loop(inner: Arc<SessionInner>) {
    loop {
        let chunk = match inner.transport.read().await {
            Ok(chunk) => chunk,
            Err(err) => {
                log::debug!("传输读取结束: {err:#}");
                break;
            }
        };
        let frames = {
            let mut decoder = inner.decoder.lock().await;
            decoder.push(&chunk);
            let mut frames = Vec::new();
            while let Some(item) = decoder.next_frame() {
                match item {
                    Ok(frame) => frames.push(frame),
                    Err(err) => log::warn!("丢弃损坏帧: {err}"),
                }
            }
            frames
        };
        for frame in frames {
            if let Err(err) = inner.handle_frame(frame).await {
                log::warn!("处理帧失败: {err:#}");
            }
        }
    }
}

pub struct Session {
    inner: Arc<SessionInner>,
    reader: JoinHandle<()>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl Session {
    /// 建立会话并完成 AuthKey 认证。成功后所有 PB 命令自动使用加密通道。
    pub async fn start(
        transport: Arc<dyn Transport>,
        authkey: &[u8; 16],
        options: SessionOptions,
    ) -> Result<Self> {
        let (pb_bus, _) = broadcast::channel(1024);
        let (raw_bus, _) = broadcast::channel(4096);
        let inner = Arc::new(SessionInner {
            transport,
            options,
            write_lock: Mutex::new(()),
            seq: AtomicU8::new(0),
            auth: RwLock::new(AuthState::default()),
            decoder: Mutex::new(StreamDecoder::new()),
            pb_bus,
            raw_bus,
            ack_watermark: Mutex::new(None),
            ack_notify: Notify::new(),
            config_waiter: Mutex::new(None),
            peer_config: Mutex::new(None),
        });
        let reader = tokio::spawn(reader_loop(inner.clone()));
        let session = Self { inner, reader };
        if let Err(err) = session.handshake().await {
            session.reader.abort();
            return Err(err);
        }
        if let Err(err) = session.authenticate(authkey).await {
            session.reader.abort();
            return Err(err);
        }
        Ok(session)
    }

    async fn handshake(&self) -> Result<SessionConfig> {
        let (tx, mut rx) = oneshot::channel();
        *self.inner.config_waiter.lock().await = Some(tx);
        let cfg = SessionConfig::default_start_request();
        let frame = Frame::cmd(0, &cfg);
        let bytes = frame.encode()?;
        let attempts = self.inner.options.max_retries as u32 + 1;
        let mut last_error: Option<anyhow::Error> = None;

        for attempt in 0..attempts {
            if let Err(err) = self.inner.write_bytes(&bytes).await {
                last_error = Some(err);
                log::warn!("发送会话配置失败，重试（{}/{}）", attempt + 1, attempts);
                continue;
            }
            match timeout(self.inner.options.config_timeout, &mut rx).await {
                Ok(Ok(Ok(peer))) => {
                    *self.inner.peer_config.lock().await = Some(peer.clone());
                    return Ok(peer);
                }
                Ok(Ok(Err(err))) => return Err(err),
                Ok(Err(_)) => bail!("会话配置等待通道被关闭"),
                Err(_) => {
                    log::warn!("等待 L1StartRsp 超时，重发会话配置（{}/{}）", attempt + 1, attempts);
                }
            }
        }
        self.inner.config_waiter.lock().await.take();
        Err(last_error.unwrap_or_else(|| anyhow!("设备未响应 L1StartRsp")))
    }

    /// AuthKey 挑战-应答：AuthAppVerify -> AuthDeviceVerify -> AuthAppConfirm -> AuthDeviceConfirm。
    pub async fn authenticate(&self, authkey: &[u8; 16]) -> Result<()> {
        let phone_nonce: [u8; 16] = rand::random();
        {
            let mut state = self.inner.auth.write().await;
            state.phone_nonce = Some(phone_nonce);
            state.keys = None;
            state.encrypted = false;
        }

        let mut rx = self.subscribe_pb();
        let verify_pkt = WearPacket {
            r#type: wear_packet::Type::Account as i32,
            id: account::AccountId::AuthVerify as u32,
            payload: Some(wear_packet::Payload::Account(Account {
                payload: Some(account::Payload::AuthAppVerify(auth::AppVerify {
                    app_random: phone_nonce.to_vec(),
                    app_device_id: None,
                    check_dynamic_code: None,
                })),
            })),
        };
        self.send_pb(&verify_pkt).await?;

        let response = self
            .wait_pb(
                &mut rx,
                self.inner.options.request_timeout,
                " AuthDeviceVerify",
                |wp| match account_payload(wp) {
                    Some(account::Payload::AuthDeviceVerify(_)) => Ok(true),
                    Some(account::Payload::ErrorCode(code)) => {
                        bail!("设备拒绝认证，错误码 {code}")
                    }
                    _ => Ok(false),
                },
            )
            .await?;

        let device_verify = match account_payload(&response) {
            Some(account::Payload::AuthDeviceVerify(v)) => v.clone(),
            _ => unreachable!(),
        };
        if device_verify.device_random.len() != 16 || device_verify.device_sign.len() != 32 {
            bail!("AuthDeviceVerify 字段长度异常");
        }
        let mut watch_nonce = [0u8; 16];
        watch_nonce.copy_from_slice(&device_verify.device_random);

        let keys = crypto::derive_session_keys(authkey, &phone_nonce, &watch_nonce);
        let expected = crypto::device_hmac(&keys.rx_key, &watch_nonce, &phone_nonce);
        if expected.as_slice() != device_verify.device_sign.as_slice() {
            bail!("AuthKey 不匹配：设备 HMAC 校验失败");
        }

        let companion = CompanionDevice {
            device_type: self.inner.options.device_type as i32,
            system_version: None,
            device_name: self.inner.options.device_name.clone(),
            app_capability: self.inner.options.app_capability,
            region: None,
            server_prefix: None,
        };
        let nonce = crypto::auth_ccm_nonce(&keys.tx_nonce);
        let encrypted_device_info =
            crypto::aes128_ccm_encrypt(&keys.tx_key, &nonce, &[], &companion.encode_to_vec());
        let app_sign = crypto::phone_hmac(&keys.tx_key, &phone_nonce, &watch_nonce).to_vec();

        let confirm_pkt = WearPacket {
            r#type: wear_packet::Type::Account as i32,
            id: account::AccountId::AuthConfirm as u32,
            payload: Some(wear_packet::Payload::Account(Account {
                payload: Some(account::Payload::AuthAppConfirm(auth::AppConfirm {
                    app_sign,
                    encrypt_companion_device: encrypted_device_info,
                })),
            })),
        };
        self.send_pb(&confirm_pkt).await?;

        let confirm_resp = self
            .wait_pb(
                &mut rx,
                self.inner.options.request_timeout,
                " AuthDeviceConfirm",
                |wp| match account_payload(wp) {
                    Some(account::Payload::AuthDeviceConfirm(_)) => Ok(true),
                    Some(account::Payload::ErrorCode(code)) => {
                        bail!("设备拒绝认证确认，错误码 {code}")
                    }
                    _ => Ok(false),
                },
            )
            .await?;

        let confirmed = match account_payload(&confirm_resp) {
            Some(account::Payload::AuthDeviceConfirm(c)) => c.confirm_result,
            _ => false,
        };
        if !confirmed {
            bail!("设备拒绝了认证确认");
        }

        {
            let mut state = self.inner.auth.write().await;
            state.keys = Some(keys);
            state.encrypted = true;
        }
        log::info!("AuthKey 认证完成，会话已加密");
        Ok(())
    }

    pub(crate) async fn send_pb(&self, packet: &WearPacket) -> Result<()> {
        self.inner.send_pb_packet(packet).await
    }

    /// 发送 L2 数据帧（不等 ACK），返回分配的序号。
    pub(crate) async fn send_data_no_ack(&self, packet: &DataPacket) -> Result<u8> {
        self.inner.send_data_packet(packet).await
    }

    /// 等待累积 ACK 覆盖到 `target`；超时返回 false（调用方可决定重试或继续）。
    pub(crate) async fn wait_ack_watermark(&self, target: u8, timeout_duration: Duration) -> bool {
        self.inner.wait_ack_watermark(target, timeout_duration).await
    }

    pub fn subscribe_pb(&self) -> broadcast::Receiver<WearPacket> {
        self.inner.pb_bus.subscribe()
    }

    pub fn subscribe_raw(&self) -> broadcast::Receiver<(Channel, Vec<u8>)> {
        self.inner.raw_bus.subscribe()
    }

    pub(crate) async fn wait_pb<F>(
        &self,
        rx: &mut broadcast::Receiver<WearPacket>,
        timeout_duration: Duration,
        what: &str,
        mut predicate: F,
    ) -> Result<WearPacket>
    where
        F: FnMut(&WearPacket) -> Result<bool>,
    {
        let deadline = tokio::time::Instant::now() + timeout_duration;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                bail!("等待{what}超时");
            }
            match timeout(remaining, rx.recv()).await {
                Err(_) => bail!("等待{what}超时"),
                Ok(Err(broadcast::error::RecvError::Lagged(skipped))) => {
                    log::warn!("协议事件积压，跳过 {skipped} 条旧消息");
                }
                Ok(Err(broadcast::error::RecvError::Closed)) => bail!("协议事件通道已关闭"),
                Ok(Ok(packet)) => {
                    if predicate(&packet)? {
                        return Ok(packet);
                    }
                }
            }
        }
    }

    pub async fn get_device_info(&self) -> Result<proto::DeviceInfo> {
        let mut rx = self.subscribe_pb();
        let request = WearPacket {
            r#type: wear_packet::Type::System as i32,
            id: proto::system::SystemId::GetDeviceInfo as u32,
            payload: None,
        };
        self.send_pb(&request).await?;
        let response = self
            .wait_pb(
                &mut rx,
                self.inner.options.request_timeout,
                " DeviceInfo",
                |wp| match &wp.payload {
                    Some(wear_packet::Payload::System(system)) => match &system.payload {
                        Some(proto::system::Payload::DeviceInfo(_)) => Ok(true),
                        _ => Ok(false),
                    },
                    Some(wear_packet::Payload::ErrorCode(code)) => bail!("设备返回错误码 {code}"),
                    _ => Ok(false),
                },
            )
            .await?;
        match response.payload {
            Some(wear_packet::Payload::System(proto::System {
                payload: Some(proto::system::Payload::DeviceInfo(info)),
            })) => Ok(info),
            _ => bail!("DeviceInfo 响应格式异常"),
        }
    }

    pub async fn get_device_status(&self) -> Result<proto::DeviceStatus> {
        let mut rx = self.subscribe_pb();
        let request = WearPacket {
            r#type: wear_packet::Type::System as i32,
            id: proto::system::SystemId::GetDeviceStatus as u32,
            payload: None,
        };
        self.send_pb(&request).await?;
        let response = self
            .wait_pb(
                &mut rx,
                self.inner.options.request_timeout,
                " DeviceStatus",
                |wp| match &wp.payload {
                    Some(wear_packet::Payload::System(system)) => match &system.payload {
                        Some(proto::system::Payload::DeviceStatus(_)) => Ok(true),
                        _ => Ok(false),
                    },
                    Some(wear_packet::Payload::ErrorCode(code)) => bail!("设备返回错误码 {code}"),
                    _ => Ok(false),
                },
            )
            .await?;
        match response.payload {
            Some(wear_packet::Payload::System(proto::System {
                payload: Some(proto::system::Payload::DeviceStatus(status)),
            })) => Ok(status),
            _ => bail!("DeviceStatus 响应格式异常"),
        }
    }

    pub async fn peer_config(&self) -> Option<SessionConfig> {
        self.inner.peer_config.lock().await.clone()
    }

    pub async fn is_encrypted(&self) -> bool {
        self.inner.is_encrypted().await
    }

    /// 发送 L1StopReq 并结束会话（reader 任务由 Drop 清理）。
    pub async fn shutdown(&self) {
        let stop = SessionConfig {
            cmd: L1Cmd::StopReq,
            values: Default::default(),
        };
        if let Ok(bytes) = Frame::cmd(0, &stop).encode() {
            let _ = self.inner.write_bytes(&bytes).await;
        }
    }
}

fn account_payload(packet: &WearPacket) -> Option<&account::Payload> {
    match &packet.payload {
        Some(wear_packet::Payload::Account(account)) => account.payload.as_ref(),
        _ => None,
    }
}
