//! 快应用（.rpk）安装：PrepareInstallApp -> MASS Prepare -> MASS 分片 -> ReportInstallResult。

use std::path::Path;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use md5::{Digest as Md5Digest, Md5};
use pb::xiaomi::protocol::{
    self as proto, app_installer, mass, thirdparty_app, wear_packet, Mass, PrepareRequest,
    ThirdpartyApp, WearPacket,
};

use crate::frame::{Channel, DataPacket, OpCode};
use crate::rpk::load_rpk;
use crate::session::Session;

pub const MASS_DATA_TYPE_THIRDPARTY_APP: u32 = 64;
pub const FALLBACK_SLICE_LENGTH: usize = 4096;

/// 头部固定开销：channel(1) + opcode(1) + blocks_num(2) + current_part(2)。
const MASS_PART_OVERHEAD: usize = 6;

#[derive(Debug, Clone, Copy)]
pub struct InstallProgress {
    pub current_part: u32,
    pub total_parts: u32,
    pub transferred: usize,
    pub total_bytes: usize,
}

#[derive(Debug, Clone)]
pub struct InstallOutcome {
    pub package_name: String,
    pub version_code: u32,
    pub total_bytes: usize,
    pub parts: u32,
    pub app_name: Option<String>,
}

pub fn build_prepare_install_request(
    package_name: &str,
    version_code: u32,
    package_size: u32,
) -> WearPacket {
    WearPacket {
        r#type: wear_packet::Type::ThirdpartyApp as i32,
        id: thirdparty_app::ThirdpartyAppId::PrepareInstallApp as u32,
        payload: Some(wear_packet::Payload::ThirdpartyApp(ThirdpartyApp {
            payload: Some(thirdparty_app::Payload::InstallRequest(
                app_installer::Request {
                    package_name: package_name.to_string(),
                    version_code,
                    package_size,
                },
            )),
        })),
    }
}

pub fn build_mass_prepare_request(data_type: u32, md5: &[u8], length: u32) -> WearPacket {
    WearPacket {
        r#type: wear_packet::Type::Mass as i32,
        id: mass::MassId::Prepare as u32,
        payload: Some(wear_packet::Payload::Mass(Mass {
            payload: Some(mass::Payload::PrepareRequest(PrepareRequest {
                data_type,
                data_id: md5.to_vec(),
                data_length: length,
                support_compress_mode: None,
            })),
        })),
    }
}

/// MASS 内层文件格式：
/// `comp_data(1) | data_type(1) | md5(16) | length(4 LE) | data | crc32(4 LE)`
pub fn build_mass_payload(file_data: &[u8], data_type: u8) -> Result<Vec<u8>> {
    if file_data.len() > u32::MAX as usize {
        bail!("文件超过 4GB，协议不支持");
    }
    let md5 = Md5::digest(file_data);
    let mut out = Vec::with_capacity(1 + 1 + 16 + 4 + file_data.len() + 4);
    out.push(0x00); // comp_data: 不压缩
    out.push(data_type);
    out.extend_from_slice(&md5);
    out.extend_from_slice(&(file_data.len() as u32).to_le_bytes());
    out.extend_from_slice(file_data);
    let crc = crc::Crc::<u32>::new(&crc::CRC_32_ISO_HDLC).checksum(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    Ok(out)
}

pub async fn install_rpk<F>(
    session: &Session,
    path: &Path,
    mut progress: F,
) -> Result<InstallOutcome>
where
    F: FnMut(InstallProgress),
{
    let (info, data) = load_rpk(path)?;
    if data.is_empty() {
        bail!("安装包为空: {}", path.display());
    }
    if data.len() > u32::MAX as usize {
        bail!("安装包超过 4GB，协议不支持");
    }

    let mut rx = session.subscribe_pb();

    // 1. PrepareInstallApp
    let prepare = build_prepare_install_request(
        &info.package_name,
        info.version_code,
        data.len() as u32,
    );
    session.send_pb(&prepare).await?;

    let prepare_resp = session
        .wait_pb(&mut rx, Duration::from_secs(30), "安装准备响应", |wp| {
            match &wp.payload {
                Some(wear_packet::Payload::ThirdpartyApp(app)) => match &app.payload {
                    Some(thirdparty_app::Payload::InstallResponse(_)) => Ok(true),
                    Some(thirdparty_app::Payload::InstallResult(_)) => {
                        bail!("设备未按约定流程返回了安装结果")
                    }
                    _ => Ok(false),
                },
                Some(wear_packet::Payload::ErrorCode(code)) => bail!("设备返回错误码 {code}"),
                _ => Ok(false),
            }
        })
        .await?;

    let (prepare_status, slice_hint) = match prepare_resp.payload {
        Some(wear_packet::Payload::ThirdpartyApp(ThirdpartyApp {
            payload: Some(thirdparty_app::Payload::InstallResponse(resp)),
        })) => (
            resp.prepare_status,
            resp.expected_slice_length.map(|v| v as usize),
        ),
        _ => bail!("安装准备响应格式异常"),
    };
    let prepare_enum = proto::PrepareStatus::try_from(prepare_status)
        .map_err(|_| anyhow!("未知的安装准备状态: {prepare_status}"))?;
    if prepare_enum != proto::PrepareStatus::Ready {
        bail!(
            "设备拒绝安装准备: {:?}（常见原因：存储空间不足、电量过低、重复安装或协议不兼容）",
            prepare_enum
        );
    }

    // 2. MASS Prepare
    let md5 = Md5::digest(&data).to_vec();
    let mass_prepare = build_mass_prepare_request(
        MASS_DATA_TYPE_THIRDPARTY_APP,
        &md5,
        data.len() as u32,
    );
    session.send_pb(&mass_prepare).await?;

    let mass_resp = session
        .wait_pb(&mut rx, Duration::from_secs(30), "MASS 准备响应", |wp| {
            match &wp.payload {
                Some(wear_packet::Payload::Mass(mass)) => match &mass.payload {
                    Some(mass::Payload::PrepareResponse(_)) => Ok(true),
                    Some(mass::Payload::MassControl(ctrl)) => {
                        bail!("设备取消了 MASS 传输，op={}", ctrl.op)
                    }
                    _ => Ok(false),
                },
                Some(wear_packet::Payload::ErrorCode(code)) => bail!("设备返回错误码 {code}"),
                _ => Ok(false),
            }
        })
        .await?;

    let (mass_status, mass_slice) = match mass_resp.payload {
        Some(wear_packet::Payload::Mass(Mass {
            payload: Some(mass::Payload::PrepareResponse(resp)),
        })) => (
            resp.prepare_status,
            resp.expected_slice_length.map(|v| v as usize),
        ),
        _ => bail!("MASS 准备响应格式异常"),
    };
    let mass_enum = proto::PrepareStatus::try_from(mass_status)
        .map_err(|_| anyhow!("未知的 MASS 准备状态: {mass_status}"))?;
    if mass_enum != proto::PrepareStatus::Ready {
        bail!("设备 MASS 未就绪: {:?}", mass_enum);
    }

    let slice_len = mass_slice
        .filter(|v| *v > 0)
        .or_else(|| slice_hint.filter(|v| *v > 0))
        .unwrap_or(FALLBACK_SLICE_LENGTH);
    let frag_max = slice_len
        .checked_sub(MASS_PART_OVERHEAD)
        .filter(|v| *v > 0)
        .ok_or_else(|| anyhow!("设备返回的分片长度过小: {slice_len}"))?;

    // 3. 分片发送 MASS 数据
    let payload = build_mass_payload(&data, MASS_DATA_TYPE_THIRDPARTY_APP as u8)
        .context("构造 MASS 载荷失败")?;
    let total_parts = payload.len().div_ceil(frag_max);
    if total_parts == 0 {
        bail!("MASS 载荷为空");
    }
    if total_parts > u16::MAX as usize {
        bail!("分片数量 {total_parts} 超过协议上限 65535");
    }
    let total_parts_u16 = total_parts as u16;

    // 设备在 L1StartRsp 里通告自己的接收窗口；保守使用它，按窗口等待累积 ACK。
    let window = session
        .peer_config()
        .await
        .and_then(|cfg| cfg.tx_win())
        .map(|w| (w as usize).clamp(1, 16))
        .unwrap_or(8);
    let ack_timeout = Duration::from_secs(6);

    let mut transferred = 0usize;
    let mut batch_count = 0usize;

    for (idx, fragment) in payload.chunks(frag_max).enumerate() {
        let current = (idx + 1) as u16;
        let mut part_payload = Vec::with_capacity(4 + fragment.len());
        part_payload.extend_from_slice(&total_parts_u16.to_le_bytes());
        part_payload.extend_from_slice(&current.to_le_bytes());
        part_payload.extend_from_slice(fragment);
        let packet = DataPacket::new(Channel::MASS, OpCode::Plain, part_payload);
        let seq = session
            .send_data_no_ack(&packet)
            .await
            .with_context(|| format!("发送 MASS 分片 {current}/{total_parts_u16} 失败"))?;
        batch_count += 1;
        transferred += fragment.len();
        progress(InstallProgress {
            current_part: current as u32,
            total_parts: total_parts_u16 as u32,
            transferred: transferred.min(data.len()),
            total_bytes: data.len(),
        });

        if batch_count >= window || current == total_parts_u16 {
            if !session.wait_ack_watermark(seq, ack_timeout).await {
                log::warn!(
                    "MASS 分片 {current}/{total_parts_u16} 等待累积 ACK 超时，继续发送（最终以安装结果为准）"
                );
            }
            batch_count = 0;
        }
    }

    // 4. 等待 ReportInstallResult
    let result_pkt = session
        .wait_pb(&mut rx, Duration::from_secs(120), "安装结果", |wp| {
            match &wp.payload {
                Some(wear_packet::Payload::ThirdpartyApp(app)) => match &app.payload {
                    Some(thirdparty_app::Payload::InstallResult(_)) => Ok(true),
                    _ => Ok(false),
                },
                Some(wear_packet::Payload::ErrorCode(code)) => bail!("设备返回错误码 {code}"),
                _ => Ok(false),
            }
        })
        .await?;

    let install_result = match result_pkt.payload {
        Some(wear_packet::Payload::ThirdpartyApp(ThirdpartyApp {
            payload: Some(thirdparty_app::Payload::InstallResult(result)),
        })) => result,
        _ => bail!("安装结果格式异常"),
    };
    let code = app_installer::result::Code::try_from(install_result.code)
        .map_err(|_| anyhow!("未知的安装结果码: {}", install_result.code))?;
    if code != app_installer::result::Code::InstallSuccess {
        bail!("设备安装失败: {:?}", code);
    }
    let app_name = match &install_result.payload {
        Some(app_installer::result::Payload::PackageName(name)) => Some(name.clone()),
        Some(app_installer::result::Payload::AppItem(item)) => Some(item.app_name.clone()),
        None => None,
    };

    Ok(InstallOutcome {
        package_name: info.package_name,
        version_code: info.version_code,
        total_bytes: data.len(),
        parts: total_parts as u32,
        app_name: app_name.or(info.app_name),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mass_payload_layout_and_crc() {
        let data = b"hello rpk";
        let payload = build_mass_payload(data, 64).unwrap();
        assert_eq!(payload[0], 0);
        assert_eq!(payload[1], 64);
        assert_eq!(&payload[2..18], Md5::digest(data).as_slice());
        assert_eq!(&payload[18..22], &(data.len() as u32).to_le_bytes());
        assert_eq!(&payload[22..22 + data.len()], data);
        let crc = u32::from_le_bytes(payload[payload.len() - 4..].try_into().unwrap());
        let expect = crc::Crc::<u32>::new(&crc::CRC_32_ISO_HDLC)
            .checksum(&payload[..payload.len() - 4]);
        assert_eq!(crc, expect);
    }
}
