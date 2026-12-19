//! 设备日志导出：System.ReportData(DEVICE_LOG) + 反向 MASS 接收。

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use pb::xiaomi::protocol::{
    self as proto, report_data, system, wear_packet, ReportData, System, WearPacket,
};

use crate::frame::Channel;
use crate::session::Session;

#[derive(Debug, Clone)]
pub struct DeviceLog {
    pub file_name: String,
    pub data: Vec<u8>,
}

/// 设备主动推送文件时的 MASS 分片组装器。
#[derive(Debug, Default)]
pub struct ReverseMassAssembler {
    total_parts: u16,
    received_count: u32,
    file_name: String,
    header: Vec<u8>,
    parts: BTreeMap<u16, Vec<u8>>,
    complete: bool,
}

impl ReverseMassAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn file_name(&self) -> &str {
        &self.file_name
    }

    pub fn total_parts(&self) -> u16 {
        self.total_parts
    }

    pub fn received_count(&self) -> u32 {
        self.received_count
    }

    pub fn is_complete(&self) -> bool {
        self.complete
    }

    /// 推入一帧反向 MASS 数据；返回当前是否已收齐并通过 CRC32 校验。
    pub fn push(&mut self, packet: &[u8]) -> Result<bool> {
        if self.complete {
            return Ok(true);
        }
        if packet.len() < 12 {
            bail!("反向 MASS 分片过短（{} 字节）", packet.len());
        }
        if packet[0] != 0 {
            bail!("不支持的反向 MASS 版本: {}", packet[0]);
        }
        let total = u16::from_le_bytes([packet[2], packet[3]]);
        let current = u16::from_le_bytes([packet[4], packet[5]]);
        if total == 0 || current == 0 || current > total {
            bail!("反向 MASS 分片序号异常: {current}/{total}");
        }

        let skip_offset;
        if self.total_parts == 0 {
            let name_len = packet[6] as usize;
            let name_start = 7;
            let name_end = name_start + name_len;
            if name_end + 5 > packet.len() {
                bail!("反向 MASS 文件名越界");
            }
            self.file_name = String::from_utf8_lossy(&packet[name_start..name_end]).to_string();
            // header 包含：文件名长度(1) + 文件名 + 5 字节元数据
            self.header = packet[6..name_end + 5].to_vec();
            self.total_parts = total;
            skip_offset = name_end + 5;
        } else {
            if total != self.total_parts {
                bail!(
                    "反向 MASS 分片总数不一致: 之前 {}，现在 {}",
                    self.total_parts,
                    total
                );
            }
            skip_offset = 6;
        }

        if current == total {
            if packet.len() < skip_offset + 4 {
                bail!("反向 MASS 末片过短");
            }
            let data = &packet[skip_offset..packet.len() - 4];
            self.parts.insert(current, data.to_vec());
            let declared_crc =
                u32::from_le_bytes(packet[packet.len() - 4..].try_into().unwrap());

            let mut check = self.header.clone();
            for index in 1..=total {
                let part = self
                    .parts
                    .get(&index)
                    .ok_or_else(|| anyhow!("反向 MASS 缺少第 {index} 片"))?;
                check.extend_from_slice(part);
            }
            let computed = crc::Crc::<u32>::new(&crc::CRC_32_ISO_HDLC).checksum(&check);
            if declared_crc != computed {
                bail!("反向 MASS CRC32 不匹配: 声明 {declared_crc:#010x}，计算 {computed:#010x}");
            }
            self.complete = true;
        } else {
            if packet.len() < skip_offset {
                bail!("反向 MASS 分片越界");
            }
            self.parts
                .insert(current, packet[skip_offset..].to_vec());
        }
        self.received_count = self.parts.len() as u32;
        Ok(self.complete)
    }

    pub fn file(&self) -> Result<Vec<u8>> {
        if !self.complete {
            bail!("反向 MASS 文件尚未接收完整");
        }
        let mut out = Vec::new();
        for index in 1..=self.total_parts {
            let part = self
                .parts
                .get(&index)
                .ok_or_else(|| anyhow!("反向 MASS 缺少第 {index} 片"))?;
            out.extend_from_slice(part);
        }
        Ok(out)
    }
}

pub fn build_report_device_log_request() -> WearPacket {
    WearPacket {
        r#type: wear_packet::Type::System as i32,
        id: proto::system::SystemId::ReportData as u32,
        payload: Some(wear_packet::Payload::System(System {
            payload: Some(system::Payload::ReportData(ReportData {
                r#type: report_data::Type::DeviceLog as i32,
                id: None,
            })),
        })),
    }
}

/// 请求设备导出日志，并通过反向 MASS 接回完整文件。
pub async fn export_device_logs<F>(
    session: &Session,
    timeout_duration: Duration,
    mut on_progress: F,
) -> Result<DeviceLog>
where
    F: FnMut(u32, u32, &str),
{
    let mut pb_rx = session.subscribe_pb();
    let mut raw_rx = session.subscribe_raw();

    session.send_pb(&build_report_device_log_request()).await?;

    let result_pkt = session
        .wait_pb(&mut pb_rx, Duration::from_secs(30), "日志导出应答", |wp| {
            match &wp.payload {
                Some(wear_packet::Payload::System(system)) => match &system.payload {
                    Some(system::Payload::ReportDataResult(_)) => Ok(true),
                    _ => Ok(false),
                },
                Some(wear_packet::Payload::ErrorCode(code)) => bail!("设备返回错误码 {code}"),
                _ => Ok(false),
            }
        })
        .await?;

    let result = match result_pkt.payload {
        Some(wear_packet::Payload::System(System {
            payload: Some(system::Payload::ReportDataResult(result)),
        })) => result,
        _ => bail!("日志导出应答格式异常"),
    };

    let status = report_data::Status::try_from(result.status)
        .map_err(|_| anyhow!("未知的 ReportData 状态: {}", result.status))?;
    match status {
        report_data::Status::Success => {}
        report_data::Status::NoData => bail!("设备表示当前没有可导出的日志（NO_DATA）"),
        report_data::Status::Busy => bail!("设备正忙，无法导出日志（BUSY）"),
        report_data::Status::UrlDirect => {
            bail!("设备要求通过 URL 直接下载日志（URL_DIRECT），当前固件/协议分支暂不支持")
        }
        report_data::Status::Fail => bail!("设备导出日志失败（FAIL）"),
    }

    let mut assembler = ReverseMassAssembler::new();
    let deadline = tokio::time::Instant::now() + timeout_duration;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            bail!("等待设备日志传输超时（已收 {} 片）", assembler.received_count());
        }
        let item = match tokio::time::timeout(remaining, raw_rx.recv()).await {
            Err(_) => bail!("等待设备日志传输超时（已收 {} 片）", assembler.received_count()),
            Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped))) => {
                log::warn!("原始通道积压，跳过 {skipped} 条消息");
                continue;
            }
            Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => {
                bail!("原始数据通道已关闭")
            }
            Ok(Ok(item)) => item,
        };
        let (channel, payload) = item;
        if channel != Channel::MASS {
            log::debug!("忽略日志传输期间的非 MASS 数据: {channel}");
            continue;
        }
        if assembler.push(&payload)? {
            break;
        }
        on_progress(
            assembler.received_count(),
            assembler.total_parts() as u32,
            assembler.file_name(),
        );
    }

    let data = assembler.file()?;
    Ok(DeviceLog {
        file_name: assembler.file_name().to_string(),
        data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn crc32(data: &[u8]) -> u32 {
        crc::Crc::<u32>::new(&crc::CRC_32_ISO_HDLC).checksum(data)
    }

    fn build_parts(parts: &[&[u8]], file_name: &str) -> Vec<Vec<u8>> {
        assert!(!parts.is_empty());
        let total = parts.len() as u16;
        let header_meta = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let mut header = Vec::new();
        header.push(file_name.len() as u8);
        header.extend_from_slice(file_name.as_bytes());
        header.extend_from_slice(&header_meta);

        let mut all = header.clone();
        for p in parts {
            all.extend_from_slice(p);
        }
        let crc = crc32(&all).to_le_bytes();

        let mut packets = Vec::new();
        for (i, part) in parts.iter().enumerate() {
            let current = (i + 1) as u16;
            let mut pkt = Vec::new();
            pkt.push(0u8);
            pkt.push(0u8);
            pkt.extend_from_slice(&total.to_le_bytes());
            pkt.extend_from_slice(&current.to_le_bytes());
            if i == 0 {
                pkt.push(file_name.len() as u8);
                pkt.extend_from_slice(file_name.as_bytes());
                pkt.extend_from_slice(&header_meta);
            }
            pkt.extend_from_slice(part);
            if current == total {
                pkt.extend_from_slice(&crc);
            }
            packets.push(pkt);
        }
        packets
    }

    #[test]
    fn assembles_reverse_mass_file() {
        let chunks: [&[u8]; 3] = [b"hello ", b"stackm ", b"logs!"];
        let packets = build_parts(&chunks, "device_log.bin");
        let mut asm = ReverseMassAssembler::new();
        for (i, pkt) in packets.iter().enumerate() {
            let done = asm.push(pkt).unwrap();
            assert_eq!(done, i == packets.len() - 1);
        }
        assert_eq!(asm.file_name(), "device_log.bin");
        assert_eq!(asm.file().unwrap(), b"hello stackm logs!");
    }

    #[test]
    fn rejects_corrupted_crc() {
        let chunks: [&[u8]; 2] = [b"abc", b"def"];
        let mut packets = build_parts(&chunks, "x.log");
        let last = packets.last_mut().unwrap();
        let len = last.len();
        last[len - 1] ^= 0xff;
        let mut asm = ReverseMassAssembler::new();
        assert!(asm.push(&packets[0]).unwrap() == false);
        assert!(asm.push(&packets[1]).is_err());
    }
}
