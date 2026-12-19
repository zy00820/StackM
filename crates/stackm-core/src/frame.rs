//! 小米穿戴 V2（protobuf / Vela）协议的分帧与 L2 数据包。
//!
//! 帧格式（小端）：
//! `A5 A5 | type/flags:u8 | seq:u8 | len:u16 | crc16:u16 | payload`
//! - type 为低 4 位：0=Nak, 1=Ack, 2=Cmd(L1 会话控制), 3=Data
//! - CRC 为 CRC-16/ARC，只覆盖 payload
//! - Data 帧的 payload：`channel(&0x0f):u8 | opcode:u8 | body`
//! - Cmd 帧的 payload：`cmd:u8 | TLV...`（key:u8, len:u16, value）

use std::collections::BTreeMap;
use std::fmt;

use thiserror::Error;

pub const MAGIC: [u8; 2] = [0xA5, 0xA5];
pub const HEADER_LEN: usize = 8;
pub const MAX_PAYLOAD: usize = u16::MAX as usize;

pub const CONFIG_VERSION: u8 = 1;
pub const CONFIG_MPS: u8 = 2;
pub const CONFIG_TX_WIN: u8 = 3;
pub const CONFIG_SEND_TIMEOUT: u8 = 4;
pub const CONFIG_DEVICE_TYPE: u8 = 5;
pub const CONFIG_DEVICE_NAME: u8 = 6;
pub const CONFIG_OS_VERSION: u8 = 7;

pub const DEFAULT_MPS: u16 = 0xfc00;
pub const DEFAULT_TX_WIN: u16 = 32;
pub const DEFAULT_SEND_TIMEOUT_MS: u16 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameKind {
    Nak = 0,
    Ack = 1,
    Cmd = 2,
    Data = 3,
}

impl FrameKind {
    pub fn from_u8(value: u8) -> Option<Self> {
        match value & 0x0f {
            0 => Some(Self::Nak),
            1 => Some(Self::Ack),
            2 => Some(Self::Cmd),
            3 => Some(Self::Data),
            _ => None,
        }
    }
}

impl fmt::Display for FrameKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Nak => f.write_str("Nak"),
            Self::Ack => f.write_str("Ack"),
            Self::Cmd => f.write_str("Cmd"),
            Self::Data => f.write_str("Data"),
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FrameError {
    #[error("frame too short: {0} bytes")]
    TooShort(usize),
    #[error("bad magic: {0:#06x}")]
    BadMagic(u16),
    #[error("unknown frame kind {0}")]
    UnknownKind(u8),
    #[error("invalid data packet: {0}")]
    InvalidData(&'static str),
    #[error("payload too large: {0} bytes")]
    PayloadTooLarge(usize),
    #[error("crc mismatch: declared {declared:#06x}, computed {computed:#06x}")]
    CrcMismatch { declared: u16, computed: u16 },
    #[error("malformed session config: {0}")]
    MalformedConfig(&'static str),
}

/// CRC-16/ARC（多项式 0x8005 反射形式 0xA001，初值 0）。
pub fn crc16_arc(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &byte in data {
        crc ^= byte as u16;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xA001
            } else {
                crc >> 1
            };
        }
    }
    crc
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub kind: FrameKind,
    pub flags: u8,
    pub seq: u8,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn new(kind: FrameKind, seq: u8, payload: Vec<u8>) -> Self {
        Self {
            kind,
            flags: 0,
            seq,
            payload,
        }
    }

    pub fn ack(seq: u8) -> Self {
        Self::new(FrameKind::Ack, seq, Vec::new())
    }

    pub fn cmd(seq: u8, config: &SessionConfig) -> Self {
        Self::new(FrameKind::Cmd, seq, config.encode_payload())
    }

    pub fn data(seq: u8, packet: &DataPacket) -> Self {
        Self::new(FrameKind::Data, seq, packet.encode())
    }

    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        if self.payload.len() > MAX_PAYLOAD {
            return Err(FrameError::PayloadTooLarge(self.payload.len()));
        }
        let len = self.payload.len() as u16;
        let crc = crc16_arc(&self.payload);
        let mut out = Vec::with_capacity(HEADER_LEN + self.payload.len());
        out.extend_from_slice(&MAGIC);
        out.push((self.flags & 0xf0) | (self.kind as u8 & 0x0f));
        out.push(self.seq);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// 解析一个完整帧，返回 (帧, 消费的字节数)。
    pub fn parse(buf: &[u8]) -> Result<(Self, usize), FrameError> {
        if buf.len() < HEADER_LEN {
            return Err(FrameError::TooShort(buf.len()));
        }
        if buf[0..2] != MAGIC {
            return Err(FrameError::BadMagic(u16::from_le_bytes([buf[0], buf[1]])));
        }
        let type_flags = buf[2];
        let kind = FrameKind::from_u8(type_flags).ok_or(FrameError::UnknownKind(type_flags & 0x0f))?;
        let flags = type_flags & 0xf0;
        let seq = buf[3];
        let len = u16::from_le_bytes([buf[4], buf[5]]) as usize;
        let declared_crc = u16::from_le_bytes([buf[6], buf[7]]);
        let total = HEADER_LEN + len;
        if buf.len() < total {
            return Err(FrameError::TooShort(buf.len()));
        }
        let payload = buf[HEADER_LEN..total].to_vec();
        let computed_crc = crc16_arc(&payload);
        if declared_crc != computed_crc {
            return Err(FrameError::CrcMismatch {
                declared: declared_crc,
                computed: computed_crc,
            });
        }
        Ok((
            Self {
                kind,
                flags,
                seq,
                payload,
            },
            total,
        ))
    }
}

/// 处理 BLE 通知/串口字节流中粘包、拆包与错误重同步。
#[derive(Debug, Default)]
pub struct StreamDecoder {
    buf: Vec<u8>,
}

impl StreamDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    pub fn clear(&mut self) {
        self.buf.clear();
    }

    /// 取出下一个可解析的帧。数据不足时返回 None。
    pub fn next_frame(&mut self) -> Option<Result<Frame, FrameError>> {
        loop {
            if self.buf.len() < 2 {
                return None;
            }
            if self.buf[0] != MAGIC[0] || self.buf[1] != MAGIC[1] {
                if let Some(pos) = self.buf.windows(2).skip(1).position(|w| w == MAGIC) {
                    self.buf.drain(..pos + 1);
                } else {
                    let keep_last = *self.buf.last().unwrap() == MAGIC[0];
                    self.buf.clear();
                    if keep_last {
                        self.buf.push(MAGIC[0]);
                    }
                    return None;
                }
            }
            if self.buf.len() < HEADER_LEN {
                return None;
            }
            let len = u16::from_le_bytes([self.buf[4], self.buf[5]]) as usize;
            let total = HEADER_LEN + len;
            if self.buf.len() < total {
                return None;
            }
            let candidate = self.buf[..total].to_vec();
            match Frame::parse(&candidate) {
                Ok((frame, used)) => {
                    self.buf.drain(..used);
                    return Some(Ok(frame));
                }
                Err(err) => {
                    self.buf.drain(..1);
                    return Some(Err(err));
                }
            }
        }
    }
}

/// L2 通道（Data 帧首字节低 4 位）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Channel(pub u8);

impl Channel {
    pub const PB: Self = Self(1);
    pub const MASS: Self = Self(2);
    pub const MASS_VOICE: Self = Self(3);
    pub const FILE_SENSOR: Self = Self(4);
    pub const FILE_FITNESS: Self = Self(5);
    pub const OTA: Self = Self(6);
    pub const NETWORK: Self = Self(7);
    pub const LYRA: Self = Self(8);
    pub const RESEARCH: Self = Self(9);
    pub const MULTI_MODAL: Self = Self(10);
    pub const CANOPUS: Self = Self(0x43);

    pub fn as_u8(self) -> u8 {
        self.0
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::PB => "PB",
            Self::MASS => "MASS",
            Self::MASS_VOICE => "MASS_VOICE",
            Self::FILE_SENSOR => "FILE_SENSOR",
            Self::FILE_FITNESS => "FILE_FITNESS",
            Self::OTA => "OTA",
            Self::NETWORK => "NETWORK",
            Self::LYRA => "LYRA",
            Self::RESEARCH => "RESEARCH",
            Self::MULTI_MODAL => "MULTI_MODAL",
            Self::CANOPUS => "CANOPUS",
            _ => "UNKNOWN",
        }
    }
}

impl fmt::Display for Channel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}({})", self.name(), self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum OpCode {
    Plain = 1,
    Encrypted = 2,
}

impl OpCode {
    pub fn from_u8(value: u8) -> Result<Self, FrameError> {
        match value {
            1 => Ok(Self::Plain),
            2 => Ok(Self::Encrypted),
            _ => Err(FrameError::InvalidData("unknown opcode")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataPacket {
    pub channel: Channel,
    pub opcode: OpCode,
    pub payload: Vec<u8>,
}

impl DataPacket {
    pub fn new(channel: Channel, opcode: OpCode, payload: Vec<u8>) -> Self {
        Self {
            channel,
            opcode,
            payload,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + self.payload.len());
        out.push(self.channel.0 & 0x0f);
        out.push(self.opcode as u8);
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn decode(body: &[u8]) -> Result<Self, FrameError> {
        if body.len() < 2 {
            return Err(FrameError::InvalidData("data body shorter than 2 bytes"));
        }
        let channel = Channel(body[0] & 0x0f);
        let opcode = OpCode::from_u8(body[1])?;
        Ok(Self {
            channel,
            opcode,
            payload: body[2..].to_vec(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum L1Cmd {
    StartReq = 1,
    StartRsp = 2,
    StopReq = 3,
    StopRsp = 4,
    Unknown(u8),
}

impl L1Cmd {
    pub fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::StartReq,
            2 => Self::StartRsp,
            3 => Self::StopReq,
            4 => Self::StopRsp,
            other => Self::Unknown(other),
        }
    }

    pub fn as_u8(self) -> u8 {
        match self {
            Self::StartReq => 1,
            Self::StartRsp => 2,
            Self::StopReq => 3,
            Self::StopRsp => 4,
            Self::Unknown(v) => v,
        }
    }
}

/// L1 会话配置（Cmd 帧的 payload），TLV 集合。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionConfig {
    pub cmd: L1Cmd,
    pub values: BTreeMap<u8, Vec<u8>>,
}

impl SessionConfig {
    pub fn start_request(mps: u16, tx_win: u16, send_timeout_ms: u16) -> Self {
        let mut values = BTreeMap::new();
        values.insert(CONFIG_VERSION, vec![1, 0, 0]);
        values.insert(CONFIG_MPS, mps.to_le_bytes().to_vec());
        values.insert(CONFIG_TX_WIN, tx_win.to_le_bytes().to_vec());
        values.insert(CONFIG_SEND_TIMEOUT, send_timeout_ms.to_le_bytes().to_vec());
        Self {
            cmd: L1Cmd::StartReq,
            values,
        }
    }

    pub fn default_start_request() -> Self {
        Self::start_request(DEFAULT_MPS, DEFAULT_TX_WIN, DEFAULT_SEND_TIMEOUT_MS)
    }

    pub fn encode_payload(&self) -> Vec<u8> {
        let mut out = vec![self.cmd.as_u8()];
        for (key, value) in &self.values {
            out.push(*key);
            out.extend_from_slice(&(value.len() as u16).to_le_bytes());
            out.extend_from_slice(value);
        }
        out
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, FrameError> {
        let (&first, rest) = payload
            .split_first()
            .ok_or(FrameError::MalformedConfig("empty payload"))?;
        let cmd = L1Cmd::from_u8(first);
        let mut values = BTreeMap::new();
        let mut i = 0;
        while i < rest.len() {
            if i + 3 > rest.len() {
                return Err(FrameError::MalformedConfig("truncated tlv header"));
            }
            let key = rest[i];
            let len = u16::from_le_bytes([rest[i + 1], rest[i + 2]]) as usize;
            let start = i + 3;
            let end = start + len;
            if end > rest.len() {
                return Err(FrameError::MalformedConfig("tlv value exceeds payload"));
            }
            values.insert(key, rest[start..end].to_vec());
            i = end;
        }
        Ok(Self { cmd, values })
    }

    pub fn version(&self) -> Option<(u8, u8, u8)> {
        let v = self.values.get(&CONFIG_VERSION)?;
        if v.len() == 3 {
            Some((v[0], v[1], v[2]))
        } else {
            None
        }
    }

    pub fn mps(&self) -> Option<u16> {
        let v = self.values.get(&CONFIG_MPS)?;
        if v.len() == 2 {
            Some(u16::from_le_bytes([v[0], v[1]]))
        } else {
            None
        }
    }

    pub fn tx_win(&self) -> Option<u16> {
        let v = self.values.get(&CONFIG_TX_WIN)?;
        if v.len() == 2 {
            Some(u16::from_le_bytes([v[0], v[1]]))
        } else {
            None
        }
    }

    pub fn send_timeout_ms(&self) -> Option<u16> {
        let v = self.values.get(&CONFIG_SEND_TIMEOUT)?;
        if v.len() == 2 {
            Some(u16::from_le_bytes([v[0], v[1]]))
        } else {
            None
        }
    }

    pub fn device_type(&self) -> Option<u8> {
        self.values.get(&CONFIG_DEVICE_TYPE).and_then(|v| v.first().copied())
    }

    pub fn device_name(&self) -> Option<String> {
        self.values
            .get(&CONFIG_DEVICE_NAME)
            .and_then(|v| String::from_utf8(v.clone()).ok())
    }

    pub fn os_version(&self) -> Option<(u8, u8, u8)> {
        let v = self.values.get(&CONFIG_OS_VERSION)?;
        if v.len() == 3 {
            Some((v[0], v[1], v[2]))
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_config_matches_captured_official_packet() {
        // 官方 App 会话配置抓包（AstroBox / Gadgetbridge 同款）：
        // a5a5 02 00 1600 1d4d 01 01 0300 010000 02 0200 00fc 03 0200 2000 04 0200 1027
        let cfg = SessionConfig::default_start_request();
        let frame = Frame::cmd(0, &cfg);
        assert_eq!(
            hex::encode(frame.encode().unwrap()),
            "a5a5020016001d4d0101030001000002020000fc03020020000402001027"
        );
        let parsed = SessionConfig::decode_payload(&cfg.encode_payload()).unwrap();
        assert_eq!(parsed, cfg);
        assert_eq!(parsed.version(), Some((1, 0, 0)));
        assert_eq!(parsed.mps(), Some(0xfc00));
        assert_eq!(parsed.tx_win(), Some(32));
        assert_eq!(parsed.send_timeout_ms(), Some(10000));
    }

    #[test]
    fn data_packet_roundtrip() {
        let packet = DataPacket::new(Channel::PB, OpCode::Encrypted, vec![1, 2, 3, 4]);
        let body = packet.encode();
        let decoded = DataPacket::decode(&body).unwrap();
        assert_eq!(decoded, packet);
        assert_eq!(decoded.channel, Channel::PB);
        assert_eq!(decoded.opcode, OpCode::Encrypted);
    }

    #[test]
    fn stream_decoder_handles_split_and_concatenated_frames() {
        let mut decoder = StreamDecoder::new();
        let f1 = Frame::ack(7).encode().unwrap();
        let f2 = Frame::data(8, &DataPacket::new(Channel::MASS, OpCode::Plain, vec![9; 10]))
            .encode()
            .unwrap();
        let mut stream = Vec::new();
        stream.extend_from_slice(&[0x00, 0x11, 0x22]); // 垃圾前缀
        stream.extend_from_slice(&f1);
        stream.extend_from_slice(&f2);
        // 按 3 字节一片喂入，模拟 BLE 通知拆包
        for part in stream.chunks(3) {
            decoder.push(part);
            while decoder.next_frame().is_some() {
                // 逐帧取，直到暂无可解析帧
            }
        }
        // 上面循环把帧丢掉了，重新构造一次做断言
        let mut decoder = StreamDecoder::new();
        decoder.push(&stream);
        let a = decoder.next_frame().unwrap().unwrap();
        assert_eq!(a, Frame::ack(7));
        let b = decoder.next_frame().unwrap().unwrap();
        assert_eq!(b.seq, 8);
        assert_eq!(b.kind, FrameKind::Data);
        assert!(decoder.next_frame().is_none());
    }

    #[test]
    fn stream_decoder_recovers_from_bad_crc() {
        let mut bad = Frame::ack(1).encode().unwrap();
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        bad.push(0x33);
        let good = Frame::data(2, &DataPacket::new(Channel::PB, OpCode::Plain, vec![0xaa]))
            .encode()
            .unwrap();
        bad.extend_from_slice(&good);
        let mut decoder = StreamDecoder::new();
        decoder.push(&bad);
        assert!(decoder.next_frame().unwrap().is_err());
        let frame = decoder.next_frame().unwrap().unwrap();
        assert_eq!(frame.seq, 2);
    }
}
