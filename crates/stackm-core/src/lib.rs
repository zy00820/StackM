//! StackM 协议核心：小米 Vela / protobuf 穿戴设备的 L1/L2 帧、认证、MASS 传输与安装流程。
//!
//! 协议细节参考了 AGPL 开源项目 AstroBox (AstralSightStudios)、AstroBox-NG-Module-Core
//! 与 Gadgetbridge，详见仓库根目录的 NOTICE。

pub mod crypto;
pub mod frame;
pub mod install;
pub mod mock;
pub mod report;
pub mod rpk;
pub mod session;
