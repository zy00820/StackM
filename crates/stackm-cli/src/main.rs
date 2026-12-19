use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use stackm_core::crypto::parse_authkey;
use stackm_core::install::install_rpk;
use stackm_core::report::export_device_logs;
use stackm_core::session::{parse_device_type, Session, SessionOptions, Transport};

#[derive(Parser, Debug)]
#[command(
    name = "stackm",
    version,
    about = "StackM：小米/红米 Vela 穿戴设备协议工具箱（BLE 连接、快应用安装、日志导出）",
    after_help = "使用前请先退出小米运动健康，并让手环进入「连接新手机」模式。\nAuthKey 为 32 位十六进制（16 字节），可从已绑定的小米账号设备信息或官方 App 日志中获取。"
)]
struct Cli {
    /// 日志级别：error / warn / info / debug / trace
    #[arg(long, global = true, default_value = "info")]
    log_level: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// 扫描附近的 BLE 设备
    Scan {
        /// 扫描时长（秒）
        #[arg(long, default_value_t = 8)]
        timeout: u64,
        /// 只显示名称中包含该字符串的设备
        #[arg(long)]
        name: Option<String>,
    },
    /// 连接设备、完成 AuthKey 认证并读取型号/固件/电量
    Probe {
        /// 设备 ID（scan 结果中的 id）或名称子串
        #[arg(long)]
        addr: String,
        /// 32 位十六进制 AuthKey
        #[arg(long)]
        authkey: String,
        /// 握手时上报的伴侣类型：android / ios
        #[arg(long, default_value = "android")]
        device_type: String,
        /// 握手时上报的伴侣名称
        #[arg(long, default_value = "StackM")]
        device_name: String,
        /// 连接前扫描等待时间（秒）
        #[arg(long, default_value_t = 20)]
        scan_timeout: u64,
    },
    /// 安装快应用 .rpk
    InstallRpk {
        /// 设备 ID 或名称子串
        #[arg(long)]
        addr: String,
        /// 32 位十六进制 AuthKey
        #[arg(long)]
        authkey: String,
        /// .rpk 文件路径
        path: PathBuf,
        #[arg(long, default_value = "android")]
        device_type: String,
        #[arg(long, default_value = "StackM")]
        device_name: String,
        #[arg(long, default_value_t = 20)]
        scan_timeout: u64,
    },
    /// 导出设备日志（ReportData + 反向 MASS）
    Logs {
        /// 设备 ID 或名称子串
        #[arg(long)]
        addr: String,
        /// 32 位十六进制 AuthKey
        #[arg(long)]
        authkey: String,
        /// 输出文件；若为已存在的目录则使用设备提供的文件名
        #[arg(long, short)]
        output: PathBuf,
        /// 等待日志传输的超时（秒）
        #[arg(long, default_value_t = 300)]
        timeout: u64,
        #[arg(long, default_value = "android")]
        device_type: String,
        #[arg(long, default_value = "StackM")]
        device_name: String,
        #[arg(long, default_value_t = 20)]
        scan_timeout: u64,
    },
    /// 截取设备屏幕（当前公开协议中没有已验证的截图命令）
    Screenshot {
        #[arg(long)]
        addr: String,
        #[arg(long)]
        authkey: String,
        #[arg(long, short)]
        output: PathBuf,
    },
}

async fn open_session(
    addr: &str,
    authkey: &str,
    device_type: &str,
    device_name: &str,
    scan_timeout_secs: u64,
) -> Result<Session> {
    let key = parse_authkey(authkey)?;
    let transport = stackm_ble::connect(addr, Duration::from_secs(scan_timeout_secs))
        .await
        .with_context(|| format!("连接设备 `{addr}` 失败"))?;
    let mut options = SessionOptions::default();
    options.device_type = parse_device_type(device_type)?;
    options.device_name = device_name.to_string();
    let transport: Arc<dyn Transport> = Arc::new(transport);
    Session::start(transport, &key, options).await
}

fn charge_status_text(code: Option<i32>) -> &'static str {
    match code {
        Some(1) => "充电中",
        Some(2) => "未充电",
        Some(3) => "已充满",
        _ => "未知",
    }
}

async fn cmd_scan(timeout: u64, name: Option<String>) -> Result<()> {
    println!("扫描 BLE 设备 {} 秒...", timeout);
    let devices = stackm_ble::scan(Duration::from_secs(timeout), name.as_deref()).await?;
    if devices.is_empty() {
        println!("没有发现设备。请确认蓝牙已开启、手环已进入「连接新手机」模式。");
        return Ok(());
    }
    println!("{:<40} {:>8}  {}", "ID", "RSSI", "名称");
    for dev in devices {
        println!(
            "{:<40} {:>8}  {}",
            dev.id,
            dev.rssi.map(|r| format!("{r} dBm")).unwrap_or_else(|| "-".into()),
            dev.name.unwrap_or_else(|| "(unknown)".into())
        );
    }
    Ok(())
}

async fn cmd_probe(
    addr: &str,
    authkey: &str,
    device_type: &str,
    device_name: &str,
    scan_timeout: u64,
) -> Result<()> {
    println!("连接 {addr} 并认证...");
    let session = open_session(addr, authkey, device_type, device_name, scan_timeout).await?;
    println!("认证成功，会话已加密。");

    if let Some(peer) = session.peer_config().await {
        println!(
            "对端会话配置: version={:?}, mps={:?}, tx_win={:?}",
            peer.version(),
            peer.mps(),
            peer.tx_win()
        );
    }

    match session.get_device_info().await {
        Ok(info) => {
            println!("型号: {}", info.model);
            println!("固件版本: {}", info.firmware_version);
            if !info.serial_number.is_empty() {
                println!("序列号: {}", info.serial_number);
            }
        }
        Err(err) => println!("读取设备信息失败: {err:#}"),
    }

    match session.get_device_status().await {
        Ok(status) => {
            println!(
                "电量: {}%（{}）",
                status.battery.capacity,
                charge_status_text(status.battery.charge_status)
            );
        }
        Err(err) => println!("读取电量失败: {err:#}"),
    }

    session.shutdown().await;
    Ok(())
}

async fn cmd_install_rpk(
    addr: &str,
    authkey: &str,
    path: &Path,
    device_type: &str,
    device_name: &str,
    scan_timeout: u64,
) -> Result<()> {
    if !path.is_file() {
        bail!("找不到安装包: {}", path.display());
    }
    println!("连接 {addr} 并认证...");
    let session = open_session(addr, authkey, device_type, device_name, scan_timeout).await?;
    println!("认证成功，开始安装 {} ...", path.display());

    let mut last_percent = 101i32;
    let outcome = install_rpk(&session, path, |p| {
        let percent = if p.total_parts == 0 {
            100
        } else {
            (p.current_part as f64 / p.total_parts as f64 * 100.0).floor() as i32
        };
        if percent != last_percent {
            println!(
                "进度 {:>3}%  ({}/{})",
                percent, p.current_part, p.total_parts
            );
            last_percent = percent;
        }
    })
    .await?;

    println!(
        "安装完成: {} ({}) v{}，共 {} 字节 / {} 片",
        outcome
            .app_name
            .as_deref()
            .unwrap_or(&outcome.package_name),
        outcome.package_name,
        outcome.version_code,
        outcome.total_bytes,
        outcome.parts
    );
    session.shutdown().await;
    Ok(())
}

async fn cmd_logs(
    addr: &str,
    authkey: &str,
    output: &Path,
    timeout: u64,
    device_type: &str,
    device_name: &str,
    scan_timeout: u64,
) -> Result<()> {
    println!("连接 {addr} 并认证...");
    let session = open_session(addr, authkey, device_type, device_name, scan_timeout).await?;
    println!("认证成功，请求设备导出日志...");

    let log = export_device_logs(&session, Duration::from_secs(timeout), |cur, total, name| {
        if total > 0 && (cur == total || cur % 5 == 0) {
            println!("接收 {name}: {cur}/{total}");
        }
    })
    .await?;

    let out_path = if output.is_dir() {
        output.join(&log.file_name)
    } else {
        output.to_path_buf()
    };
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("创建目录失败: {}", parent.display()))?;
        }
    }
    std::fs::write(&out_path, &log.data)
        .with_context(|| format!("写入日志文件失败: {}", out_path.display()))?;
    println!(
        "日志已保存: {}（{} 字节，设备文件名 {}）",
        out_path.display(),
        log.data.len(),
        log.file_name
    );
    session.shutdown().await;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or(cli.log_level.as_str()),
    )
    .format_timestamp(None)
    .init();

    match cli.command {
        Commands::Scan { timeout, name } => cmd_scan(timeout, name).await,
        Commands::Probe {
            addr,
            authkey,
            device_type,
            device_name,
            scan_timeout,
        } => cmd_probe(&addr, &authkey, &device_type, &device_name, scan_timeout).await,
        Commands::InstallRpk {
            addr,
            authkey,
            path,
            device_type,
            device_name,
            scan_timeout,
        } => {
            cmd_install_rpk(
                &addr,
                &authkey,
                &path,
                &device_type,
                &device_name,
                scan_timeout,
            )
            .await
        }
        Commands::Logs {
            addr,
            authkey,
            output,
            timeout,
            device_type,
            device_name,
            scan_timeout,
        } => {
            cmd_logs(
                &addr,
                &authkey,
                &output,
                timeout,
                &device_type,
                &device_name,
                scan_timeout,
            )
            .await
        }
        Commands::Screenshot { .. } => bail!(
            "当前公开的 Vela V2 协议 schema 中没有已验证的截图命令（无法在无抓包样本的情况下安全实现）。\n\
             日志导出已可用：`stackm logs --addr <ID> --authkey <KEY> --output <FILE>`。\n\
             如果要支持 screenshot，需要先用 HCI snoop / bt snoop 抓取一次成功截图时的蓝牙数据包来定位命令。"
        ),
    }
}
