//! BLE GATT 传输实现：小米穿戴 V2 通道位于 FE95 服务下。
//! - 005E：手环 -> 手机（notify/indicate）
//! - 005F：手机 -> 手环（write / write without response）

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use bluest::{Adapter, Characteristic, Device, Uuid};
use futures::StreamExt;
use stackm_core::session::Transport;
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;
use tokio::time::Instant;

pub const SERVICE_UUID: Uuid = Uuid::from_u128(0x0000fe95_0000_1000_8000_00805f9b34fb);
pub const CHAR_RX_UUID: Uuid = Uuid::from_u128(0x0000005e_0000_1000_8000_00805f9b34fb);
pub const CHAR_TX_UUID: Uuid = Uuid::from_u128(0x0000005f_0000_1000_8000_00805f9b34fb);

/// 协议按 244 字节写入设计（ATT MTU 247 - 3 字节 ATT 头）。
const PREFERRED_WRITE_LEN: usize = 244;

#[derive(Debug, Clone)]
pub struct FoundDevice {
    pub id: String,
    pub name: Option<String>,
    pub rssi: Option<i16>,
}

fn matches_target(id: &str, name: Option<&str>, target: &str) -> bool {
    let t = target.trim().to_lowercase();
    if t.is_empty() {
        return false;
    }
    let id_l = id.to_lowercase();
    let normalize = |s: &str| s.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>();
    if id_l == t || normalize(&id_l) == normalize(&t) {
        return true;
    }
    match name {
        Some(name) => {
            let name_l = name.to_lowercase();
            !name_l.is_empty() && (name_l == t || name_l.contains(&t))
        }
        None => false,
    }
}

/// 扫描附近 BLE 设备（默认不过滤服务，方便发现正在等待“连接新手机”的手环）。
pub async fn scan(timeout: Duration, name_filter: Option<&str>) -> Result<Vec<FoundDevice>> {
    let adapter = Adapter::default()
        .await
        .map_err(|e| anyhow!("无法初始化蓝牙适配器: {e}"))?;
    adapter
        .wait_available()
        .await
        .map_err(|e| anyhow!("蓝牙不可用，请确认已开启: {e}"))?;

    let mut stream = adapter
        .scan(&[])
        .await
        .map_err(|e| anyhow!("启动 BLE 扫描失败: {e}"))?;

    let filter = name_filter.map(|s| s.to_lowercase());
    let deadline = Instant::now() + timeout;
    let mut found: BTreeMap<String, FoundDevice> = BTreeMap::new();

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, stream.next()).await {
            Err(_) => break,
            Ok(None) => break,
            Ok(Some(dev)) => {
                let id = dev.device.id().to_string();
                let name: Option<String> = dev.device.name_async().await.ok().filter(|s| !s.is_empty());
                if let Some(filter) = &filter {
                    let hit = name
                        .as_deref()
                        .map(|n| n.to_lowercase().contains(filter))
                        .unwrap_or(false);
                    if !hit {
                        continue;
                    }
                }
                found.insert(
                    id.clone(),
                    FoundDevice {
                        id,
                        name,
                        rssi: dev.rssi,
                    },
                );
            }
        }
    }

    Ok(found.into_values().collect())
}

pub struct BleTransport {
    adapter: Adapter,
    device: Device,
    write_char: Characteristic,
    write_without_response: bool,
    max_write_len: usize,
    incoming: Mutex<mpsc::UnboundedReceiver<Result<Vec<u8>>>>,
    reader: JoinHandle<()>,
}

impl Drop for BleTransport {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl BleTransport {
    /// 主动断开连接。
    pub async fn disconnect(&self) {
        let _ = self.adapter.disconnect_device(&self.device).await;
    }

    pub fn device_name(&self) -> Option<String> {
        self.device.name().ok()
    }
}

async fn find_device(adapter: &Adapter, target: &str, scan_timeout: Duration) -> Result<Device> {
    // 先看系统里已连接、带 FE95 服务的设备
    if let Ok(devices) = adapter.connected_devices_with_services(&[SERVICE_UUID]).await {
        for device in devices {
            let id = device.id().to_string();
            let name = device.name_async().await.ok();
            if matches_target(&id, name.as_deref(), target) {
                return Ok(device);
            }
        }
    }

    // 再扫描
    let mut stream = adapter
        .scan(&[])
        .await
        .map_err(|e| anyhow!("启动 BLE 扫描失败: {e}"))?;
    let deadline = Instant::now() + scan_timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, stream.next()).await {
            Err(_) => break,
            Ok(None) => break,
            Ok(Some(dev)) => {
                let id = dev.device.id().to_string();
                let name: Option<String> = dev.device.name_async().await.ok();
                if matches_target(&id, name.as_deref(), target) {
                    return Ok(dev.device);
                }
            }
        }
    }

    bail!(
        "没找到匹配的设备 `{target}`。请确认手环已进入「连接新手机」模式并退出小米运动健康；也可以先运行 `stackm scan` 查看设备 ID 与名称。"
    )
}

/// 连接目标设备并定位 FE95/005E/005F，订阅通知后返回传输实现。
pub async fn connect(target: &str, scan_timeout: Duration) -> Result<BleTransport> {
    let adapter = Adapter::default()
        .await
        .map_err(|e| anyhow!("无法初始化蓝牙适配器: {e}"))?;
    adapter
        .wait_available()
        .await
        .map_err(|e| anyhow!("蓝牙不可用，请确认已开启: {e}"))?;

    let device = find_device(&adapter, target, scan_timeout).await?;
    log::info!(
        "连接设备 {} ({})",
        device.name_async().await.unwrap_or_else(|_| "(unknown)".into()),
        device.id()
    );
    adapter
        .connect_device(&device)
        .await
        .map_err(|e| anyhow!("BLE 连接失败: {e}"))?;

    // 部分平台刚连上后立刻做服务发现会失败，重试几次。
    let mut service = None;
    let mut last_err = None;
    for attempt in 0..4 {
        match device.discover_services_with_uuid(SERVICE_UUID).await {
            Ok(list) => {
                if let Some(found) = list.into_iter().next() {
                    service = Some(found);
                    break;
                }
                last_err = Some(anyhow!("设备未提供 FE95 服务"));
            }
            Err(err) => last_err = Some(anyhow!("发现 GATT 服务失败: {err}")),
        }
        if attempt < 3 {
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }
    let service = service.ok_or_else(|| {
        last_err.unwrap_or_else(|| {
            anyhow!(
                "设备未提供 FE95 服务（005E/005F）。可能不是 Vela V2 机型，或固件未打开 V2 通道。"
            )
        })
    })?;

    let chars = service
        .discover_characteristics()
        .await
        .map_err(|e| anyhow!("发现 GATT 特征失败: {e}"))?;
    let rx_char = chars
        .iter()
        .find(|c| c.uuid() == CHAR_RX_UUID)
        .cloned()
        .ok_or_else(|| anyhow!("FE95 下找不到通知特征 005E"))?;
    let tx_char = chars
        .iter()
        .find(|c| c.uuid() == CHAR_TX_UUID)
        .cloned()
        .ok_or_else(|| anyhow!("FE95 下找不到写入特征 005F"))?;

    let write_props = tx_char
        .properties()
        .await
        .map_err(|e| anyhow!("读取 005F 属性失败: {e}"))?;
    let write_without_response = if write_props.write_without_response {
        true
    } else if write_props.write {
        false
    } else {
        bail!("005F 特征既不可写也不支持无响应写");
    };

    let max_write_len = tx_char
        .max_write_len()
        .map(|len| len.clamp(20, PREFERRED_WRITE_LEN))
        .unwrap_or(PREFERRED_WRITE_LEN);
    log::info!(
        "GATT 就绪：005E=notify, 005F=write{}（单次写入 {} 字节）",
        if write_without_response { "-without-response" } else { "" },
        max_write_len
    );

    let (tx, incoming_rx) = mpsc::unbounded_channel::<Result<Vec<u8>>>();
    let notify_char = rx_char.clone();
    let reader = tokio::spawn(async move {
        let mut updates = match notify_char.notify().await {
            Ok(stream) => stream,
            Err(err) => {
                let _ = tx.send(Err(anyhow!("订阅 005E 通知失败: {err}")));
                return;
            }
        };
        while let Some(item) = updates.next().await {
            match item {
                Ok(data) => {
                    if tx.send(Ok(data)).is_err() {
                        break;
                    }
                }
                Err(err) => {
                    let _ = tx.send(Err(anyhow!("BLE 通知流出错: {err}")));
                    break;
                }
            }
        }
    });

    Ok(BleTransport {
        adapter,
        device,
        write_char: tx_char,
        write_without_response,
        max_write_len,
        incoming: Mutex::new(incoming_rx),
        reader,
    })
}

#[async_trait]
impl Transport for BleTransport {
    async fn write(&self, data: &[u8]) -> Result<()> {
        let result = if self.write_without_response {
            self.write_char.write_without_response(data).await
        } else {
            self.write_char.write(data).await
        };
        result.map_err(|e| anyhow!("BLE 写入失败: {e}"))
    }

    async fn read(&self) -> Result<Vec<u8>> {
        let mut rx = self.incoming.lock().await;
        match rx.recv().await {
            Some(Ok(data)) => Ok(data),
            Some(Err(err)) => Err(err),
            None => bail!("BLE 通知流已结束（设备断开）"),
        }
    }

    fn max_write_len(&self) -> usize {
        self.max_write_len
    }

    fn description(&self) -> String {
        format!(
            "BLE {}",
            self.device
                .name()
                .unwrap_or_else(|_| self.device.id().to_string())
        )
    }
}

/// 便捷函数：按目标字符串连接并返回 `Arc<dyn Transport>`。
pub async fn connect_transport(
    target: &str,
    scan_timeout: Duration,
) -> Result<Arc<dyn Transport>> {
    let transport = connect(target, scan_timeout).await?;
    Ok(Arc::new(transport))
}
