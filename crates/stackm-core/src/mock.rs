//! 测试用内存传输：把“手机 -> 手环”的写入和“手环 -> 手机”的通知拆成两端。

use std::sync::Arc;

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use tokio::sync::{mpsc, Mutex};

use crate::session::Transport;

pub struct MockTransport {
    to_device: mpsc::UnboundedSender<Vec<u8>>,
    from_device: Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
    max_write_len: usize,
}

pub struct MockDevice {
    from_host: mpsc::UnboundedReceiver<Vec<u8>>,
    to_host: mpsc::UnboundedSender<Vec<u8>>,
}

/// 返回 (实现 Transport 的主机端, 模拟手环端)。
pub fn mock_pair(max_write_len: usize) -> (Arc<MockTransport>, MockDevice) {
    let (to_device_tx, to_device_rx) = mpsc::unbounded_channel();
    let (to_host_tx, to_host_rx) = mpsc::unbounded_channel();
    let transport = Arc::new(MockTransport {
        to_device: to_device_tx,
        from_device: Mutex::new(to_host_rx),
        max_write_len,
    });
    let device = MockDevice {
        from_host: to_device_rx,
        to_host: to_host_tx,
    };
    (transport, device)
}

#[async_trait]
impl Transport for MockTransport {
    async fn write(&self, data: &[u8]) -> Result<()> {
        self.to_device
            .send(data.to_vec())
            .map_err(|_| anyhow!("模拟设备已断开"))
    }

    async fn read(&self) -> Result<Vec<u8>> {
        self.from_device
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| anyhow!("模拟设备已关闭"))
    }

    fn max_write_len(&self) -> usize {
        self.max_write_len
    }

    fn description(&self) -> String {
        "mock".to_string()
    }
}

impl MockDevice {
    /// 读取主机写入的一段数据（可能是一帧的一部分）。
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        self.from_host.recv().await
    }

    /// 向主机发送一段通知数据。
    pub fn send(&self, chunk: Vec<u8>) {
        let _ = self.to_host.send(chunk);
    }
}
