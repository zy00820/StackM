//! Android JNI 桥：把 stackm-core 的异步会话暴露给 Kotlin。
//!
//! Kotlin 侧负责 BLE 扫描/GATT 连接/写入与通知；Rust 侧负责协议帧、AuthKey 认证、
//! MASS 安装与日志导出。双方通过 `BleWriteCallback.writeBlocking(byte[])` 与
//! `nativePushData(handle, byte[])` 交互。

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JString, JValue};
use jni::sys::{jlong, jstring};
use jni::{JNIEnv, JavaVM};
use once_cell::sync::{Lazy, OnceCell};
use stackm_core::crypto::parse_authkey;
use stackm_core::install::install_rpk;
use stackm_core::report::export_device_logs;
use stackm_core::session::{
    parse_device_type, Session, SessionOptions, Transport,
};
use tokio::runtime::Runtime;
use tokio::sync::mpsc;

static RUNTIME: OnceCell<Runtime> = OnceCell::new();
static NEXT_HANDLE: AtomicI64 = AtomicI64::new(1);
static BRIDGES: Lazy<Mutex<HashMap<i64, Bridge>>> = Lazy::new(|| Mutex::new(HashMap::new()));

fn runtime() -> &'static Runtime {
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("stackm")
            .build()
            .expect("创建 tokio runtime 失败")
    })
}

struct Bridge {
    vm: Arc<JavaVM>,
    callback: GlobalRef,
    incoming_tx: mpsc::UnboundedSender<Vec<u8>>,
    incoming_rx: Option<mpsc::UnboundedReceiver<Vec<u8>>>,
    session: Option<Arc<Session>>,
}

struct JniTransport {
    vm: Arc<JavaVM>,
    callback: GlobalRef,
    incoming: tokio::sync::Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
}

#[async_trait]
impl Transport for JniTransport {
    async fn write(&self, data: &[u8]) -> Result<()> {
        let vm = self.vm.clone();
        let callback = self.callback.clone();
        let bytes = data.to_vec();
        // Kotlin 的 writeBlocking 会阻塞到 GATT 写入完成，放到阻塞线程池避免占住 tokio worker。
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut env = vm
                .attach_current_thread()
                .map_err(|e| anyhow!("JNI attach 失败: {e}"))?;
            let array = env
                .byte_array_from_slice(&bytes)
                .map_err(|e| anyhow!("创建 Java byte[] 失败: {e}"))?;
            let ret = env.call_method(
                callback.as_obj(),
                "writeBlocking",
                "([B)Z",
                &[JValue::Object(array.as_ref())],
            );
            // 无论 call_method 成功与否，先处理可能挂起的 Java 异常，避免 ART CheckJNI 在 detach 时 abort。
            if env.exception_check().unwrap_or(false) {
                let _ = env.exception_describe();
                let _ = env.exception_clear();
                bail!("Kotlin writeBlocking 抛出 Java 异常");
            }
            let value = ret.map_err(|e| anyhow!("调用 writeBlocking 失败: {e}"))?;
            let ok = matches!(value, jni::objects::JValueOwned::Bool(1));
            if !ok {
                bail!("Android GATT 写入失败（writeBlocking 返回 false）");
            }
            Ok(())
        })
        .await
        .map_err(|e| anyhow!("write 阻塞任务失败: {e}"))??;
        Ok(())
    }

    async fn read(&self) -> Result<Vec<u8>> {
        let mut rx = self.incoming.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| anyhow!("BLE 数据通道已关闭"))
    }

    fn max_write_len(&self) -> usize {
        244
    }

    fn description(&self) -> String {
        "android-ble".to_string()
    }
}

fn get_jstring(env: &mut JNIEnv, value: &JString) -> Result<String> {
    env.get_string(value)
        .map(|s| s.into())
        .map_err(|e| anyhow!("读取 Java 字符串失败: {e}"))
}

fn result_to_jstring(env: &mut JNIEnv, result: Result<String>) -> jstring {
    let text = match result {
        Ok(msg) => format!("OK:{msg}"),
        Err(err) => format!("ERR:{err:#}"),
    };
    env.new_string(text)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

fn clone_session(handle: i64) -> Result<Arc<Session>> {
    let map = BRIDGES
        .lock()
        .map_err(|_| anyhow!("bridge 注册表锁已中毒"))?;
    let bridge = map
        .get(&handle)
        .ok_or_else(|| anyhow!("无效的会话句柄 {handle}"))?;
    bridge
        .session
        .clone()
        .ok_or_else(|| anyhow!("会话尚未建立"))
}

fn status_to_text(code: Option<i32>) -> &'static str {
    match code {
        Some(1) => "充电中",
        Some(2) => "未充电",
        Some(3) => "已充满",
        _ => "未知",
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_stackm_app_NativeBridge_nativeNewBridge(
    env: JNIEnv,
    _class: JClass,
    callback: JObject,
) -> jlong {
    let result = (|| -> Result<i64> {
        let vm = Arc::new(
            env.get_java_vm()
                .map_err(|e| anyhow!("获取 JavaVM 失败: {e}"))?,
        );
        let global = env
            .new_global_ref(callback)
            .map_err(|e| anyhow!("创建回调 GlobalRef 失败: {e}"))?;
        let (tx, rx) = mpsc::unbounded_channel();
        let handle = NEXT_HANDLE.fetch_add(1, Ordering::SeqCst);
        let mut map = BRIDGES
            .lock()
            .map_err(|_| anyhow!("bridge 注册表锁已中毒"))?;
        map.insert(
            handle,
            Bridge {
                vm,
                callback: global,
                incoming_tx: tx,
                incoming_rx: Some(rx),
                session: None,
            },
        );
        Ok(handle)
    })();
    result.unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_stackm_app_NativeBridge_nativePushData(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    data: JByteArray,
) {
    let Ok(bytes) = env.convert_byte_array(&data) else {
        return;
    };
    let Ok(map) = BRIDGES.lock() else {
        return;
    };
    if let Some(bridge) = map.get(&(handle as i64)) {
        let _ = bridge.incoming_tx.send(bytes);
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_stackm_app_NativeBridge_nativeStartSession(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    authkey: JString,
    device_type: JString,
    device_name: JString,
) -> jstring {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<String> {
        let handle = handle as i64;
        let authkey = get_jstring(&mut env, &authkey)?;
        let device_type = get_jstring(&mut env, &device_type)?;
        let device_name = get_jstring(&mut env, &device_name)?;
        let key = parse_authkey(&authkey)?;
        let parsed_type = parse_device_type(&device_type)?;

        let (vm, callback, incoming_rx) = {
            let mut map = BRIDGES
                .lock()
                .map_err(|_| anyhow!("bridge 注册表锁已中毒"))?;
            let bridge = map
                .get_mut(&handle)
                .ok_or_else(|| anyhow!("无效的会话句柄 {handle}"))?;
            if bridge.session.is_some() {
                bail!("该句柄已建立过会话");
            }
            let rx = bridge
                .incoming_rx
                .take()
                .ok_or_else(|| anyhow!("该句柄的接收通道已被占用"))?;
            (bridge.vm.clone(), bridge.callback.clone(), rx)
        };

        let transport = JniTransport {
            vm,
            callback,
            incoming: tokio::sync::Mutex::new(incoming_rx),
        };
        let mut options = SessionOptions::default();
        options.device_type = parsed_type;
        options.device_name = device_name;
        let session = runtime()
            .block_on(Session::start(Arc::new(transport), &key, options))
            .context("建立会话或 AuthKey 认证失败")?;
        let peer = runtime().block_on(session.peer_config());
        let peer_text = peer
            .map(|cfg| {
                format!(
                    "version={:?}, mps={:?}, tx_win={:?}",
                    cfg.version(),
                    cfg.mps(),
                    cfg.tx_win()
                )
            })
            .unwrap_or_else(|| "未获取".to_string());

        {
            let mut map = BRIDGES
                .lock()
                .map_err(|_| anyhow!("bridge 注册表锁已中毒"))?;
            if let Some(bridge) = map.get_mut(&handle) {
                bridge.session = Some(Arc::new(session));
            }
        }
        Ok(format!("认证成功，会话已加密；对端配置：{peer_text}"))
    })).unwrap_or_else(|_| Err(anyhow!("Rust 协议核心发生 panic（详见 logcat）")));
    result_to_jstring(&mut env, result)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_stackm_app_NativeBridge_nativeGetInfo(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<String> {
        let session = clone_session(handle as i64)?;
        runtime().block_on(async {
            let mut lines = Vec::new();
            if let Some(cfg) = session.peer_config().await {
                lines.push(format!(
                    "对端配置: version={:?}, mps={:?}, tx_win={:?}",
                    cfg.version(),
                    cfg.mps(),
                    cfg.tx_win()
                ));
            }
            match session.get_device_info().await {
                Ok(info) => {
                    lines.push(format!("型号: {}", info.model));
                    lines.push(format!("固件: {}", info.firmware_version));
                    if !info.serial_number.is_empty() {
                        lines.push(format!("序列号: {}", info.serial_number));
                    }
                }
                Err(err) => lines.push(format!("读取设备信息失败: {err:#}")),
            }
            match session.get_device_status().await {
                Ok(status) => lines.push(format!(
                    "电量: {}%（{}）",
                    status.battery.capacity,
                    status_to_text(status.battery.charge_status)
                )),
                Err(err) => lines.push(format!("读取电量失败: {err:#}")),
            }
            Ok(lines.join("\n"))
        })
    })).unwrap_or_else(|_| Err(anyhow!("Rust 协议核心发生 panic（详见 logcat）")));
    result_to_jstring(&mut env, result)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_stackm_app_NativeBridge_nativeInstallRpk(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    path: JString,
) -> jstring {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<String> {
        let path = get_jstring(&mut env, &path)?;
        let session = clone_session(handle as i64)?;
        let outcome = runtime()
            .block_on(install_rpk(&session, Path::new(&path), |_| {}))
            .context("安装 .rpk 失败")?;
        Ok(format!(
            "安装完成: {} ({}) v{}，{} 字节 / {} 片",
            outcome
                .app_name
                .as_deref()
                .unwrap_or(&outcome.package_name),
            outcome.package_name,
            outcome.version_code,
            outcome.total_bytes,
            outcome.parts
        ))
    })).unwrap_or_else(|_| Err(anyhow!("Rust 协议核心发生 panic（详见 logcat）")));
    result_to_jstring(&mut env, result)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_stackm_app_NativeBridge_nativeExportLogs(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    output_path: JString,
    timeout_secs: jlong,
) -> jstring {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<String> {
        let output_path = get_jstring(&mut env, &output_path)?;
        let session = clone_session(handle as i64)?;
        let timeout = Duration::from_secs(timeout_secs.max(1) as u64);
        let log = runtime()
            .block_on(export_device_logs(&session, timeout, |_, _, _| {}))
            .context("导出设备日志失败")?;
        if let Some(parent) = Path::new(&output_path).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).ok();
            }
        }
        std::fs::write(&output_path, &log.data)
            .with_context(|| format!("写入日志文件失败: {output_path}"))?;
        Ok(format!(
            "日志已保存: {}（{} 字节，设备文件名 {}）",
            output_path,
            log.data.len(),
            log.file_name
        ))
    })).unwrap_or_else(|_| Err(anyhow!("Rust 协议核心发生 panic（详见 logcat）")));
    result_to_jstring(&mut env, result)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_stackm_app_NativeBridge_nativeShutdown(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    if let Ok(session) = clone_session(handle as i64) {
        runtime().block_on(session.shutdown());
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_stackm_app_NativeBridge_nativeRelease(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    if let Ok(mut map) = BRIDGES.lock() {
        map.remove(&(handle as i64));
    }
}
