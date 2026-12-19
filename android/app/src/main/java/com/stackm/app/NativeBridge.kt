package com.stackm.app

/**
 * Rust 协议核心（libstackm_jni.so）的写回调：阻塞到 GATT 写入完成。
 */
interface BleWriteCallback {
    /** 返回 true 表示写入成功；失败返回 false，避免异常跨 JNI 传播。 */
    fun writeBlocking(data: ByteArray): Boolean
}

object NativeBridge {
    init {
        System.loadLibrary("stackm_jni")
    }

    @JvmStatic
    external fun nativeNewBridge(callback: BleWriteCallback): Long

    @JvmStatic
    external fun nativePushData(handle: Long, data: ByteArray)

    @JvmStatic
    external fun nativeStartSession(
        handle: Long,
        authkey: String,
        deviceType: String,
        deviceName: String,
    ): String

    @JvmStatic
    external fun nativeGetInfo(handle: Long): String

    @JvmStatic
    external fun nativeInstallRpk(handle: Long, path: String): String

    @JvmStatic
    external fun nativeExportLogs(handle: Long, outputPath: String, timeoutSecs: Long): String

    @JvmStatic
    external fun nativeShutdown(handle: Long)

    @JvmStatic
    external fun nativeRelease(handle: Long)
}
