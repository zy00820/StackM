package com.stackm.app

import android.Manifest
import android.app.Activity
import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.bluetooth.BluetoothAdapter
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Typeface
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.text.format.DateFormat
import android.view.ViewGroup
import android.view.WindowInsets
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.io.File
import java.util.LinkedHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

class MainActivity : Activity(), BleManager.Listener, BleWriteCallback {

    companion object {
        private const val REQ_PERMS = 1001
        private const val REQ_ENABLE_BT = 1002
        private const val REQ_PICK_RPK = 1003
    }

    private lateinit var statusView: TextView
    private lateinit var logView: TextView
    private lateinit var authkeyEdit: EditText
    private lateinit var deviceContainer: LinearLayout
    private lateinit var scanButton: Button
    private lateinit var infoButton: Button
    private lateinit var installButton: Button
    private lateinit var logsButton: Button
    private lateinit var disconnectButton: Button

    private var ble: BleManager? = null
    private lateinit var logFile: File
    @Volatile
    private var nativeHandle: Long = 0
    @Volatile
    private var connected = false
    private val devices = LinkedHashMap<String, String>()
    private val sessionStarting = AtomicBoolean(false)
    private val worker = Executors.newSingleThreadExecutor { r ->
        Thread(r, "stackm-worker").apply { isDaemon = true }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        installCrashHandler()
        setupLogging()
        buildUi()
        restorePreviousSession()
        ble = BleManager(this, this)
        setActionsEnabled(false)
        ensurePermissions()
    }

    private fun installCrashHandler() {
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            try {
                val dir = getExternalFilesDir(null) ?: filesDir
                File(dir, "stackm-crash.txt").writeText(
                    "time=${System.currentTimeMillis()}\nthread=${thread.name}\n" +
                        android.util.Log.getStackTraceString(throwable)
                )
            } catch (_: Throwable) {
            }
            previous?.uncaughtException(thread, throwable)
        }
    }

    private fun setupLogging() {
        val dir = getExternalFilesDir(null) ?: filesDir
        val current = File(dir, "stackm.log")
        if (current.exists()) {
            current.renameTo(File(dir, "stackm-last.log"))
        }
        logFile = current
    }

    private fun restorePreviousSession() {
        val dir = getExternalFilesDir(null) ?: filesDir
        val crash = File(dir, "stackm-crash.txt")
        if (crash.exists()) {
            val text = try {
                crash.readText()
            } catch (_: Throwable) {
                ""
            }
            if (text.isNotBlank()) {
                logView.append("— 上次崩溃记录（${crash.absolutePath}）—\n${text.takeLast(3000)}\n")
            }
        }
        val last = File(dir, "stackm-last.log")
        if (last.exists()) {
            val lines = try {
                last.readLines()
            } catch (_: Throwable) {
                emptyList()
            }
            if (lines.isNotEmpty()) {
                logView.append(
                    "— 上次运行日志（末尾 ${minOf(30, lines.size)} 行）—\n" +
                        lines.takeLast(30).joinToString("\n") + "\n— 本次运行 —\n"
                )
            }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            try {
                val am = getSystemService(ActivityManager::class.java)
                val reasons = am.getHistoricalProcessExitReasons(packageName, 0, 1)
                if (reasons.isNotEmpty()) {
                    val reason = reasons[0]
                    val desc = reason.description
                    logView.append(
                        "上次进程退出原因: ${exitReasonText(reason.reason)}" +
                            (if (desc.isNullOrEmpty()) "" else " ($desc)") + "\n"
                    )
                }
            } catch (_: Throwable) {
            }
        }
    }

    private fun exitReasonText(reason: Int): String = when (reason) {
        ApplicationExitInfo.REASON_SIGNALED -> "被信号杀死（含 native crash）"
        ApplicationExitInfo.REASON_LOW_MEMORY -> "内存不足"
        ApplicationExitInfo.REASON_CRASH -> "Java 崩溃"
        ApplicationExitInfo.REASON_CRASH_NATIVE -> "Native 崩溃"
        ApplicationExitInfo.REASON_ANR -> "ANR"
        ApplicationExitInfo.REASON_EXIT_SELF -> "正常退出"
        else -> "reason=$reason"
    }

    override fun onDestroy() {
        val h = nativeHandle
        nativeHandle = 0L
        ble?.nativeHandle = 0L
        ble?.disconnect()
        if (h != 0L) {
            worker.execute {
                try {
                    NativeBridge.nativeShutdown(h)
                    NativeBridge.nativeRelease(h)
                } catch (_: Throwable) {
                }
            }
        }
        worker.shutdown()
        super.onDestroy()
    }

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    private fun buildUi() {
        val scroll = ScrollView(this)
        scroll.setBackgroundColor(0xFF101418.toInt())
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(16), dp(16), dp(24))
        }
        scroll.addView(root)
        scroll.setOnApplyWindowInsetsListener { v, insets ->
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val bars = insets.getInsets(WindowInsets.Type.systemBars())
                v.setPadding(dp(16), bars.top + dp(12), dp(16), bars.bottom + dp(16))
            }
            insets
        }

        val title = TextView(this).apply {
            text = "StackM"
            textSize = 24f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(0xFFF2F2F2.toInt())
        }
        root.addView(title)

        val subtitle = TextView(this).apply {
            text = "小米 / 红米 Vela 穿戴设备：BLE 连接、AuthKey 认证、快应用安装、日志导出"
            textSize = 12f
            setTextColor(0xFF9AA0A6.toInt())
            setPadding(0, dp(4), 0, dp(12))
        }
        root.addView(subtitle)

        statusView = TextView(this).apply {
            text = "未连接"
            textSize = 14f
            setTextColor(0xFF8AB4F8.toInt())
            setPadding(0, 0, 0, dp(8))
        }
        root.addView(statusView)

        authkeyEdit = EditText(this).apply {
            hint = "AuthKey（32 位十六进制）"
            setSingleLine(true)
            setTextColor(0xFFF2F2F2.toInt())
            setHintTextColor(0xFF6B7280.toInt())
        }
        root.addView(authkeyEdit)

        scanButton = Button(this).apply {
            text = "扫描 BLE 设备"
            isAllCaps = false
        }
        root.addView(scanButton)

        deviceContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(8), 0, dp(8))
        }
        root.addView(deviceContainer)

        val actions = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        root.addView(actions)

        infoButton = actionButton("读取设备信息") { queryInfo() }
        installButton = actionButton("安装快应用（.rpk）") { pickRpk() }
        logsButton = actionButton("导出设备日志") { exportLogs() }
        disconnectButton = actionButton("断开连接") { disconnectAll() }
        actions.addView(infoButton)
        actions.addView(installButton)
        actions.addView(logsButton)
        actions.addView(disconnectButton)

        val logTitle = TextView(this).apply {
            text = "运行日志"
            textSize = 13f
            setTextColor(0xFF9AA0A6.toInt())
            setPadding(0, dp(16), 0, dp(6))
        }
        root.addView(logTitle)

        logView = TextView(this).apply {
            textSize = 12f
            setTypeface(Typeface.MONOSPACE)
            setTextColor(0xFFD1D5DB.toInt())
            setPadding(dp(8), dp(8), dp(8), dp(8))
            setBackgroundColor(0xFF1B2028.toInt())
        }
        root.addView(
            logView,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ),
        )

        setContentView(scroll)

        scanButton.setOnClickListener {
            if (!hasPermissions()) {
                ensurePermissions()
                return@setOnClickListener
            }
            val b = ble ?: return@setOnClickListener
            if (!b.isBluetoothEnabled()) {
                startActivityForResult(
                    Intent(BluetoothAdapter.ACTION_REQUEST_ENABLE),
                    REQ_ENABLE_BT,
                )
                return@setOnClickListener
            }
            devices.clear()
            deviceContainer.removeAllViews()
            b.startScan()
        }
    }

    private fun actionButton(label: String, onClick: () -> Unit): Button {
        return Button(this).apply {
            text = label
            isAllCaps = false
            setOnClickListener { onClick() }
        }
    }

    private fun requiredPermissions(): Array<String> {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            arrayOf(
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.BLUETOOTH_CONNECT,
            )
        } else {
            arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)
        }
    }

    private fun hasPermissions(): Boolean {
        return requiredPermissions().all {
            checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED
        }
    }

    private fun ensurePermissions() {
        val missing = requiredPermissions().filter {
            checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED
        }
        if (missing.isNotEmpty()) {
            requestPermissions(missing.toTypedArray(), REQ_PERMS)
        } else {
            appendLog("蓝牙权限已就绪")
        }
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_PERMS) {
            if (grantResults.isNotEmpty() && grantResults.all {
                    it == PackageManager.PERMISSION_GRANTED
                }
            ) {
                appendLog("蓝牙权限已授予")
            } else {
                statusView.text = "缺少蓝牙权限"
                appendLog("请授予蓝牙扫描/连接权限后重试")
            }
        }
    }

    private fun appendLog(text: String) {
        val time = DateFormat.format("HH:mm:ss", System.currentTimeMillis())
        val line = "[$time] $text"
        logView.append(line + "\n")
        try {
            if (::logFile.isInitialized) logFile.appendText(line + "\n")
        } catch (_: Throwable) {
        }
    }

    private fun setActionsEnabled(enabled: Boolean) {
        infoButton.isEnabled = enabled
        installButton.isEnabled = enabled
        logsButton.isEnabled = enabled
        disconnectButton.isEnabled = enabled
    }

    private fun isValidAuthKey(value: String): Boolean {
        val raw = if (value.startsWith("0x") || value.startsWith("0X")) value.substring(2) else value
        return raw.length == 32 && raw.all {
            it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F'
        }
    }

    private fun connectDevice(address: String) {
        val key = authkeyEdit.text.toString().trim()
        if (!isValidAuthKey(key)) {
            appendLog("请先填写 32 位十六进制 AuthKey")
            statusView.text = "AuthKey 格式不正确"
            return
        }
        appendLog("开始连接 $address ...")
        ble?.connect(address)
    }

    private fun startSession() {
        if (connected) return
        if (!sessionStarting.compareAndSet(false, true)) {
            android.util.Log.w("StackM", "duplicate startSession ignored")
            appendLog("忽略重复的认证启动请求")
            return
        }
        val key = authkeyEdit.text.toString().trim()
        val authkey = if (key.startsWith("0x") || key.startsWith("0X")) key.substring(2) else key
        if (!isValidAuthKey(authkey)) {
            appendLog("AuthKey 格式不正确")
            sessionStarting.set(false)
            return
        }
        val b = ble
        if (b == null) {
            sessionStarting.set(false)
            return
        }
        statusView.text = "GATT 就绪，开始 AuthKey 认证..."
        worker.execute {
            val handle = try {
                NativeBridge.nativeNewBridge(this)
            } catch (t: Throwable) {
                -1L
            }
            if (handle <= 0L) {
                sessionStarting.set(false)
                runOnUiThread {
                    appendLog("创建 native 桥失败（libstackm_jni.so 是否加载成功？）")
                    statusView.text = "native 初始化失败"
                }
                b.disconnect()
                return@execute
            }
            nativeHandle = handle
            b.nativeHandle = handle
            val result = try {
                NativeBridge.nativeStartSession(handle, authkey, "android", "StackM")
            } catch (t: Throwable) {
                "ERR:${t.message}"
            }
            runOnUiThread {
                appendLog(result)
                sessionStarting.set(false)
                if (result.startsWith("OK:")) {
                    connected = true
                    statusView.text = "已认证，会话已加密"
                    setActionsEnabled(true)
                } else {
                    statusView.text = "认证失败"
                    if (nativeHandle == handle) {
                        cleanupNative()
                    } else {
                        worker.execute {
                            try {
                                NativeBridge.nativeShutdown(handle)
                                NativeBridge.nativeRelease(handle)
                            } catch (_: Throwable) {
                            }
                        }
                    }
                    b.disconnect()
                }
            }
        }
    }

    private fun cleanupNative() {
        val h = nativeHandle
        nativeHandle = 0L
        ble?.nativeHandle = 0L
        if (h == 0L) return
        worker.execute {
            try {
                NativeBridge.nativeShutdown(h)
                NativeBridge.nativeRelease(h)
            } catch (_: Throwable) {
            }
        }
    }

    private fun resetConnection() {
        connected = false
        sessionStarting.set(false)
        setActionsEnabled(false)
        statusView.text = "未连接"
    }

    private fun queryInfo() {
        val h = nativeHandle
        if (h == 0L || !connected) return
        statusView.text = "读取设备信息..."
        worker.execute {
            val res = try {
                NativeBridge.nativeGetInfo(h)
            } catch (t: Throwable) {
                "ERR:${t.message}"
            }
            runOnUiThread {
                appendLog(res)
                statusView.text = "已认证，会话已加密"
            }
        }
    }

    private fun pickRpk() {
        if (!connected || nativeHandle == 0L) return
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
        }
        startActivityForResult(intent, REQ_PICK_RPK)
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_ENABLE_BT) {
            if (ble?.isBluetoothEnabled() == true) appendLog("蓝牙已开启")
            return
        }
        if (requestCode != REQ_PICK_RPK || resultCode != RESULT_OK) return
        val uri = data?.data ?: return
        val h = nativeHandle
        if (h == 0L || !connected) return
        statusView.text = "正在安装快应用..."
        worker.execute {
            val tmp = File(cacheDir, "stackm_install.rpk")
            val result = try {
                copyUriToFile(uri, tmp)
                NativeBridge.nativeInstallRpk(h, tmp.absolutePath)
            } catch (t: Throwable) {
                "ERR:${t.message}"
            } finally {
                tmp.delete()
            }
            runOnUiThread {
                appendLog(result)
                statusView.text = if (result.startsWith("OK:")) "安装完成" else "安装失败"
            }
        }
    }

    private fun copyUriToFile(uri: Uri, target: File) {
        val input = contentResolver.openInputStream(uri)
            ?: throw IllegalStateException("无法读取所选文件")
        input.use { src ->
            target.outputStream().use { dst -> src.copyTo(dst) }
        }
    }

    private fun exportLogs() {
        val h = nativeHandle
        if (h == 0L || !connected) return
        statusView.text = "正在导出设备日志..."
        worker.execute {
            val dir = File(getExternalFilesDir(null), "logs")
            val out = File(dir, "device_log.bin")
            val res = try {
                NativeBridge.nativeExportLogs(h, out.absolutePath, 300)
            } catch (t: Throwable) {
                "ERR:${t.message}"
            }
            runOnUiThread {
                appendLog(res)
                statusView.text = if (res.startsWith("OK:")) "日志导出完成" else "日志导出失败"
            }
        }
    }

    private fun disconnectAll() {
        cleanupNative()
        ble?.disconnect()
        resetConnection()
    }

    override fun writeBlocking(data: ByteArray): Boolean {
        val b = ble ?: return false
        return b.writeBlocking(data)
    }

    override fun onDeviceFound(name: String, address: String, rssi: Int) {
        runOnUiThread {
            if (devices.containsKey(address)) return@runOnUiThread
            devices[address] = name
            val button = Button(this).apply {
                text = "$name  $address  ($rssi dBm)"
                isAllCaps = false
                setOnClickListener { connectDevice(address) }
            }
            deviceContainer.addView(
                button,
                LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                ),
            )
        }
    }

    override fun onStatus(text: String) {
        runOnUiThread {
            statusView.text = text
            appendLog(text)
        }
    }

    override fun onGattReady() {
        runOnUiThread { startSession() }
    }

    override fun onDisconnected(reason: String) {
        runOnUiThread {
            appendLog(reason)
            cleanupNative()
            resetConnection()
        }
    }

    override fun onError(text: String) {
        runOnUiThread {
            statusView.text = text
            appendLog("错误: $text")
        }
    }
}
