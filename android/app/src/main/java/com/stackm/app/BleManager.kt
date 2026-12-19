package com.stackm.app

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.util.Log
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

class BleManager(
    private val context: Context,
    private val listener: Listener,
) : BleWriteCallback {

    interface Listener {
        fun onDeviceFound(name: String, address: String, rssi: Int)
        fun onStatus(text: String)
        fun onGattReady()
        fun onDisconnected(reason: String)
        fun onError(text: String)
    }

    companion object {
        private const val TAG = "StackM"
        val SERVICE_UUID: UUID = UUID.fromString("0000fe95-0000-1000-8000-00805f9b34fb")
        val CHAR_RX_UUID: UUID = UUID.fromString("0000005e-0000-1000-8000-00805f9b34fb")
        val CHAR_TX_UUID: UUID = UUID.fromString("0000005f-0000-1000-8000-00805f9b34fb")
        val CCCD_UUID: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
    }

    @Volatile
    var nativeHandle: Long = 0

    private val bluetoothManager =
        context.getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager
    private val adapter: BluetoothAdapter? = bluetoothManager.adapter
    private var scanner: BluetoothLeScanner? = null
    private var scanning = false

    private var gatt: BluetoothGatt? = null
    private var rxChar: BluetoothGattCharacteristic? = null
    private var txChar: BluetoothGattCharacteristic? = null

    private val writeLock = ReentrantLock()
    @Volatile
    private var writeLatch: CountDownLatch? = null
    @Volatile
    private var lastWriteStatus: Int = BluetoothGatt.GATT_SUCCESS

    private val handler = Handler(Looper.getMainLooper())
    private val readyNotified = AtomicBoolean(false)
    @Volatile
    private var closing = false

    private val readyFallback = Runnable {
        Log.i(TAG, "markReady from fallback timer")
        markReady()
    }

    fun isBluetoothEnabled(): Boolean = adapter?.isEnabled == true

    private val scanCallback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult?) {
            val device = result?.device ?: return
            val name = try {
                device.name
            } catch (e: SecurityException) {
                null
            }
            if (name.isNullOrEmpty()) return
            listener.onDeviceFound(name, device.address, result.rssi)
        }

        override fun onScanFailed(errorCode: Int) {
            scanning = false
            listener.onError("BLE 扫描失败，错误码 $errorCode")
        }
    }

    @SuppressLint("MissingPermission")
    fun startScan() {
        val a = adapter
        if (a == null) {
            listener.onError("此设备不支持蓝牙")
            return
        }
        if (!a.isEnabled) {
            listener.onError("请先打开蓝牙")
            return
        }
        if (scanning) return
        val s = a.bluetoothLeScanner
        if (s == null) {
            listener.onError("无法获取 BLE 扫描器")
            return
        }
        scanner = s
        val settings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .build()
        try {
            s.startScan(null, settings, scanCallback)
            scanning = true
            listener.onStatus("正在扫描 BLE 设备...")
        } catch (e: SecurityException) {
            listener.onError("缺少蓝牙扫描权限: ${e.message}")
        } catch (e: Exception) {
            listener.onError("启动扫描失败: ${e.message}")
        }
    }

    @SuppressLint("MissingPermission")
    fun stopScan() {
        if (!scanning) return
        scanning = false
        try {
            scanner?.stopScan(scanCallback)
        } catch (_: Exception) {
        }
    }

    @SuppressLint("MissingPermission")
    fun connect(address: String) {
        val a = adapter
        if (a == null) {
            listener.onError("此设备不支持蓝牙")
            return
        }
        stopScan()
        val device: BluetoothDevice = try {
            a.getRemoteDevice(address)
        } catch (e: IllegalArgumentException) {
            listener.onError("设备地址无效: $address")
            return
        }
        closing = false
        readyNotified.set(false)
        rxChar = null
        txChar = null
        listener.onStatus("正在连接 $address ...")
        gatt = try {
            device.connectGatt(context, false, gattCallback, BluetoothDevice.TRANSPORT_LE)
        } catch (e: SecurityException) {
            listener.onError("缺少蓝牙连接权限: ${e.message}")
            null
        }
        if (gatt == null) {
            listener.onError("connectGatt 失败")
        }
    }

    @SuppressLint("MissingPermission")
    fun disconnect() {
        stopScan()
        closing = true
        readyNotified.set(false)
        handler.removeCallbacks(readyFallback)
        val g = gatt
        gatt = null
        rxChar = null
        txChar = null
        if (g != null) {
            try {
                g.disconnect()
            } catch (_: Exception) {
            }
            try {
                g.close()
            } catch (_: Exception) {
            }
        }
        listener.onStatus("已断开连接")
    }

    private val gattCallback = object : BluetoothGattCallback() {
        @SuppressLint("MissingPermission")
        override fun onConnectionStateChange(g: BluetoothGatt, status: Int, newState: Int) {
            try {
                if (newState == BluetoothProfile.STATE_CONNECTED) {
                    listener.onStatus("GATT 已连接，正在发现服务...")
                    g.discoverServices()
                } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                    if (g === gatt) {
                        gatt = null
                        rxChar = null
                        txChar = null
                    }
                    try {
                        g.close()
                    } catch (_: Exception) {
                    }
                    readyNotified.set(false)
                    handler.removeCallbacks(readyFallback)
                    listener.onDisconnected("连接已断开（status=$status）")
                }
            } catch (t: Throwable) {
                Log.e(TAG, "onConnectionStateChange 异常", t)
                listener.onError("GATT 连接回调异常: ${t.message}")
            }
        }

        @Suppress("DEPRECATION")
        @SuppressLint("MissingPermission")
        override fun onServicesDiscovered(g: BluetoothGatt, status: Int) {
            try {
            if (status != BluetoothGatt.GATT_SUCCESS) {
                listener.onError("GATT 服务发现失败: status=$status")
                return
            }
            val service = g.getService(SERVICE_UUID)
            val chars = service?.characteristics
            val rx = chars?.firstOrNull { it.uuid == CHAR_RX_UUID }
            val tx = chars?.firstOrNull { it.uuid == CHAR_TX_UUID }
            if (rx == null || tx == null) {
                listener.onError("设备没有 FE95 的 005E/005F 特征（可能不是 Vela V2 机型，或固件未启用 V2 通道）")
                disconnect()
                return
            }
            rxChar = rx
            txChar = tx
            g.setCharacteristicNotification(rx, true)
            listener.onStatus("找到 FE95 通道，开启通知...")
            val cccd = rx.getDescriptor(CCCD_UUID)
            if (cccd == null) {
                requestMtuAndReady(g)
                return
            }
            val ok: Boolean = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                g.writeDescriptor(cccd, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE) == BluetoothStatusCodes.SUCCESS
            } else {
                cccd.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
                g.writeDescriptor(cccd)
            }
            if (!ok) {
                listener.onStatus("通知描述符写入返回 false，继续尝试...")
                requestMtuAndReady(g)
            }
            } catch (t: Throwable) {
                Log.e(TAG, "onServicesDiscovered 异常", t)
                listener.onError("GATT 服务发现回调异常: ${t.message}")
            }
        }

        override fun onDescriptorWrite(
            g: BluetoothGatt,
            descriptor: BluetoothGattDescriptor,
            status: Int,
        ) {
            if (descriptor.uuid == CCCD_UUID) {
                listener.onStatus("通知已开启（status=$status），协商 MTU...")
                requestMtuAndReady(g)
            }
        }

        override fun onMtuChanged(g: BluetoothGatt, mtu: Int, status: Int) {
            listener.onStatus("MTU = $mtu")
            handler.removeCallbacks(readyFallback)
            Log.i(TAG, "markReady from onMtuChanged")
            markReady()
        }

        override fun onCharacteristicChanged(
            g: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray,
        ) {
            handleNotification(characteristic, value)
        }

        @Suppress("DEPRECATION")
        override fun onCharacteristicChanged(
            g: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
        ) {
            val value = characteristic.value ?: return
            handleNotification(characteristic, value)
        }

        override fun onCharacteristicWrite(
            g: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            status: Int,
        ) {
            if (characteristic.uuid == CHAR_TX_UUID) {
                lastWriteStatus = status
                writeLatch?.countDown()
            }
        }
    }

    private fun handleNotification(characteristic: BluetoothGattCharacteristic, value: ByteArray) {
        if (characteristic.uuid != CHAR_RX_UUID) return
        val handle = nativeHandle
        if (handle != 0L) {
            NativeBridge.nativePushData(handle, value)
        }
    }

    @SuppressLint("MissingPermission")
    private fun requestMtuAndReady(g: BluetoothGatt) {
        val requested = try {
            g.requestMtu(247)
        } catch (_: Exception) {
            false
        }
        if (!requested) {
            Log.i(TAG, "requestMtu 返回 false，直接 markReady")
            markReady()
            return
        }
        handler.removeCallbacks(readyFallback)
        handler.postDelayed(readyFallback, 800)
    }

    private fun markReady() {
        if (closing) return
        if (!readyNotified.compareAndSet(false, true)) {
            Log.i(TAG, "markReady 已触发过，忽略重复调用")
            return
        }
        listener.onGattReady()
    }

    @Suppress("DEPRECATION")
    override fun writeBlocking(data: ByteArray): Boolean {
        val g = gatt ?: return false
        val c = txChar ?: return false
        writeLock.withLock {
            try {
                val hasWrite = (c.properties and BluetoothGattCharacteristic.PROPERTY_WRITE) != 0
                val hasWriteNoResponse =
                    (c.properties and BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE) != 0
                if (!hasWrite && !hasWriteNoResponse) {
                    Log.e(TAG, "005F 特征不可写")
                    return false
                }
                // 优先用带响应的写，能拿到 onCharacteristicWrite；只有设备仅支持无响应写时才用 NO_RESPONSE。
                val writeType = if (hasWrite) {
                    BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
                } else {
                    BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE
                }
                val deadline = System.currentTimeMillis() + 4000
                while (System.currentTimeMillis() < deadline) {
                    if (gatt !== g) return false
                    val latch = CountDownLatch(1)
                    writeLatch = latch
                    lastWriteStatus = BluetoothGatt.GATT_SUCCESS
                    val accepted: Boolean = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        g.writeCharacteristic(c, data, writeType) == BluetoothStatusCodes.SUCCESS
                    } else {
                        c.writeType = writeType
                        c.value = data
                        g.writeCharacteristic(c)
                    }
                    if (accepted) {
                        if (writeType == BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE) {
                            // 无响应写不保证回调 onCharacteristicWrite，给 BLE 栈一点时间即可。
                            Thread.sleep(8)
                            return true
                        }
                        if (!latch.await(2, TimeUnit.SECONDS)) {
                            Log.e(TAG, "等待 onCharacteristicWrite 超时")
                            return false
                        }
                        if (lastWriteStatus != BluetoothGatt.GATT_SUCCESS) {
                            Log.e(TAG, "GATT 写入失败 status=$lastWriteStatus")
                            return false
                        }
                        return true
                    }
                    // 可能 GATT 正忙（MTU/描述符操作尚未结束），短暂等待后重试
                    writeLatch = null
                    Thread.sleep(25)
                }
                Log.e(TAG, "GATT 写入重试超时（设备忙）")
                return false
            } catch (t: Throwable) {
                Log.e(TAG, "writeBlocking 异常: ${t.message}", t)
                return false
            } finally {
                writeLatch = null
            }
        }
    }
}
