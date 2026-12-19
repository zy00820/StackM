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
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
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
    @Volatile
    private var gattReady = false
    @Volatile
    private var closing = false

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
        gattReady = false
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
        gattReady = false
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
                gattReady = false
                listener.onDisconnected("连接已断开（status=$status）")
            }
        }

        @Suppress("DEPRECATION")
        @SuppressLint("MissingPermission")
        override fun onServicesDiscovered(g: BluetoothGatt, status: Int) {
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
            markReady()
            return
        }
        handler.postDelayed({
            if (!gattReady) markReady()
        }, 600)
    }

    private fun markReady() {
        if (gattReady || closing) return
        gattReady = true
        listener.onGattReady()
    }

    @Suppress("DEPRECATION")
    override fun writeBlocking(data: ByteArray) {
        val g = gatt ?: throw IllegalStateException("GATT 未连接")
        val c = txChar ?: throw IllegalStateException("写入特征 005F 未就绪")
        writeLock.withLock {
            val latch = CountDownLatch(1)
            writeLatch = latch
            lastWriteStatus = BluetoothGatt.GATT_SUCCESS
            try {
                val writeType =
                    if ((c.properties and BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE) != 0) {
                        BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE
                    } else {
                        BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
                    }
                val ok: Boolean = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    g.writeCharacteristic(c, data, writeType) == BluetoothStatusCodes.SUCCESS
                } else {
                    c.writeType = writeType
                    c.value = data
                    g.writeCharacteristic(c)
                }
                if (!ok) throw IllegalStateException("writeCharacteristic 返回 false")
                if (!latch.await(5, TimeUnit.SECONDS)) {
                    throw IllegalStateException("等待 onCharacteristicWrite 超时")
                }
                if (lastWriteStatus != BluetoothGatt.GATT_SUCCESS) {
                    throw IllegalStateException("GATT 写入失败 status=$lastWriteStatus")
                }
            } finally {
                writeLatch = null
            }
        }
    }
}
