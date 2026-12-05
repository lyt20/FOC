/*
 * FOC - Freedom Of Communication
 * Copyright (C) 2026 lyt20
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Licensed under GNU AGPL v3.0 or later; see LICENSE for the full text.
 */

package com.foc.android.core

import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.util.Log
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.foc.android.R
import org.json.JSONObject
import java.util.concurrent.Executors

class CoreService : Service() {

    companion object {
        private const val TAG = "FocCoreService"

        /**
         * 启动核心服务：使用前台服务保证划掉任务后仍能收消息；
         * 通知为最低重要性、无按钮，Android 13+ 可手动划掉且不会自动弹回。
         */
        fun start(context: Context) {
            try {
                ContextCompat.startForegroundService(
                    context,
                    Intent(context, CoreService::class.java)
                )
            } catch (exc: Exception) {
                Log.w(TAG, "start core service failed", exc)
            }
        }
    }

    private val executor = Executors.newSingleThreadExecutor()
    @Volatile private var locked = true
    @Volatile private var online = false
    @Volatile private var preempted = false
    @Volatile private var lastStatus: String = "{}"
    /** 应用界面是否在前台；前台时新消息由界面实时展示，不再发系统通知。 */
    @Volatile private var uiVisible = false
    private var wakeLock: PowerManager.WakeLock? = null
    private var wifiLock: WifiManager.WifiLock? = null
    private val handler = Handler(Looper.getMainLooper())
    @Volatile private var lastConnections = -1

    /** 后台看门狗：连接意外静默断开时主动重新拨号。 */
    private val watchdog = object : Runnable {
        override fun run() {
            executor.execute {
                try {
                    if (!locked && online) {
                        val json = JSONObject(PythonHost.getStatus(applicationContext))
                        if (json.optBoolean("ok", false)) {
                            val count = json.optInt("connections", 0)
                            if (lastConnections > 0 && count <= 0) {
                                Log.i(TAG, "watchdog: connections dropped, reconnecting")
                                PythonHost.reconnectIfNeeded(applicationContext)
                            }
                            lastConnections = count
                        }
                    }
                } catch (_: Exception) {
                } finally {
                    handler.postDelayed(this, 30_000)
                }
            }
        }
    }

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            Log.i(TAG, "network available")
            executor.execute {
                try {
                    PythonHost.networkChanged(applicationContext)
                } catch (_: Exception) {
                }
            }
        }

        override fun onLost(network: Network) {
            Log.i(TAG, "network lost")
        }
    }

    private val binder = object : ICoreService.Stub() {
        override fun getStatus(): String = statusInternal()

        override fun unlock(password: String): String {
            val result = PythonHost.unlock(applicationContext, password)
            applyStatus(result)
            return result
        }

        override fun createIdentity(password: String): String {
            return PythonHost.createIdentity(applicationContext, password)
        }

        override fun lock(): String {
            val result = PythonHost.lock(applicationContext)
            locked = true
            online = false
            preempted = false
            lastStatus = result
            releaseNetworkLocks()
            NotificationHelper.clearSync(applicationContext)
            return result
        }

        override fun changePassword(oldPassword: String, newPassword: String): String {
            return PythonHost.changePassword(applicationContext, oldPassword, newPassword)
        }

        override fun setOnline(online: Boolean): String {
            val result = PythonHost.setOnline(applicationContext, online)
            if (isOk(result)) {
                this@CoreService.online = online
                preempted = false
                if (online) acquireNetworkLocks() else releaseNetworkLocks()
            }
            return result
        }

        override fun relogin(): String {
            val result = PythonHost.relogin(applicationContext)
            if (isOk(result)) {
                online = true
                preempted = false
                acquireNetworkLocks()
            }
            return result
        }

        override fun sendText(peer: String, text: String): String =
            PythonHost.sendText(applicationContext, peer, text)

        override fun sendFile(peer: String, path: String, name: String): String =
            PythonHost.sendFile(applicationContext, peer, path, name)

        override fun listContacts(): String = PythonHost.listContacts(applicationContext)

        override fun importData(zipPath: String): String =
            PythonHost.importData(applicationContext, zipPath, true)

        override fun exportData(zipPath: String): String =
            PythonHost.exportData(applicationContext, zipPath)

        override fun getWebUrl(): String = PythonHost.webUrlFromStatus(statusInternal())

        override fun setUiVisible(visible: Boolean) {
            uiVisible = visible
            if (visible) {
                if (!locked && online) acquireNetworkLocks() else releaseNetworkLocks()
            } else {
                // 后台保持节点连接，但释放常驻唤醒锁与低延迟 Wi-Fi 锁以省电
                releaseNetworkLocks()
                notifyBatteryHintIfNeeded()
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        NotificationHelper.createChannels(this)
        NativeBridge.attach(this)
        startForegroundInternal()
        registerNetworkCallback()
        handler.postDelayed(watchdog, 30_000)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        return START_STICKY
    }

    override fun onBind(intent: Intent?): IBinder = binder

    override fun onTaskRemoved(rootIntent: Intent?) {
        // 划掉最近任务后继续保持核心服务（前台服务保证不被轻易回收）
        try {
            ContextCompat.startForegroundService(
                applicationContext,
                Intent(applicationContext, CoreService::class.java)
            )
        } catch (_: Exception) {
        }
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        handler.removeCallbacks(watchdog)
        try {
            (getSystemService(ConnectivityManager::class.java))?.unregisterNetworkCallback(networkCallback)
        } catch (_: Exception) {
        }
        releaseNetworkLocks()
        try {
            PythonHost.lock(applicationContext)
        } catch (_: Exception) {
        }
        NativeBridge.detach(this)
        executor.shutdown()
        super.onDestroy()
    }

    /**
     * 后台保活：前台服务只保证进程优先级，Doze 仍可能冻结 CPU/网络。
     * 解锁后持有 PARTIAL_WAKE_LOCK；Wi-Fi 下再持有 low-latency Wi-Fi Lock，
     * 保证心跳、重连与消息接收在锁屏/后台继续运行。
     */
    private fun acquireNetworkLocks() {
        try {
            if (wakeLock == null) {
                val power = getSystemService(PowerManager::class.java)
                wakeLock = power?.newWakeLock(
                    PowerManager.PARTIAL_WAKE_LOCK,
                    "FOC:core"
                )?.apply {
                    setReferenceCounted(false)
                    acquire()
                }
            }
        } catch (exc: Exception) {
            Log.w(TAG, "acquire wake lock failed", exc)
        }
        try {
            if (wifiLock == null) {
                val wifi = applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
                val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    WifiManager.WIFI_MODE_FULL_LOW_LATENCY
                } else {
                    @Suppress("DEPRECATION")
                    WifiManager.WIFI_MODE_FULL_HIGH_PERF
                }
                wifiLock = wifi?.createWifiLock(mode, "FOC:wifi")?.apply {
                    setReferenceCounted(false)
                    acquire()
                }
            }
        } catch (exc: Exception) {
            Log.w(TAG, "acquire wifi lock failed", exc)
        }
    }

    private fun releaseNetworkLocks() {
        try {
            wakeLock?.let {
                if (it.isHeld) it.release()
            }
        } catch (_: Exception) {
        }
        wakeLock = null
        try {
            wifiLock?.let {
                if (it.isHeld) it.release()
            }
        } catch (_: Exception) {
        }
        wifiLock = null
    }

    // -- 后台省电提示 -----------------------------------------------------

    /** 没有忽略电池优化时，Doze 可能阻断后台联网，提示一次去开启。 */
    private fun notifyBatteryHintIfNeeded() {
        try {
            val power = getSystemService(PowerManager::class.java) ?: return
            if (power.isIgnoringBatteryOptimizations(packageName)) return
            val prefs = getSharedPreferences("foc", MODE_PRIVATE)
            if (prefs.getBoolean("battery_hint_shown", false)) return
            prefs.edit().putBoolean("battery_hint_shown", true).apply()
            NotificationHelper.showBatteryHint(this)
        } catch (_: Exception) {
        }
    }

    private fun startForegroundInternal() {
        val notification = NotificationHelper.serviceNotification(this)
        val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING or
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        ServiceCompat.startForeground(
            this,
            NotificationHelper.SERVICE_NOTIFICATION_ID,
            notification,
            type
        )
    }

    private fun registerNetworkCallback() {
        try {
            val manager = getSystemService(ConnectivityManager::class.java) ?: return
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                manager.registerDefaultNetworkCallback(networkCallback)
            }
        } catch (exc: Exception) {
            Log.w(TAG, "register network callback failed", exc)
        }
    }

    private fun statusInternal(): String {
        val current = PythonHost.getStatus(applicationContext)
        if (isOk(current)) {
            lastStatus = current
        }
        return lastStatus
    }

    private fun applyStatus(result: String) {
        lastStatus = result
        try {
            val json = JSONObject(result)
            if (json.optBoolean("ok", false)) {
                locked = json.optBoolean("locked", true)
                online = json.optBoolean("network_enabled", false)
                preempted = json.optBoolean("preempted", false)
                if (!locked) acquireNetworkLocks() else releaseNetworkLocks()
            } else {
                val message = json.optString("error", getString(R.string.unlock_failed))
                NotificationHelper.showError(this, message)
            }
        } catch (_: Exception) {
        }
    }

    private fun isOk(json: String): Boolean {
        return try {
            JSONObject(json).optBoolean("ok", false)
        } catch (_: Exception) {
            false
        }
    }

    // -- Python 事件回调 -------------------------------------------------

    fun onMessageEvent(event: JSONObject) {
        // 应用在前台时不调用系统通知：聊天界面已经通过 SSE 实时展示新消息
        if (uiVisible) return
        NotificationHelper.showMessage(this, event)
    }

    fun onFileEvent(event: JSONObject) {
        val payload = event.optJSONObject("payload") ?: return
        val status = payload.optString("status", "")
        val name = payload.optString("name", "文件")
        if (status == "complete") {
            NotificationHelper.showSync(this, "文件已接收：$name")
        } else if (status == "failed") {
            NotificationHelper.showError(this, "文件传输失败：$name")
        }
    }

    fun onOfflineProgress(event: JSONObject) {
        val tasks = event.optJSONArray("tasks")
        val count = tasks?.length() ?: 0
        if (count > 0) {
            NotificationHelper.showSync(this, "离线同步进行中：$count 个任务")
        } else {
            NotificationHelper.clearSync(this)
        }
    }

    fun onSessionPreempted() {
        preempted = true
        online = false
        releaseNetworkLocks()
        NotificationHelper.showError(this, "账号已在其他设备登录，点击重新登录")
    }

    fun onStarted(status: JSONObject?) {
        if (status != null) {
            lastStatus = status.toString()
            locked = status.optBoolean("locked", false)
            online = status.optBoolean("network_enabled", false)
            preempted = status.optBoolean("preempted", false)
            if (!locked) acquireNetworkLocks() else releaseNetworkLocks()
        }
    }

    fun onLocked() {
        locked = true
        online = false
        preempted = false
        releaseNetworkLocks()
        NotificationHelper.clearSync(this)
    }

    fun onCoreError(message: String) {
        NotificationHelper.showError(this, message.ifBlank { "核心运行异常" })
    }
}
