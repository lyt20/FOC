/*
 * FOC - Freedom Of Communication
 * Copyright (C) 2026 lyt20
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Licensed under GNU AGPL v3.0 or later; see LICENSE for the full text.
 */

package com.foc.android.core

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.media.AudioAttributes
import android.os.Build
import android.provider.Settings
import android.util.Base64
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.app.Person
import androidx.core.content.ContextCompat
import androidx.core.graphics.drawable.IconCompat
import com.foc.android.R
import com.foc.android.ui.MainActivity
import org.json.JSONObject
import java.io.ByteArrayOutputStream

object NotificationHelper {
    // 换新通道 ID：Android 不允许把已创建通道的级别从低改高，
    // 旧安装里的 foc_messages 可能被创建成静默通道，必须用新通道才能横幅提醒。
    const val CHANNEL_MESSAGES = "foc_messages_v2"
    const val CHANNEL_SYNC = "foc_sync"
    const val CHANNEL_ERRORS = "foc_errors"
    // 前台服务通知：最低重要性、静音、无按钮；Android 13+ 可被用户划掉
    const val CHANNEL_SERVICE = "foc_service_v2"

    const val SERVICE_NOTIFICATION_ID = 1001
    private const val ERROR_NOTIFICATION_ID = 1002
    private const val SYNC_NOTIFICATION_ID = 1003
    private const val BATTERY_NOTIFICATION_ID = 1004
    private const val MESSAGE_ID_BASE = 2000

    fun createChannels(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        // 清理旧版本的前台服务通道，改用最低重要性的新通道
        try {
            manager.deleteNotificationChannel("foc_service")
        } catch (_: Exception) {
        }
        manager.createNotificationChannel(
            NotificationChannel(
                CHANNEL_SERVICE,
                context.getString(R.string.service_channel),
                NotificationManager.IMPORTANCE_MIN
            ).apply {
                description = "后台保活状态（可划掉）"
                setShowBadge(false)
                enableVibration(false)
                setSound(null, null)
                lockscreenVisibility = Notification.VISIBILITY_SECRET
            }
        )
        manager.createNotificationChannel(
            NotificationChannel(
                CHANNEL_MESSAGES,
                context.getString(R.string.message_channel),
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "联系人与群聊的新消息（横幅提醒）"
                enableVibration(true)
                enableLights(true)
                setShowBadge(true)
                lockscreenVisibility = Notification.VISIBILITY_PRIVATE
                setSound(
                    Settings.System.DEFAULT_NOTIFICATION_URI,
                    AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_NOTIFICATION)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                        .build()
                )
            }
        )
        // 清理历史静默通道，避免设置里出现两个消息通道
        try {
            manager.deleteNotificationChannel("foc_messages")
        } catch (_: Exception) {
        }
        manager.createNotificationChannel(
            NotificationChannel(
                CHANNEL_SYNC,
                context.getString(R.string.sync_channel),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "离线同步与文件传输进度"
                setShowBadge(false)
            }
        )
        manager.createNotificationChannel(
            NotificationChannel(
                CHANNEL_ERRORS,
                context.getString(R.string.error_channel),
                NotificationManager.IMPORTANCE_DEFAULT
            ).apply {
                description = "顶号、解锁与存储异常"
            }
        )
    }

    private fun contentIntent(context: Context): PendingIntent {
        val intent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        return PendingIntent.getActivity(
            context,
            0,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
    }

    /**
     * 前台服务保活通知：极简、静音、无按钮、非 ongoing。
     * Android 13+ 用户可以划掉它，服务仍继续运行；之后不再主动重发。
     */
    fun serviceNotification(context: Context): Notification {
        return NotificationCompat.Builder(context, CHANNEL_SERVICE)
            .setSmallIcon(R.drawable.ic_foc_stat)
            .setContentTitle(context.getString(R.string.app_name))
            .setContentText("正在后台接收消息")
            .setContentIntent(contentIntent(context))
            .setOngoing(false)
            .setSilent(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_MIN)
            .setVisibility(NotificationCompat.VISIBILITY_SECRET)
            .build()
    }

    fun showMessage(context: Context, event: JSONObject) {
        try {
            val nodeId = event.optString("node_id", "unknown")
            val title = event.optString("title", "新消息")
            val text = event.optString("text", "")
            val ts = event.optLong("ts_ms", System.currentTimeMillis())
            val person = Person.Builder().setName(title).apply {
                decodeAvatar(event.optString("avatar", ""))?.let {
                    setIcon(IconCompat.createWithBitmap(it))
                }
            }.build()

            val style = NotificationCompat.MessagingStyle(
                Person.Builder().setName("我").build()
            ).addMessage(text, ts, person)

            val notification = NotificationCompat.Builder(context, CHANNEL_MESSAGES)
                .setSmallIcon(R.drawable.ic_foc_stat)
                .setStyle(style)
                .setContentTitle(title)
                .setContentText(text)
                .setContentIntent(contentIntent(context))
                .setAutoCancel(true)
                .setCategory(NotificationCompat.CATEGORY_MESSAGE)
                .setPriority(NotificationCompat.PRIORITY_MAX)
                .setDefaults(NotificationCompat.DEFAULT_ALL)
                .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
                .setGroup(CHANNEL_MESSAGES)
                .build()

            val notificationId = MESSAGE_ID_BASE + (nodeId.hashCode() and 0x0FFF)
            if (NotificationManagerCompat.from(context).areNotificationsEnabled()) {
                NotificationManagerCompat.from(context).notify(notificationId, notification)
            }
        } catch (exc: Exception) {
            Log.w("FocNotify", "showMessage failed", exc)
        }
    }

    fun showError(context: Context, text: String) {
        val notification = NotificationCompat.Builder(context, CHANNEL_ERRORS)
            .setSmallIcon(R.drawable.ic_foc_stat)
            .setContentTitle(context.getString(R.string.app_name))
            .setContentText(text)
            .setContentIntent(contentIntent(context))
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .build()
        if (NotificationManagerCompat.from(context).areNotificationsEnabled()) {
            NotificationManagerCompat.from(context).notify(ERROR_NOTIFICATION_ID, notification)
        }
    }

    /** 未允许忽略电池优化时提示一次：Doze 会阻断后台轮询的网络。 */
    fun showBatteryHint(context: Context) {
        try {
            val intent = Intent(
                Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                android.net.Uri.parse("package:${context.packageName}")
            ).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK
            }
            val pending = PendingIntent.getActivity(
                context,
                2,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            val notification = NotificationCompat.Builder(context, CHANNEL_ERRORS)
                .setSmallIcon(R.drawable.ic_foc_stat)
                .setContentTitle(context.getString(R.string.app_name))
                .setContentText("后台收消息需要允许忽略电池优化，点击前往设置")
                .setContentIntent(pending)
                .setAutoCancel(true)
                .setPriority(NotificationCompat.PRIORITY_DEFAULT)
                .build()
            if (NotificationManagerCompat.from(context).areNotificationsEnabled()) {
                NotificationManagerCompat.from(context).notify(
                    BATTERY_NOTIFICATION_ID,
                    notification
                )
            }
        } catch (_: Exception) {
        }
    }

    fun showSync(context: Context, text: String) {
        val notification = NotificationCompat.Builder(context, CHANNEL_SYNC)
            .setSmallIcon(R.drawable.ic_foc_stat)
            .setContentTitle(context.getString(R.string.sync_channel))
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
        if (NotificationManagerCompat.from(context).areNotificationsEnabled()) {
            NotificationManagerCompat.from(context).notify(SYNC_NOTIFICATION_ID, notification)
        }
    }

    fun clearSync(context: Context) {
        NotificationManagerCompat.from(context).cancel(SYNC_NOTIFICATION_ID)
    }

    private fun decodeAvatar(value: String): Bitmap? {
        if (value.isBlank()) return null
        return try {
            val payload = if (value.startsWith("data:")) {
                value.substringAfter(',', "")
            } else {
                value
            }
            val bytes = Base64.decode(payload, Base64.DEFAULT)
            BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
        } catch (_: Exception) {
            null
        }
    }

    fun fallbackIcon(context: Context): Bitmap {
        val drawable = ContextCompat.getDrawable(context, R.drawable.ic_foc) ?: return Bitmap.createBitmap(
            1, 1, Bitmap.Config.ARGB_8888
        )
        val bitmap = Bitmap.createBitmap(
            drawable.intrinsicWidth.coerceAtLeast(1),
            drawable.intrinsicHeight.coerceAtLeast(1),
            Bitmap.Config.ARGB_8888
        )
        val canvas = Canvas(bitmap)
        drawable.setBounds(0, 0, canvas.width, canvas.height)
        drawable.draw(canvas)
        return bitmap
    }
}
