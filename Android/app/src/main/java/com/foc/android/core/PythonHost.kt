/*
 * FOC - Freedom Of Communication
 * Copyright (C) 2026 lyt20
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Licensed under GNU AGPL v3.0 or later; see LICENSE for the full text.
 */

package com.foc.android.core

import android.content.Context
import android.util.Log
import com.chaquo.python.Python
import com.chaquo.python.android.AndroidPlatform
import org.json.JSONObject

/**
 * Python 核心的唯一入口。
 *
 * 所有方法都在 :core 进程内调用；UI 进程通过 AIDL 间接访问。
 * Python 侧函数统一返回 JSON 字符串。
 */
object PythonHost {
    private const val TAG = "FocPythonHost"
    private val lock = Any()
    @Volatile
    private var initialized = false

    private fun module(context: Context) {
        synchronized(lock) {
            if (!initialized) {
                if (!Python.isStarted()) {
                    Python.start(AndroidPlatform(context.applicationContext))
                }
                initialized = true
            }
        }
    }

    private fun call(context: Context, name: String, vararg args: Any?): String {
        return try {
            module(context)
            val result = Python.getInstance()
                .getModule("android_host")
                .callAttr(name, *args)
            result.toString()
        } catch (exc: Exception) {
            Log.e(TAG, "python $name failed", exc)
            errorJson(exc.message ?: exc.javaClass.simpleName)
        }
    }

    private fun filesDir(context: Context): String = context.filesDir.absolutePath

    fun getStatus(context: Context): String =
        call(context, "status_for", filesDir(context))

    fun unlock(context: Context, password: String): String =
        call(context, "start", filesDir(context), password)

    fun createIdentity(context: Context, password: String): String =
        call(context, "create_identity", filesDir(context), password)

    fun lock(context: Context): String = call(context, "stop")

    fun changePassword(context: Context, oldPassword: String, newPassword: String): String =
        call(context, "change_password", filesDir(context), oldPassword, newPassword)

    fun setOnline(context: Context, online: Boolean): String =
        call(context, "set_online", online)

    fun relogin(context: Context): String = call(context, "relogin")

    fun sendText(context: Context, peer: String, text: String): String =
        call(context, "send_text", peer, text)

    fun sendFile(context: Context, peer: String, path: String, name: String): String =
        call(context, "send_file", peer, path, name)

    fun listContacts(context: Context): String = call(context, "list_contacts")

    fun identityInfo(context: Context): String =
        call(context, "identity_info", filesDir(context))

    fun importData(context: Context, zipPath: String, replace: Boolean): String =
        call(context, "import_data", filesDir(context), zipPath, replace)

    fun exportData(context: Context, zipPath: String): String =
        call(context, "export_data", filesDir(context), zipPath)

    fun networkChanged(context: Context) {
        try {
            call(context, "network_changed")
        } catch (_: Exception) {
        }
    }

    fun reconnectIfNeeded(context: Context) {
        try {
            call(context, "reconnect_if_needed")
        } catch (_: Exception) {
        }
    }

    fun webUrlFromStatus(statusJson: String): String {
        return try {
            JSONObject(statusJson).optString("web_url", "")
        } catch (_: Exception) {
            ""
        }
    }

    private fun errorJson(message: String): String {
        return JSONObject().put("ok", false).put("error", message).toString()
    }
}
