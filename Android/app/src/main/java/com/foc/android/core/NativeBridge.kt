/*
 * FOC - Freedom Of Communication
 * Copyright (C) 2026 lyt20
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Licensed under GNU AGPL v3.0 or later; see LICENSE for the full text.
 */

package com.foc.android.core

import android.util.Log
import org.json.JSONObject

/**
 * Python -> Kotlin 的静态桥。
 *
 * Python 侧通过 Chaquopy 的 jclass("com.foc.android.core.NativeBridge") 调用；
 * 所有方法都必须保持 @JvmStatic，且不能抛出异常到 Python。
 */
object NativeBridge {
    private const val TAG = "FocBridge"

    @Volatile
    private var service: CoreService? = null

    @JvmStatic
    fun attach(coreService: CoreService) {
        service = coreService
    }

    @JvmStatic
    fun detach(coreService: CoreService) {
        if (service === coreService) {
            service = null
        }
    }

    @JvmStatic
    fun onEvent(json: String) {
        try {
            val obj = JSONObject(json)
            when (obj.optString("type")) {
                "message" -> service?.onMessageEvent(obj)
                "file" -> service?.onFileEvent(obj)
                "offline_progress" -> service?.onOfflineProgress(obj)
                "session_preempted" -> service?.onSessionPreempted()
                "started" -> service?.onStarted(obj.optJSONObject("status"))
                "locked" -> service?.onLocked()
                "error" -> service?.onCoreError(obj.optString("message"))
                else -> Log.d(TAG, "event: ${obj.optString("type")}")
            }
        } catch (exc: Exception) {
            Log.w(TAG, "onEvent failed", exc)
        }
    }

    @JvmStatic
    fun onLog(message: String) {
        Log.i(TAG, message)
    }
}
