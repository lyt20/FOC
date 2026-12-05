/*
 * FOC - Freedom Of Communication
 * Copyright (C) 2026 lyt20
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Licensed under GNU AGPL v3.0 or later; see LICENSE for the full text.
 */

package com.foc.android.core

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != Intent.ACTION_BOOT_COMPLETED) return
        val prefs = context.getSharedPreferences("foc_settings", Context.MODE_PRIVATE)
        if (!prefs.getBoolean("boot_start", false)) return
        try {
            CoreService.start(context)
        } catch (exc: Exception) {
            Log.w("FocBoot", "start core service failed", exc)
        }
    }
}
