/*
 * FOC - Freedom Of Communication
 * Copyright (C) 2026 lyt20
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Licensed under GNU AGPL v3.0 or later; see LICENSE for the full text.
 */

package com.foc.android.ui

import android.webkit.JavascriptInterface

/** WebView -> Android 的最小桥；只暴露给本地页面。 */
class FocJsBridge(private val activity: MainActivity) {

    @JavascriptInterface
    fun isAndroid(): Boolean = true

    @JavascriptInterface
    fun saveFile(url: String, name: String) {
        activity.saveFile(url, name)
    }

    @JavascriptInterface
    fun saveMedia(url: String, name: String, kind: String) {
        activity.saveMediaToGallery(url, name, kind)
    }

    @JavascriptInterface
    fun shareFile(url: String, name: String) {
        activity.shareFile(url, name)
    }

    @JavascriptInterface
    fun shareText(text: String) {
        activity.shareText(text)
    }

    @JavascriptInterface
    fun openExternal(url: String) {
        activity.openExternal(url)
    }

    @JavascriptInterface
    fun setTheme(dark: Boolean) {
        activity.applyWebTheme(dark)
    }

    @JavascriptInterface
    fun setChromeDim(dimmed: Boolean) {
        activity.setChromeDim(dimmed)
    }

    @JavascriptInterface
    fun setChromeMedia(open: Boolean) {
        activity.setChromeMedia(open)
    }

    @JavascriptInterface
    fun lock() {
        activity.lockNow()
    }

    @JavascriptInterface
    fun requestBatteryOptimization() {
        activity.requestBatteryOptimization()
    }

    @JavascriptInterface
    fun requestNotificationPermission() {
        activity.requestNotificationPermission()
    }

    /** 请求系统麦克风权限（语音条）；结果通过 window.FocMicPermission(granted) 回传。 */
    @JavascriptInterface
    fun requestMicPermission() {
        activity.requestMicPermission()
    }

    /** 原生录音开始；返回 false 表示没权限或麦克风不可用。 */
    @JavascriptInterface
    fun startVoice(): Boolean = activity.startVoiceRecording()

    /** 原生录音停止；WAV（base64）经 window.FocVoiceResult(json) 回传。 */
    @JavascriptInterface
    fun stopVoice() {
        activity.stopVoiceRecording()
    }

    /** 放弃本次录音并删除临时文件。 */
    @JavascriptInterface
    fun cancelVoice() {
        activity.cancelVoiceRecording()
    }

    @JavascriptInterface
    fun toast(message: String) {
        activity.showToast(message)
    }

    @JavascriptInterface
    fun reload() {
        activity.reloadWeb()
    }

    @JavascriptInterface
    fun importData() {
        activity.requestImportData()
    }

    @JavascriptInterface
    fun exportData() {
        activity.requestExportData()
    }

    /** 生成包含身份卡数据的二维码并展示。 */
    @JavascriptInterface
    fun showQrCode(text: String) {
        activity.showQrCode(text)
    }

    /** 打开扫码界面；结果通过 window.FocMobileOnQrResult 回传当前页面。 */
    @JavascriptInterface
    fun scanQrCode() {
        activity.scanQrCode()
    }
}
