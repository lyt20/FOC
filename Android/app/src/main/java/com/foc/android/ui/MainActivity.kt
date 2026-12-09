/*
 * FOC - Freedom Of Communication
 * Copyright (C) 2026 lyt20
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Licensed under GNU AGPL v3.0 or later; see LICENSE for the full text.
 */

package com.foc.android.ui

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.app.AlertDialog
import android.app.Dialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ComponentName
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.os.IBinder
import android.os.PowerManager
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.util.Log
import android.view.Gravity
import android.view.KeyEvent
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.view.animation.DecelerateInterpolator
import android.webkit.ConsoleMessage
import android.webkit.DownloadListener
import android.webkit.PermissionRequest
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.OnBackPressedCallback
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import com.foc.android.R
import com.foc.android.core.CoreService
import com.foc.android.core.ICoreService
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.common.BitMatrix
import com.google.zxing.qrcode.QRCodeWriter
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

class MainActivity : AppCompatActivity() {

    companion object {
        private const val TAG = "FocMain"
        private const val MAX_SHARE_BYTES = 50L * 1024 * 1024
    }

    private lateinit var root: FrameLayout
    private lateinit var webView: WebView
    private lateinit var loadingView: TextView
    private lateinit var jsBridge: FocJsBridge

    private val executor = Executors.newSingleThreadExecutor()
    private val statusLoading = AtomicBoolean(false)
    private val shareProcessing = AtomicBoolean(false)

    private var service: ICoreService? = null
    private var bound = false
    private var webUrl: String? = null
    private var localPort = -1
    private var unlockLaunched = false
    private var notificationAsked = false
    private var batteryPromptShown = false
    private var webThemeDark = false
    private var chromeDimmed = false
    private var chromeMedia = false
    private var voiceRecorder: VoiceRecorder? = null

    private var pendingFileCallback: ValueCallback<Array<Uri>>? = null
    private var pendingDownloadUrl: String? = null
    private var pendingDownloadName: String? = null
    private var pendingExportFile: File? = null
    private var pendingShareText: String? = null
    private var pendingShareFile: File? = null
    private var pendingShareFileName: String? = null
    private var pendingMediaUrl: String? = null
    private var pendingMediaName: String? = null
    private var pendingMediaKind: String? = null

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            service = ICoreService.Stub.asInterface(binder)
            bound = true
            try {
                service?.setUiVisible(true)
            } catch (_: Exception) {
            }
            refreshStatus()
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            service = null
            bound = false
        }
    }

    private val unlockLauncher: ActivityResultLauncher<Intent> =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            unlockLaunched = false
            if (result.resultCode == Activity.RESULT_OK) {
                refreshStatus()
            } else {
                finish()
            }
        }

    private val fileChooserLauncher: ActivityResultLauncher<Intent> =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            val callback = pendingFileCallback
            pendingFileCallback = null
            if (callback == null) return@registerForActivityResult
            if (result.resultCode != Activity.RESULT_OK) {
                callback.onReceiveValue(null)
                return@registerForActivityResult
            }
            val data = result.data
            val uris: Array<Uri>? = when {
                data?.clipData != null -> {
                    val clip = data.clipData!!
                    Array(clip.itemCount) { clip.getItemAt(it).uri }
                }
                data?.data != null -> arrayOf(data.data!!)
                else -> null
            }
            callback.onReceiveValue(uris)
        }

    private val createDocLauncher: ActivityResultLauncher<String> =
        registerForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
            val url = pendingDownloadUrl
            val name = pendingDownloadName
            pendingDownloadUrl = null
            pendingDownloadName = null
            if (uri == null || url == null) return@registerForActivityResult
            downloadToUri(url, uri, name ?: "foc-file")
        }

    private val notificationLauncher: ActivityResultLauncher<String> =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            if (!granted) {
                showToast(getString(R.string.notification_permission_hint))
            }
        }

    /** 语音条录制：系统麦克风权限结果回传给网页（window.FocMicPermission）。 */
    private val micLauncher: ActivityResultLauncher<String> =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            notifyMicPermission(granted)
        }

    private val storageLauncher: ActivityResultLauncher<String> =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            val url = pendingMediaUrl
            val name = pendingMediaName
            val kind = pendingMediaKind
            pendingMediaUrl = null
            pendingMediaName = null
            pendingMediaKind = null
            if (granted && url != null && name != null && kind != null) {
                runMediaSave(url, name, kind)
            } else if (!granted) {
                showToast("需要存储权限才能保存到相册")
            }
        }

    private val importDocLauncher: ActivityResultLauncher<Array<String>> =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri != null) importFromUri(uri)
        }

    private val exportDocLauncher: ActivityResultLauncher<String> =
        registerForActivityResult(ActivityResultContracts.CreateDocument("application/zip")) { uri ->
            val file = pendingExportFile
            pendingExportFile = null
            if (uri == null || file == null) {
                file?.delete()
                return@registerForActivityResult
            }
            executor.execute {
                try {
                    contentResolver.openOutputStream(uri).use { output ->
                        if (output == null) throw IllegalStateException("无法写入目标文件")
                        file.inputStream().use { input -> input.copyTo(output, 64 * 1024) }
                    }
                    runOnUiThread { showToast("备份已导出") }
                } catch (exc: Exception) {
                    runOnUiThread { showToast("导出失败：${exc.message}") }
                } finally {
                    file.delete()
                }
            }
        }

    /** 扫码结果回传：把二维码中的身份卡交给 Web 层复用现有添加联系人流程。 */
    private val qrScanLauncher: ActivityResultLauncher<Intent> =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            val text = result.data?.getStringExtra(QrScanActivity.EXTRA_QR_TEXT)
            if (!text.isNullOrBlank()) {
                webView.evaluateJavascript(
                    "if(window.FocMobileOnQrResult){window.FocMobileOnQrResult(" +
                        JSONObject.quote(text) + ");}",
                    null
                )
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        WindowCompat.setDecorFitsSystemWindows(window, false)
        window.addFlags(WindowManager.LayoutParams.FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            window.isStatusBarContrastEnforced = false
            window.isNavigationBarContrastEnforced = false
        }
        root = FrameLayout(this)
        root.setBackgroundColor(chromeBackground())
        webView = WebView(this)
        root.addView(
            webView,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
        )
        loadingView = TextView(this).apply {
            text = "正在启动 FOC…"
            textSize = 15f
            gravity = android.view.Gravity.CENTER
            setTextColor(mutedColor())
            visibility = View.GONE
            setOnClickListener { refreshStatus() }
        }
        root.addView(
            loadingView,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
        )
        setContentView(root)
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                handleBack()
            }
        })
        applyInsets()
        configureWebView()
        jsBridge = FocJsBridge(this)
        webView.addJavascriptInterface(jsBridge, "FocAndroid")
        applyWebTheme(isNightMode())
        showLoading("正在启动 FOC…")

        CoreService.start(this)
        bindService(Intent(this, CoreService::class.java), connection, Context.BIND_AUTO_CREATE)
        handleShareIntent(intent)
    }

    override fun onResume() {
        super.onResume()
        webView.onResume()
        try {
            if (bound) service?.setUiVisible(true)
        } catch (_: Exception) {
        }
        if (bound && webUrl == null) {
            refreshStatus()
        }
    }

    override fun onStart() {
        super.onStart()
        try {
            if (bound) service?.setUiVisible(true)
        } catch (_: Exception) {
        }
    }

    override fun onStop() {
        try {
            if (bound) service?.setUiVisible(false)
        } catch (_: Exception) {
        }
        super.onStop()
    }

    override fun onPause() {
        webView.onPause()
        super.onPause()
    }

    override fun onDestroy() {
        if (bound) {
            try {
                unbindService(connection)
            } catch (_: Exception) {
            }
            bound = false
        }
        try {
            webView.removeJavascriptInterface("FocAndroid")
            webView.destroy()
        } catch (_: Exception) {
        }
        executor.shutdown()
        super.onDestroy()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleShareIntent(intent)
    }

    private fun handleBack() {
        webView.evaluateJavascript(
            "(window.FocBack && window.FocBack()) ? '1' : '0'"
        ) { value ->
            if (value != null && value.contains("1")) {
                return@evaluateJavascript
            }
            finish()
        }
    }

    private fun configureWebView() {
        val settings = webView.settings
        settings.javaScriptEnabled = true
        settings.domStorageEnabled = true
        settings.databaseEnabled = true
        settings.allowFileAccess = false
        settings.allowContentAccess = false
        @Suppress("DEPRECATION")
        settings.allowFileAccessFromFileURLs = false
        @Suppress("DEPRECATION")
        settings.allowUniversalAccessFromFileURLs = false
        settings.javaScriptCanOpenWindowsAutomatically = false
        settings.setSupportMultipleWindows(false)
        settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
        settings.cacheMode = WebSettings.LOAD_DEFAULT
        settings.textZoom = 100
        settings.setSupportZoom(false)
        settings.builtInZoomControls = false
        settings.displayZoomControls = false
        settings.mediaPlaybackRequiresUserGesture = true
        settings.setGeolocationEnabled(false)
        settings.userAgentString = settings.userAgentString + " FOCAndroid/1.0"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            settings.safeBrowsingEnabled = true
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            webView.setRendererPriorityPolicy(WebView.RENDERER_PRIORITY_IMPORTANT, true)
        }
        // 永不开启 WebView 远程调试：避免 debug 包被 ADB/DevTools 读取页面 DOM 与令牌
        WebView.setWebContentsDebuggingEnabled(false)
        webView.setBackgroundColor(themeBackground())

        webView.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(
                view: WebView?,
                request: WebResourceRequest?
            ): Boolean {
                val url = request?.url ?: return false
                if (isLocalUrl(url.toString()) || url.scheme == "about") {
                    return false
                }
                openExternal(url.toString())
                return true
            }

            override fun onPageFinished(view: WebView?, url: String?) {
                super.onPageFinished(view, url)
                hideLoading()
                view?.evaluateJavascript(
                    "window.FocAndroidReady=true; if(window.FocMobileInit){window.FocMobileInit();}",
                    null
                )
                requestNotificationPermissionOnce()
            }

            override fun onPageCommitVisible(view: WebView?, url: String?) {
                super.onPageCommitVisible(view, url)
                hideLoading()
            }

            override fun onReceivedError(
                view: WebView?,
                request: WebResourceRequest?,
                error: WebResourceError?
            ) {
                super.onReceivedError(view, request, error)
                if (request?.isForMainFrame == true) {
                    showLoading("界面加载失败：${error?.description ?: "未知错误"}\n点击重试")
                }
            }
        }

        webView.webChromeClient = object : WebChromeClient() {
            override fun onShowFileChooser(
                webView: WebView?,
                filePathCallback: ValueCallback<Array<Uri>>?,
                fileChooserParams: FileChooserParams?
            ): Boolean {
                pendingFileCallback?.onReceiveValue(null)
                pendingFileCallback = filePathCallback
                val intent = try {
                    fileChooserParams?.createIntent()
                } catch (_: Exception) {
                    null
                } ?: Intent(Intent.ACTION_GET_CONTENT).apply { type = "*/*" }
                intent.addCategory(Intent.CATEGORY_OPENABLE)
                if (fileChooserParams?.mode == FileChooserParams.MODE_OPEN_MULTIPLE) {
                    intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
                }
                return try {
                    fileChooserLauncher.launch(Intent.createChooser(intent, "选择文件"))
                    true
                } catch (exc: Exception) {
                    pendingFileCallback = null
                    filePathCallback?.onReceiveValue(null)
                    false
                }
            }

            override fun onPermissionRequest(request: PermissionRequest?) {
                if (request == null) return
                // 只放行麦克风（语音条录制）；摄像头等仍拒绝，扫码统一走原生界面
                val wantsMic = request.resources.any {
                    it == PermissionRequest.RESOURCE_AUDIO_CAPTURE
                }
                if (wantsMic && hasMicPermission()) {
                    request.grant(arrayOf(PermissionRequest.RESOURCE_AUDIO_CAPTURE))
                } else {
                    // 系统尚未授权：本次拒绝并补发一次系统权限申请，用户允许后再按即可
                    request.deny()
                    if (wantsMic) requestMicPermission()
                }
            }

            override fun onConsoleMessage(message: ConsoleMessage?): Boolean {
                Log.d(TAG, "console: ${message?.message()}")
                return true
            }
        }

        webView.setDownloadListener(
            DownloadListener { url, _, _, _, _ ->
                saveFile(url, guessName(url))
            }
        )
    }

    private fun applyInsets() {
        ViewCompat.setOnApplyWindowInsetsListener(root) { view, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or
                    WindowInsetsCompat.Type.displayCutout()
            )
            val ime = insets.getInsets(WindowInsetsCompat.Type.ime())
            // 本 Activity 是 edge-to-edge（setDecorFitsSystemWindows(false)），
            // IME 以 insets 形式派发，manifest 的 adjustResize 不会替内容区让出空间：
            // 这里按 ime.bottom 给根布局加底部 padding，是让输入框顶到键盘上方的唯一机制。
            // 之前的「瞬移到两倍键盘高度」来自 mobile.js 的 FLIP 位移注入（已移除），
            // 不再叠加任何 transform，padding 随 IME 动画平滑变化即可，不会闪烁。
            val bottom = maxOf(bars.bottom, ime.bottom)
            view.setPadding(bars.left, bars.top, bars.right, bottom)
            insets
        }
    }

    private fun refreshStatus() {
        val svc = service ?: return
        if (!statusLoading.compareAndSet(false, true)) return
        showLoading("正在读取核心状态…")
        executor.execute {
            val result = try {
                svc.getStatus()
            } catch (exc: Exception) {
                JSONObject().put("ok", false)
                    .put("error", exc.message ?: "状态读取失败")
                    .toString()
            }
            runOnUiThread {
                statusLoading.set(false)
                handleStatus(result)
            }
        }
    }

    private fun handleStatus(result: String) {
        val json = try {
            JSONObject(result)
        } catch (_: Exception) {
            showLoading("核心状态无效\n点击重试")
            return
        }
        if (!json.optBoolean("ok", false)) {
            showLoading("核心状态读取失败：${json.optString("error", "未知错误")}\n点击重试")
            return
        }
        val running = json.optBoolean("running", false)
        val hasIdentity = json.optBoolean("has_identity", true)
        if (!hasIdentity) {
            launchUnlock(create = true)
            return
        }
        if (!running) {
            launchUnlock(create = false)
            return
        }
        val url = json.optString("web_url", "")
        if (url.isBlank()) {
            showLoading("核心已启动，但未获取到界面地址\n点击重试")
            return
        }
        when (json.optString("theme", "system")) {
            "dark" -> applyWebTheme(true)
            "light" -> applyWebTheme(false)
            else -> applyWebTheme(isNightMode())
        }
        webUrl = url
        localPort = Uri.parse(url).port
        maybePromptBatteryOptimization()
        if (webView.url != url) {
            webView.loadUrl(url)
        } else {
            hideLoading()
        }
        processPendingShare()
    }

    private fun launchUnlock(create: Boolean) {
        if (unlockLaunched) return
        unlockLaunched = true
        showLoading(if (create) "请创建身份…" else "请解锁身份…")
        val intent = Intent(this, UnlockActivity::class.java)
            .putExtra(UnlockActivity.EXTRA_CREATE, create)
        unlockLauncher.launch(intent)
    }

    private fun showLoading(text: String) {
        loadingView.text = text
        loadingView.visibility = View.VISIBLE
        webView.visibility = View.GONE
    }

    private fun hideLoading() {
        loadingView.visibility = View.GONE
        webView.visibility = View.VISIBLE
    }

    // -- 分享入口 -------------------------------------------------------

    private fun handleShareIntent(intent: Intent?) {
        if (intent == null) return
        when (intent.action) {
            Intent.ACTION_SEND -> {
                val sharedText = intent.getStringExtra(Intent.EXTRA_TEXT)
                if (!sharedText.isNullOrBlank()) {
                    pendingShareText = sharedText
                } else {
                    val type = intent.type ?: ""
                    if (type.startsWith("text/")) {
                        // 没有正文时不做处理
                    } else {
                        @Suppress("DEPRECATION")
                        val uri = intent.getParcelableExtra<Uri>(Intent.EXTRA_STREAM)
                        if (uri != null) copySharedUri(uri)
                    }
                }
            }
            Intent.ACTION_SEND_MULTIPLE -> {
                @Suppress("DEPRECATION")
                val uris = intent.getParcelableArrayListExtra<Uri>(Intent.EXTRA_STREAM)
                uris?.firstOrNull()?.let { copySharedUri(it) }
            }
            else -> return
        }
        intent.action = null
        if (webUrl != null) {
            processPendingShare()
        }
    }

    private fun copySharedUri(uri: Uri) {
        showToast("正在读取分享文件…")
        executor.execute {
            try {
                val name = queryDisplayName(uri) ?: "shared-file"
                val dir = File(cacheDir, "share").apply { mkdirs() }
                val target = File(dir, sanitizeName(name))
                var total = 0L
                contentResolver.openInputStream(uri).use { input ->
                    if (input == null) throw IllegalStateException("无法读取文件")
                    target.outputStream().use { output ->
                        val buffer = ByteArray(64 * 1024)
                        while (true) {
                            val read = input.read(buffer)
                            if (read <= 0) break
                            total += read
                            if (total > MAX_SHARE_BYTES) {
                                throw IllegalStateException("分享文件超过 50 MiB 上限")
                            }
                            output.write(buffer, 0, read)
                        }
                    }
                }
                pendingShareFile = target
                pendingShareFileName = name
                runOnUiThread {
                    showToast("文件已准备好，请选择联系人")
                    processPendingShare()
                }
            } catch (exc: Exception) {
                runOnUiThread { showToast("读取分享文件失败：${exc.message}") }
            }
        }
    }

    @SuppressLint("Range")
    private fun queryDisplayName(uri: Uri): String? {
        return try {
            contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                val index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (index >= 0 && cursor.moveToFirst()) cursor.getString(index) else null
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun processPendingShare() {
        val svc = service ?: return
        if (webUrl == null) return
        val text = pendingShareText
        val file = pendingShareFile
        val fileName = pendingShareFileName
        if (text == null && file == null) return
        if (!shareProcessing.compareAndSet(false, true)) return
        pendingShareText = null
        pendingShareFile = null
        pendingShareFileName = null
        executor.execute {
            val contactsResult = try {
                svc.listContacts()
            } catch (exc: Exception) {
                JSONObject().put("ok", false).put("error", exc.message ?: "读取联系人失败").toString()
            }
            val json = try {
                JSONObject(contactsResult)
            } catch (_: Exception) {
                JSONObject()
            }
            val contacts = json.optJSONArray("contacts")
            runOnUiThread {
                shareProcessing.set(false)
                if (!json.optBoolean("ok", false)) {
                    showToast(json.optString("error", "读取联系人失败"))
                    return@runOnUiThread
                }
                if (contacts == null || contacts.length() == 0) {
                    showToast("暂无联系人，请先在 FOC 中添加联系人")
                    return@runOnUiThread
                }
                val names = ArrayList<String>()
                val ids = ArrayList<String>()
                for (index in 0 until contacts.length()) {
                    val item = contacts.optJSONObject(index) ?: continue
                    val nodeId = item.optString("node_id")
                    if (nodeId.isBlank()) continue
                    val alias = item.optString("alias").ifBlank { shortNode(nodeId) }
                    val online = if (item.optBoolean("online")) " · 在线" else ""
                    names.add(alias + online)
                    ids.add(nodeId)
                }
                if (ids.isEmpty()) {
                    showToast("暂无联系人")
                    return@runOnUiThread
                }
                AlertDialog.Builder(this@MainActivity)
                    .setTitle(if (file != null) "发送文件给…" else "发送消息给…")
                    .setItems(names.toTypedArray()) { _, which ->
                        val peer = ids[which]
                        executor.execute {
                            val result = try {
                                if (file != null) {
                                    svc.sendFile(peer, file.absolutePath, fileName ?: file.name)
                                } else {
                                    svc.sendText(peer, text ?: "")
                                }
                            } catch (exc: Exception) {
                                JSONObject().put("ok", false)
                                    .put("error", exc.message ?: "发送失败").toString()
                            }
                            val parsed = try {
                                JSONObject(result)
                            } catch (_: Exception) {
                                JSONObject().put("ok", false).put("error", result)
                            }
                            runOnUiThread {
                                showToast(
                                    if (parsed.optBoolean("ok", false)) {
                                        "已交给 FOC 发送"
                                    } else {
                                        parsed.optString("error", "发送失败")
                                    }
                                )
                            }
                        }
                    }
                    .setNegativeButton("取消", null)
                    .show()
            }
        }
    }

    // -- 文件保存/分享 ---------------------------------------------------

    fun saveFile(rawUrl: String, name: String) {
        val url = resolveLocalUrl(rawUrl)
        if (!isLocalUrl(url)) {
            showToast("只允许保存本机 FOC 文件")
            return
        }
        pendingDownloadUrl = url
        pendingDownloadName = sanitizeName(name)
        runOnUiThread {
            try {
                createDocLauncher.launch(pendingDownloadName ?: "foc-file")
            } catch (exc: Exception) {
                pendingDownloadUrl = null
                pendingDownloadName = null
                showToast("无法打开保存对话框：${exc.message}")
            }
        }
    }

    /** 将图片/视频直接写入系统相册，不经过文件选择器。 */
    fun saveMediaToGallery(rawUrl: String, name: String, kind: String) {
        val url = resolveLocalUrl(rawUrl)
        if (!isLocalUrl(url)) {
            showToast("只允许保存本机 FOC 文件")
            return
        }
        val mediaKind = if (kind == "video") "video" else "image"
        val safeName = sanitizeName(name)
        if (Build.VERSION.SDK_INT <= Build.VERSION_CODES.P &&
            ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.WRITE_EXTERNAL_STORAGE
            ) != PackageManager.PERMISSION_GRANTED
        ) {
            pendingMediaUrl = url
            pendingMediaName = safeName
            pendingMediaKind = mediaKind
            runOnUiThread {
                try {
                    storageLauncher.launch(Manifest.permission.WRITE_EXTERNAL_STORAGE)
                } catch (exc: Exception) {
                    pendingMediaUrl = null
                    pendingMediaName = null
                    pendingMediaKind = null
                    showToast("无法申请存储权限：${exc.message}")
                }
            }
            return
        }
        runMediaSave(url, safeName, mediaKind)
    }

    private fun runMediaSave(url: String, name: String, kind: String) {
        showToast("正在保存到相册…")
        executor.execute {
            var temp: File? = null
            try {
                val dir = File(cacheDir, "media").apply { mkdirs() }
                val target = File(dir, "foc-${System.currentTimeMillis()}-$name")
                temp = target
                downloadToFile(url, target)
                insertMediaToGallery(target, name, kind == "video")
                runOnUiThread { showToast("已保存到相册：$name") }
            } catch (exc: Exception) {
                runOnUiThread { showToast("保存失败：${exc.message}") }
            } finally {
                temp?.delete()
            }
        }
    }

    private fun insertMediaToGallery(file: File, name: String, video: Boolean) {
        val values = ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, sanitizeName(name))
            put(MediaStore.MediaColumns.MIME_TYPE, mediaMimeType(name, video))
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val root = if (video) Environment.DIRECTORY_MOVIES else Environment.DIRECTORY_PICTURES
                put(MediaStore.MediaColumns.RELATIVE_PATH, "$root/FOC")
                put(MediaStore.MediaColumns.IS_PENDING, 1)
            }
        }
        val collection = if (video) {
            MediaStore.Video.Media.EXTERNAL_CONTENT_URI
        } else {
            MediaStore.Images.Media.EXTERNAL_CONTENT_URI
        }
        val uri = contentResolver.insert(collection, values)
            ?: throw IllegalStateException("无法写入相册")
        try {
            contentResolver.openOutputStream(uri)?.use { output ->
                file.inputStream().use { input -> input.copyTo(output, 64 * 1024) }
            } ?: throw IllegalStateException("无法写入相册")
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                values.clear()
                values.put(MediaStore.MediaColumns.IS_PENDING, 0)
                contentResolver.update(uri, values, null, null)
            }
        } catch (exc: Exception) {
            try {
                contentResolver.delete(uri, null, null)
            } catch (_: Exception) {
            }
            throw exc
        }
    }

    private fun mediaMimeType(name: String, video: Boolean): String {
        return when (name.substringAfterLast('.', "").lowercase()) {
            "png" -> "image/png"
            "jpg", "jpeg" -> "image/jpeg"
            "gif" -> "image/gif"
            "webp" -> "image/webp"
            "bmp" -> "image/bmp"
            "mp4", "m4v" -> "video/mp4"
            "webm" -> "video/webm"
            "ogv", "ogg" -> "video/ogg"
            "3gp" -> "video/3gpp"
            else -> if (video) "video/mp4" else "image/jpeg"
        }
    }

    fun shareFile(rawUrl: String, name: String) {
        val url = resolveLocalUrl(rawUrl)
        if (!isLocalUrl(url)) {
            showToast("只允许分享本机 FOC 文件")
            return
        }
        showToast("正在准备分享…")
        executor.execute {
            try {
                val dir = File(cacheDir, "shared").apply { mkdirs() }
                val target = File(dir, sanitizeName(name))
                downloadToFile(url, target)
                val uri = FileProvider.getUriForFile(
                    this,
                    "$packageName.files",
                    target
                )
                runOnUiThread {
                    val intent = Intent(Intent.ACTION_SEND).apply {
                        type = "application/octet-stream"
                        putExtra(Intent.EXTRA_STREAM, uri)
                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                    }
                    startActivity(Intent.createChooser(intent, "分享文件"))
                }
            } catch (exc: Exception) {
                runOnUiThread { showToast("分享失败：${exc.message}") }
            }
        }
    }

    private fun downloadToUri(url: String, uri: Uri, name: String) {
        executor.execute {
            try {
                contentResolver.openOutputStream(uri).use { output ->
                    if (output == null) throw IllegalStateException("无法写入目标文件")
                    val connection = openLocalConnection(url)
                    connection.inputStream.use { input ->
                        input.copyTo(output, 64 * 1024)
                    }
                    connection.disconnect()
                }
                runOnUiThread { showToast("已保存：$name") }
            } catch (exc: Exception) {
                runOnUiThread { showToast("保存失败：${exc.message}") }
            }
        }
    }

    private fun downloadToFile(url: String, target: File) {
        val connection = openLocalConnection(url)
        connection.inputStream.use { input ->
            target.outputStream().use { output ->
                input.copyTo(output, 64 * 1024)
            }
        }
        connection.disconnect()
    }

    private fun openLocalConnection(url: String): HttpURLConnection {
        val parsed = Uri.parse(url)
        if (!isLocalUrl(url)) throw IllegalArgumentException("非本机地址")
        val connection = URL(url).openConnection() as HttpURLConnection
        connection.connectTimeout = 15000
        connection.readTimeout = 120000
        connection.instanceFollowRedirects = false
        connection.setRequestProperty("Accept", "*/*")
        if (parsed.host == "localhost") {
            // 保持与 WebView 相同的 loopback 目标
        }
        val code = connection.responseCode
        if (code !in 200..299) {
            connection.disconnect()
            throw IllegalStateException("HTTP $code")
        }
        return connection
    }

    // -- JS 桥回调 -------------------------------------------------------

    fun requestImportData() {
        val svc = service
        if (svc == null) {
            showToast("服务尚未连接")
            return
        }
        runOnUiThread {
            AlertDialog.Builder(this)
                .setTitle("导入桌面数据")
                .setMessage("将覆盖本机现有身份、联系人、聊天记录与文件，并需要重新解锁。建议先导出备份。")
                .setPositiveButton("选择备份文件") { _, _ ->
                    try {
                        importDocLauncher.launch(arrayOf("application/zip", "application/octet-stream"))
                    } catch (exc: Exception) {
                        showToast("无法打开文件选择器：${exc.message}")
                    }
                }
                .setNegativeButton("取消", null)
                .show()
        }
    }

    private fun importFromUri(uri: Uri) {
        val svc = service ?: run {
            showToast("服务尚未连接")
            return
        }
        showToast("正在导入，请稍候…")
        executor.execute {
            val cacheFile = File(cacheDir, "foc-import.zip")
            try {
                contentResolver.openInputStream(uri).use { input ->
                    if (input == null) throw IllegalStateException("无法读取备份文件")
                    cacheFile.outputStream().use { output ->
                        input.copyTo(output, 64 * 1024)
                    }
                }
                try {
                    svc.lock()
                } catch (_: Exception) {
                }
                val result = svc.importData(cacheFile.absolutePath)
                val json = try {
                    JSONObject(result)
                } catch (_: Exception) {
                    JSONObject().put("ok", false).put("error", result)
                }
                runOnUiThread {
                    if (json.optBoolean("ok", false)) {
                        webUrl = null
                        unlockLaunched = false
                        showToast("导入完成，请用导入身份的密码解锁")
                        launchUnlock(create = false)
                    } else {
                        showToast("导入失败：${json.optString("error", "未知错误")}")
                    }
                }
            } catch (exc: Exception) {
                runOnUiThread { showToast("导入失败：${exc.message}") }
            } finally {
                cacheFile.delete()
            }
        }
    }

    fun requestExportData() {
        val svc = service ?: run {
            showToast("服务尚未连接")
            return
        }
        showToast("正在准备备份…")
        executor.execute {
            try {
                val name = "FOC-backup-${System.currentTimeMillis()}.zip"
                val target = File(cacheDir, name)
                val result = svc.exportData(target.absolutePath)
                val json = try {
                    JSONObject(result)
                } catch (_: Exception) {
                    JSONObject().put("ok", false).put("error", result)
                }
                runOnUiThread {
                    if (json.optBoolean("ok", false) && target.isFile) {
                        pendingExportFile = target
                        try {
                            exportDocLauncher.launch(name)
                        } catch (exc: Exception) {
                            target.delete()
                            pendingExportFile = null
                            showToast("无法打开保存对话框：${exc.message}")
                        }
                    } else {
                        target.delete()
                        showToast("导出失败：${json.optString("error", "未知错误")}")
                    }
                }
            } catch (exc: Exception) {
                runOnUiThread { showToast("导出失败：${exc.message}") }
            }
        }
    }

    /** 生成包含身份卡数据的二维码（对方扫码即可添加好友）。 */
    fun showQrCode(text: String) {
        if (text.isBlank()) {
            showToast("身份卡尚未就绪")
            return
        }
        // JavascriptInterface 运行在桥线程，对话框与位图展示需切回主线程
        runOnUiThread {
            try {
                showQrDialog(text, buildQrBitmap(text))
            } catch (exc: Exception) {
                showToast("生成二维码失败：${exc.message}")
            }
        }
    }

    /** 640px 黑白二维码，静区留 2 个模块；始终保持白底黑块，深色模式下也能扫。 */
    private fun buildQrBitmap(text: String, size: Int = 640): Bitmap {
        val hints = mapOf(
            EncodeHintType.CHARACTER_SET to "UTF-8",
            EncodeHintType.MARGIN to 2
        )
        val matrix: BitMatrix = QRCodeWriter().encode(
            text, BarcodeFormat.QR_CODE, size, size, hints
        )
        val bitmap = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
        val pixels = IntArray(size * size)
        for (y in 0 until size) {
            val row = y * size
            for (x in 0 until size) {
                pixels[row + x] = if (matrix.get(x, y)) Color.BLACK else Color.WHITE
            }
        }
        bitmap.setPixels(pixels, 0, size, 0, 0, size, size)
        return bitmap
    }

    /** 卡片式二维码弹窗：标题 + 白底二维码卡 + 说明 + 复制/完成。 */
    /**
     * 卡片式二维码弹窗。
     *
     * 配色全部取自应用主题（[webThemeDark] 对应的 Web UI 黑白灰变量），
     * 不用系统深色判断、也不引入主题外的彩色，避免切了主题弹窗仍是旧配色。
     * 遮罩自绘而非用 Dialog 的 dim，这样才能参与进出动画。
     */
    private fun showQrDialog(cardText: String, bitmap: Bitmap) {
        // 应用主题由 Web 层 setTheme 同步过来，是深色/浅色的权威状态
        val night = webThemeDark
        val panel = Color.parseColor(if (night) "#16181d" else "#ffffff")
        val titleColor = Color.parseColor(if (night) "#e6e8eb" else "#1a1c1f")
        val subtle = Color.parseColor(if (night) "#99a0a9" else "#666b70")
        val borderColor = Color.parseColor(if (night) "#2c3038" else "#e3e4e6")
        val accent = Color.parseColor(if (night) "#e8eaec" else "#1f2328")
        val accentFg = Color.parseColor(if (night) "#14161a" else "#ffffff")
        val panel2 = Color.parseColor(if (night) "#1e2127" else "#eff0f1")
        val scrimColor = Color.parseColor(if (night) "#cc000000" else "#a6000000")

        val cardWidth = minOf(
            (resources.displayMetrics.widthPixels * 0.88f).toInt(),
            dp(340)
        )
        val qrSide = cardWidth - dp(40)      // 卡片左右各 20dp 内边距

        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(20), dp(20), dp(18))
            background = rounded(panel, 24)
        }

        content.addView(TextView(this).apply {
            text = "我的身份卡二维码"
            textSize = 17.5f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(titleColor)
        })
        content.addView(TextView(this).apply {
            text = "让对方用 FOC 扫码，即可添加你为好友"
            textSize = 12.5f
            setTextColor(subtle)
            setPadding(0, dp(4), 0, 0)
        })

        // 二维码卡固定白底黑块：深色模式下也不反色，否则相机识别率骤降
        val qrCard = FrameLayout(this).apply {
            background = rounded(Color.WHITE, 18, borderColor)
        }
        qrCard.addView(
            ImageView(this).apply {
                setImageBitmap(bitmap)
                scaleType = ImageView.ScaleType.FIT_CENTER
            },
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT
            ).apply { setMargins(dp(12), dp(12), dp(12), dp(12)) }
        )
        content.addView(
            qrCard,
            LinearLayout.LayoutParams(qrSide, qrSide).apply {
                topMargin = dp(16)
                gravity = Gravity.CENTER_HORIZONTAL
            }
        )

        content.addView(TextView(this).apply {
            text = "身份卡可以公开分享；添加后请核对指纹，防止被替换"
            textSize = 11f
            setTextColor(subtle)
            gravity = Gravity.CENTER
            setPadding(0, dp(13), 0, dp(2))
            setLineSpacing(0f, 1.3f)
        })

        val actions = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
        }
        val doneBtn = TextView(this).apply {
            text = "完成"
            textSize = 14f
            gravity = Gravity.CENTER
            setTextColor(titleColor)
            background = rounded(panel2, 13)
            isClickable = true
            setPadding(0, dp(12), 0, dp(12))
        }
        val copyBtn = TextView(this).apply {
            text = "复制身份卡"
            textSize = 14f
            setTypeface(typeface, Typeface.BOLD)
            gravity = Gravity.CENTER
            setTextColor(accentFg)
            background = rounded(accent, 13)
            isClickable = true
            setPadding(0, dp(12), 0, dp(12))
        }
        actions.addView(
            doneBtn,
            LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        )
        actions.addView(
            copyBtn,
            LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginStart = dp(10)
            }
        )
        content.addView(
            actions,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(12) }
        )

        val dialog = Dialog(this, android.R.style.Theme_Translucent_NoTitleBar)
        val scrim = FrameLayout(this).apply {
            setBackgroundColor(scrimColor)
            setPadding(dp(16), dp(16), dp(16), dp(16))
        }
        scrim.addView(
            content,
            FrameLayout.LayoutParams(cardWidth, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                gravity = Gravity.CENTER
            }
        )
        // 进场初始态：必须在 show 之前设好，否则第一帧会闪一下全亮
        scrim.alpha = 0f
        content.scaleX = 0.94f
        content.scaleY = 0.94f
        content.translationY = dp(10).toFloat()

        dialog.setContentView(scrim)
        dialog.setCancelable(false)
        dialog.setCanceledOnTouchOutside(false)
        dialog.setOnShowListener {
            dialog.window?.let { win ->
                win.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
                win.clearFlags(WindowManager.LayoutParams.FLAG_DIM_BEHIND)
                win.setDimAmount(0f)
            }
            // 进场：遮罩淡入 + 卡片放大上浮
            scrim.animate().alpha(1f).setDuration(170L)
                .setInterpolator(DecelerateInterpolator())
                .start()
            content.animate().scaleX(1f).scaleY(1f).translationY(0f)
                .setDuration(220L)
                .setInterpolator(DecelerateInterpolator())
                .start()
        }

        var closing = false
        fun closeWithAnim() {
            if (closing) return
            closing = true
            content.animate().scaleX(0.96f).scaleY(0.96f)
                .setDuration(150L)
                .start()
            scrim.animate().alpha(0f).setDuration(170L)
                .withEndAction {
                    try {
                        dialog.dismiss()
                    } catch (_: Exception) {
                        // 弹窗已被系统回收时忽略
                    }
                }
                .start()
        }

        scrim.setOnClickListener { closeWithAnim() }
        dialog.setOnKeyListener { _, code, event ->
            if (code == KeyEvent.KEYCODE_BACK && event?.action == KeyEvent.ACTION_UP) {
                closeWithAnim()
                true
            } else {
                false
            }
        }
        doneBtn.setOnClickListener { closeWithAnim() }
        copyBtn.setOnClickListener {
            copyToClipboard(cardText)
            showToast("身份卡已复制")
        }
        dialog.show()
    }

    private fun dp(value: Int): Int =
        (value * resources.displayMetrics.density).toInt()

    private fun rounded(color: Int, radiusDp: Int, strokeColor: Int? = null): GradientDrawable =
        GradientDrawable().apply {
            setColor(color)
            cornerRadius = dp(radiusDp).toFloat()
            if (strokeColor != null) setStroke(dp(1), strokeColor)
        }

    private fun copyToClipboard(text: String) {
        try {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("身份卡", text))
        } catch (_: Exception) {
            // 剪贴板不可用时忽略，用户仍可手动选择二维码
        }
    }

    /** 打开扫码界面，解析结果由 qrScanLauncher 回传 Web 层。 */
    fun scanQrCode() {
        runOnUiThread {
            try {
                qrScanLauncher.launch(Intent(this, QrScanActivity::class.java))
            } catch (exc: Exception) {
                showToast("无法启动扫码：${exc.message}")
            }
        }
    }

    fun shareText(text: String) {
        if (text.isBlank()) return
        runOnUiThread {
            val intent = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_TEXT, text)
            }
            try {
                startActivity(Intent.createChooser(intent, "分享文本"))
            } catch (exc: Exception) {
                showToast("分享失败：${exc.message}")
            }
        }
    }

    fun openExternal(url: String) {
        try {
            val uri = Uri.parse(url)
            if (uri.scheme != "http" && uri.scheme != "https") {
                showToast("不支持打开该链接")
                return
            }
            runOnUiThread {
                try {
                    startActivity(Intent(Intent.ACTION_VIEW, uri))
                } catch (exc: Exception) {
                    showToast("没有可打开链接的应用")
                }
            }
        } catch (_: Exception) {
        }
    }

    fun applyWebTheme(dark: Boolean) {
        runOnUiThread {
            webThemeDark = dark
            val pageBg = if (dark) Color.parseColor("#0f1115") else Color.parseColor("#f4f4f5")
            webView.setBackgroundColor(pageBg)
            applyChromeColors()
        }
    }

    /**
     * 页面被遮罩压暗时，系统栏按同一透明度合成同色，避免状态栏出现灰色色带。
     * 移动端遮罩统一为 rgba(0,0,0,.45)，故系统栏取面板色 * 0.55。
     */
    fun setChromeDim(dimmed: Boolean) {
        if (chromeDimmed == dimmed) return
        chromeDimmed = dimmed
        runOnUiThread { applyChromeColors() }
    }

    /** 图片/视频全屏查看器打开时，系统栏改为与查看器一致的纯黑。 */
    fun setChromeMedia(open: Boolean) {
        if (chromeMedia == open) return
        chromeMedia = open
        runOnUiThread { applyChromeColors() }
    }

    private fun applyChromeColors() {
        val base = if (webThemeDark) Color.parseColor("#16181d") else Color.WHITE
        val bg = when {
            chromeMedia -> Color.BLACK
            chromeDimmed -> Color.rgb(
                (Color.red(base) * 0.55f).toInt(),
                (Color.green(base) * 0.55f).toInt(),
                (Color.blue(base) * 0.55f).toInt()
            )
            else -> base
        }
        root.setBackgroundColor(bg)
        window.decorView.setBackgroundColor(bg)
        window.statusBarColor = bg
        window.navigationBarColor = bg
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            window.isStatusBarContrastEnforced = false
            window.isNavigationBarContrastEnforced = false
        }
        val controller = WindowInsetsControllerCompat(window, root)
        val lightBars = !webThemeDark && !chromeMedia
        controller.isAppearanceLightStatusBars = lightBars
        controller.isAppearanceLightNavigationBars = lightBars
    }

    fun lockNow() {
        val svc = service
        executor.execute {
            try {
                svc?.lock()
            } catch (_: Exception) {
            }
            runOnUiThread {
                webUrl = null
                startActivity(Intent(this, UnlockActivity::class.java))
                finish()
            }
        }
    }

    private fun maybePromptBatteryOptimization() {
        if (batteryPromptShown) return
        batteryPromptShown = true
        val power = getSystemService(PowerManager::class.java) ?: return
        if (power.isIgnoringBatteryOptimizations(packageName)) return
        val prefs = getSharedPreferences("foc", MODE_PRIVATE)
        if (prefs.getBoolean("battery_prompt_done", false)) return
        prefs.edit().putBoolean("battery_prompt_done", true).apply()
        runOnUiThread {
            AlertDialog.Builder(this)
                .setTitle("保持后台收消息")
                .setMessage("为了在锁屏或划掉后台后仍能保持节点连接、及时收到消息，建议允许 FOC 忽略电池优化。")
                .setPositiveButton("去允许") { _, _ -> requestBatteryOptimization() }
                .setNegativeButton("稍后", null)
                .show()
        }
    }

    fun requestBatteryOptimization() {
        runOnUiThread {
            try {
                val power = getSystemService(PowerManager::class.java)
                if (power != null && power.isIgnoringBatteryOptimizations(packageName)) {
                    showToast("已允许后台运行")
                    return@runOnUiThread
                }
                val intent = Intent(
                    android.provider.Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                    Uri.parse("package:$packageName")
                )
                startActivity(intent)
            } catch (_: Exception) {
                try {
                    startActivity(Intent(android.provider.Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
                } catch (exc: Exception) {
                    showToast("请手动在系统设置中允许后台运行")
                }
            }
        }
    }

    /** 供 WebView 语音录制使用：确保系统麦克风权限后，再让网页侧 getUserMedia 取证。 */
    fun requestMicPermission() {
        // JavascriptInterface 运行在桥线程：ActivityResultLauncher 必须在主线程 launch
        runOnUiThread {
            if (hasMicPermission()) {
                notifyMicPermission(true)
                return@runOnUiThread
            }
            try {
                micLauncher.launch(Manifest.permission.RECORD_AUDIO)
            } catch (_: Exception) {
                notifyMicPermission(false)
            }
        }
    }

    private fun hasMicPermission(): Boolean =
        ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) ==
            PackageManager.PERMISSION_GRANTED

    private fun voiceRecorderEngine(): VoiceRecorder =
        voiceRecorder ?: VoiceRecorder(cacheDir).also { voiceRecorder = it }

    /** 开始原生录音（8kHz/16bit/单声道 WAV）；没权限时先申请并返回 false。 */
    fun startVoiceRecording(): Boolean {
        // 收键盘只交给网页侧的 blur()：原生 hideSoftInputFromWindow 会让 IME insets
        // 与布局不同步，表现为输入框被顶起来之后不再落回原位。
        if (!hasMicPermission()) {
            requestMicPermission()
            return false
        }
        val recorder = voiceRecorderEngine()
        // 把每块 PCM 的峰值回传网页，录音浮层才能画真实波形（与桌面端一致）
        recorder.onLevel = { level ->
            runOnUiThread {
                if (::webView.isInitialized) {
                    webView.evaluateJavascript(
                        "window.FocVoiceLevel && window.FocVoiceLevel($level);",
                        null
                    )
                }
            }
        }
        return recorder.start()
    }

    /** 停止录音，把 WAV（base64）回传网页，由网页复用现有分片上传发送。 */
    fun stopVoiceRecording() {
        executor.execute {
            val result = voiceRecorderEngine().stop()
            val payload = JSONObject()
            if (result == null) {
                payload.put("ok", false)
                payload.put("error", "录音数据为空，请靠近麦克风重试")
            } else {
                val (file, seconds) = result
                val bytes = try {
                    file.readBytes()
                } catch (_: Exception) {
                    null
                }
                if (bytes == null || bytes.isEmpty()) {
                    payload.put("ok", false)
                    payload.put("error", "读取录音数据失败")
                } else {
                    payload.put("ok", true)
                    payload.put("seconds", seconds)
                    payload.put("name", "voice-${seconds}s-${randomHex(8)}.wav")
                    payload.put(
                        "data",
                        android.util.Base64.encodeToString(
                            bytes, android.util.Base64.NO_WRAP
                        )
                    )
                    try {
                        file.delete()
                    } catch (_: Exception) {
                    }
                }
            }
            runOnUiThread {
                if (!::webView.isInitialized) return@runOnUiThread
                webView.evaluateJavascript(
                    "window.FocVoiceResult && window.FocVoiceResult($payload);",
                    null
                )
            }
        }
    }

    fun cancelVoiceRecording() {
        voiceRecorderEngine().cancel()
    }

    private fun randomHex(count: Int): String {
        val chars = "0123456789abcdef"
        val builder = StringBuilder(count)
        val random = java.util.Random()
        repeat(count) { builder.append(chars[random.nextInt(16)]) }
        return builder.toString()
    }

    private fun notifyMicPermission(granted: Boolean) {
        if (!::webView.isInitialized) return
        runOnUiThread {
            webView.evaluateJavascript(
                "window.FocMicPermission && window.FocMicPermission(" +
                    (if (granted) "true" else "false") + ");",
                null
            )
        }
    }

    fun requestNotificationPermission() {
        requestNotificationPermissionOnce(force = true)
    }

    private fun requestNotificationPermissionOnce(force: Boolean = false) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) ==
            PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        if (notificationAsked && !force) return
        notificationAsked = true
        try {
            notificationLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        } catch (_: Exception) {
        }
    }

    fun showToast(message: String) {
        if (message.isBlank()) return
        runOnUiThread {
            Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
        }
    }

    fun reloadWeb() {
        val url = webUrl
        if (url != null) {
            webView.loadUrl(url)
        } else {
            refreshStatus()
        }
    }

    // -- 工具 -----------------------------------------------------------

    /** Web 层可能传来相对路径（/api/files/...），补全为本机绝对地址后再做校验/下载。 */
    private fun resolveLocalUrl(value: String): String {
        if (!value.startsWith("/")) return value
        if (localPort <= 0) return value
        return "http://127.0.0.1:$localPort$value"
    }

    private fun isLocalUrl(value: String): Boolean {
        return try {
            val uri = Uri.parse(value)
            if (uri.scheme != "http" && uri.scheme != "https") return false
            val host = uri.host ?: return false
            val loopback = host == "127.0.0.1" || host == "localhost" || host == "::1"
            if (!loopback) return false
            if (localPort > 0 && uri.port > 0) {
                uri.port == localPort
            } else {
                true
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun guessName(url: String): String {
        return try {
            val path = Uri.parse(url).path ?: ""
            val name = path.substringAfterLast('/', "")
            if (name.isBlank()) "foc-file" else sanitizeName(Uri.decode(name))
        } catch (_: Exception) {
            "foc-file"
        }
    }

    private fun sanitizeName(name: String): String {
        val cleaned = name.replace(Regex("[\\\\/:*?\"<>|\\x00-\\x1f]"), "_").trim()
        val safe = cleaned.ifBlank { "foc-file" }.take(120)
        return safe.ifBlank { "foc-file" }
    }

    private fun shortNode(nodeId: String): String {
        return if (nodeId.length <= 10) nodeId else nodeId.take(10) + "…"
    }

    private fun isNightMode(): Boolean {
        return (resources.configuration.uiMode and
            android.content.res.Configuration.UI_MODE_NIGHT_MASK) ==
            android.content.res.Configuration.UI_MODE_NIGHT_YES
    }

    private fun themeBackground(): Int {
        return if (isNightMode()) Color.parseColor("#0f1115") else Color.parseColor("#f4f4f5")
    }

    /** 系统栏与页面顶部面板同色，避免状态栏下出现色带。 */
    private fun chromeBackground(): Int {
        return if (isNightMode()) Color.parseColor("#16181d") else Color.WHITE
    }

    private fun mutedColor(): Int {
        return if (isNightMode()) Color.parseColor("#99a0a9") else Color.parseColor("#666b70")
    }
}
