/*
 * FOC - Freedom Of Communication
 * Copyright (C) 2026 lyt20
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Licensed under GNU AGPL v3.0 or later; see LICENSE for the full text.
 */

package com.foc.android.ui

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import androidx.core.view.WindowInsetsControllerCompat
import android.text.InputType
import android.text.method.PasswordTransformationMethod
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import com.foc.android.R
import com.foc.android.core.CoreService
import com.foc.android.core.ICoreService
import org.json.JSONObject
import java.util.concurrent.Executors

/**
 * 创建身份 / 解锁密码页。
 *
 * 运行在 UI 进程；真正的解锁在 :core 进程中执行，避免 UI 进程持有私钥。
 */
class UnlockActivity : AppCompatActivity() {

    companion object {
        const val EXTRA_CREATE = "create"
        const val RESULT_UNLOCKED = 100
    }

    private val executor = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())

    private var service: ICoreService? = null
    private var bound = false
    private var creating = false
    private var working = false

    private lateinit var titleView: TextView
    private lateinit var hintView: TextView
    private lateinit var passwordInput: EditText
    private lateinit var confirmInput: EditText
    private lateinit var submitButton: Button
    private lateinit var progress: ProgressBar
    private lateinit var errorView: TextView

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            service = ICoreService.Stub.asInterface(binder)
            bound = true
            refreshMode()
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            service = null
            bound = false
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        creating = intent.getBooleanExtra(EXTRA_CREATE, false)
        buildUi()
        applySystemBarColors()
        CoreService.start(this)
        bindService(Intent(this, CoreService::class.java), connection, Context.BIND_AUTO_CREATE)
    }

    override fun onDestroy() {
        if (bound) {
            try {
                unbindService(connection)
            } catch (_: Exception) {
            }
            bound = false
        }
        executor.shutdown()
        super.onDestroy()
    }

    private fun buildUi() {
        val dark = (resources.configuration.uiMode and
            android.content.res.Configuration.UI_MODE_NIGHT_MASK) ==
            android.content.res.Configuration.UI_MODE_NIGHT_YES
        val bg = if (dark) Color.parseColor("#0f1115") else Color.parseColor("#f4f4f5")
        val panel = if (dark) Color.parseColor("#16181d") else Color.WHITE
        val textColor = if (dark) Color.parseColor("#e6e8eb") else Color.parseColor("#1a1c1f")
        val muted = if (dark) Color.parseColor("#99a0a9") else Color.parseColor("#666b70")

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setBackgroundColor(bg)
            setPadding(dp(28), dp(32), dp(28), dp(24))
            fitsSystemWindows = true
        }

        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(22), dp(24), dp(22), dp(20))
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = dp(24).toFloat()
                setColor(panel)
            }
            elevation = dp(2).toFloat()
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        }

        titleView = TextView(this).apply {
            textSize = 24f
            setTextColor(textColor)
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            text = getString(R.string.unlock_title)
        }

        hintView = TextView(this).apply {
            textSize = 13f
            setTextColor(muted)
            setPadding(0, dp(8), 0, dp(18))
            text = "身份私钥以 PBKDF2 + AES-256-GCM 加密保存在本机。"
        }

        passwordInput = EditText(this).apply {
            hint = getString(R.string.unlock_hint)
            // 先设置单行，再设置密码类型：setSingleLine 会覆盖密码变换
            setSingleLine(true)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            transformationMethod = PasswordTransformationMethod.getInstance()
            textSize = 16f
            setTextColor(textColor)
            setHintTextColor(muted)
            setPadding(dp(14), dp(12), dp(14), dp(12))
            background = fieldBackground(dark)
        }

        confirmInput = EditText(this).apply {
            hint = getString(R.string.create_confirm_hint)
            setSingleLine(true)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            transformationMethod = PasswordTransformationMethod.getInstance()
            textSize = 16f
            setTextColor(textColor)
            setHintTextColor(muted)
            setPadding(dp(14), dp(12), dp(14), dp(12))
            background = fieldBackground(dark)
            visibility = View.GONE
        }

        submitButton = Button(this).apply {
            text = getString(R.string.unlock_button)
            textSize = 15f
            setOnClickListener { submit() }
        }

        progress = ProgressBar(this).apply {
            visibility = View.GONE
            layoutParams = LinearLayout.LayoutParams(dp(28), dp(28)).apply {
                topMargin = dp(12)
                gravity = Gravity.CENTER_HORIZONTAL
            }
        }

        errorView = TextView(this).apply {
            textSize = 13f
            setTextColor(Color.parseColor("#c62828"))
            setPadding(0, dp(10), 0, 0)
            visibility = View.GONE
        }

        card.addView(titleView)
        card.addView(hintView)
        card.addView(passwordInput, matchWrap(top = 10))
        card.addView(confirmInput, matchWrap(top = 10))
        card.addView(errorView, matchWrap(top = 4))
        card.addView(submitButton, matchWrap(top = 16))
        card.addView(progress)
        root.addView(card)
        setContentView(root)
        applyMode()
    }

    private fun applySystemBarColors() {
        val dark = (resources.configuration.uiMode and
            android.content.res.Configuration.UI_MODE_NIGHT_MASK) ==
            android.content.res.Configuration.UI_MODE_NIGHT_YES
        val bg = if (dark) Color.parseColor("#0f1115") else Color.parseColor("#f4f4f5")
        window.statusBarColor = bg
        window.navigationBarColor = bg
        window.decorView.setBackgroundColor(bg)
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q) {
            window.isStatusBarContrastEnforced = false
            window.isNavigationBarContrastEnforced = false
        }
        val controller = WindowInsetsControllerCompat(window, window.decorView)
        controller.isAppearanceLightStatusBars = !dark
        controller.isAppearanceLightNavigationBars = !dark
    }

    private fun applyMode() {
        if (creating) {
            titleView.setText(R.string.create_title)
            hintView.text = "密码无法找回。忘记密码只能删除数据并重新生成身份。"
            confirmInput.visibility = View.VISIBLE
            submitButton.setText(R.string.create_button)
        } else {
            titleView.setText(R.string.unlock_title)
            hintView.text = "身份私钥以 PBKDF2 + AES-256-GCM 加密保存在本机。"
            confirmInput.visibility = View.GONE
            submitButton.setText(R.string.unlock_button)
        }
    }

    private fun refreshMode() {
        val svc = service ?: return
        executor.execute {
            val status = try {
                svc.getStatus()
            } catch (exc: Exception) {
                JSONObject().put("ok", false).put("error", exc.message ?: "状态读取失败")
                    .toString()
            }
            val json = try {
                JSONObject(status)
            } catch (_: Exception) {
                JSONObject()
            }
            val running = json.optBoolean("running", false)
            val hasIdentity = json.optBoolean("has_identity", false)
            mainHandler.post {
                if (running) {
                    finishWithSuccess()
                    return@post
                }
                if (!hasIdentity) {
                    creating = true
                    applyMode()
                } else {
                    creating = false
                    applyMode()
                }
            }
        }
    }

    private fun submit() {
        if (working) return
        val svc = service ?: run {
            showError("服务正在启动，请稍候")
            return
        }
        val password = passwordInput.text.toString()
        if (password.length < 8) {
            showError(getString(R.string.password_too_short))
            return
        }
        if (creating && password != confirmInput.text.toString()) {
            showError(getString(R.string.password_mismatch))
            return
        }
        working = true
        submitButton.isEnabled = false
        progress.visibility = View.VISIBLE
        errorView.visibility = View.GONE
        setBusyText(if (creating) R.string.creating_identity else R.string.unlocking)

        executor.execute {
            val result = try {
                if (creating) {
                    val created = svc.createIdentity(password)
                    if (!isOk(created)) {
                        created
                    } else {
                        svc.unlock(password)
                    }
                } else {
                    svc.unlock(password)
                }
            } catch (exc: Exception) {
                JSONObject().put("ok", false)
                    .put("error", exc.message ?: getString(R.string.unlock_failed))
                    .toString()
            }
            val json = try {
                JSONObject(result)
            } catch (_: Exception) {
                JSONObject().put("ok", false).put("error", result)
            }
            mainHandler.post {
                working = false
                submitButton.isEnabled = true
                progress.visibility = View.GONE
                if (json.optBoolean("ok", false)) {
                    finishWithSuccess()
                } else {
                    showError(json.optString("error", getString(R.string.unlock_failed)))
                }
            }
        }
    }

    private fun isOk(value: String): Boolean {
        return try {
            JSONObject(value).optBoolean("ok", false)
        } catch (_: Exception) {
            false
        }
    }

    private fun finishWithSuccess() {
        setResult(RESULT_OK)
        finish()
    }

    private fun showError(message: String) {
        errorView.text = message
        errorView.visibility = View.VISIBLE
        submitButton.text = getString(if (creating) R.string.create_button else R.string.unlock_button)
    }

    private fun setBusyText(resId: Int) {
        submitButton.text = getString(resId)
    }

    private fun matchWrap(top: Int = 0): LinearLayout.LayoutParams {
        return LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ).apply {
            topMargin = dp(top)
        }
    }

    private fun fieldBackground(dark: Boolean): GradientDrawable {
        return GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = dp(12).toFloat()
            setColor(if (dark) Color.parseColor("#1e2127") else Color.parseColor("#eff0f1"))
            setStroke(
                dp(1),
                if (dark) Color.parseColor("#2c3038") else Color.parseColor("#e3e4e6")
            )
        }
    }

    private fun dp(value: Int): Int {
        return (value * resources.displayMetrics.density).toInt()
    }
}
