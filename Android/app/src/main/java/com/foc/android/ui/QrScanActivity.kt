/*
 * FOC - Freedom Of Communication
 * Copyright (C) 2026 lyt20
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Licensed under GNU AGPL v3.0 or later; see LICENSE for the full text.
 */

package com.foc.android.ui

import android.Manifest
import android.animation.ValueAnimator
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.PathMeasure
import android.graphics.RectF
import android.hardware.Camera
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.Log
import android.view.Gravity
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.view.View
import android.view.ViewGroup
import android.view.animation.DecelerateInterpolator
import android.view.animation.OvershootInterpolator
import android.widget.FrameLayout
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 扫码加好友：相机预览 + ZXing 解析二维码。
 *
 * 预览用 [AspectSurfaceView] 按真实画面比例「居中裁剪」铺满屏幕，不再被拉伸；
 * [ScanOverlay] 画圆角简约取景框，命中后用 ZXing 定位点算出二维码包围框，
 * 以「弹出 + 描边生长 + 呼吸」动画把圆角高亮框画出来，停留 [RESULT_HOLD_MS]
 * 让用户看清识别结果，再把内容回传给 MainActivity。
 */
@Suppress("DEPRECATION")
class QrScanActivity : AppCompatActivity(), SurfaceHolder.Callback, Camera.PreviewCallback {

    companion object {
        const val EXTRA_QR_TEXT = "qr_text"
        private const val REQ_CAMERA = 4101
        private const val TAG = "FocQrScan"
        private const val RESULT_HOLD_MS = 900L
    }

    private var surfaceView: AspectSurfaceView? = null
    private var overlay: ScanOverlay? = null
    private var hintView: TextView? = null
    private var camera: Camera? = null
    private val decodeBusy = AtomicBoolean(false)
    private val executor = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())
    private val decodeHints = mapOf(
        DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
        DecodeHintType.TRY_HARDER to true,
        DecodeHintType.CHARACTER_SET to "UTF-8"
    )
    private val reader = MultiFormatReader().apply { setHints(decodeHints) }

    @Volatile
    private var finished = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        title = "扫码加好友"
        val root = FrameLayout(this).apply { setBackgroundColor(0xFF101318.toInt()) }

        // 预览层：按真实比例居中裁剪；gravity=CENTER 让超出的部分左右/上下对称裁掉
        val surface = AspectSurfaceView(this)
        surfaceView = surface
        root.addView(
            surface,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            ).apply { gravity = Gravity.CENTER }
        )
        surface.holder.addCallback(this)

        // 取景框 / 命中框覆盖层
        val ov = ScanOverlay(this)
        overlay = ov
        root.addView(
            ov,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
        )

        val hint = TextView(this).apply {
            text = "将对方身份卡二维码放入取景框内"
            setTextColor(0xFFFFFFFF.toInt())
            textSize = 15f
            setPadding(24, 24, 24, 56)
        }
        hintView = hint
        root.addView(
            hint,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { gravity = Gravity.CENTER_HORIZONTAL or Gravity.BOTTOM }
        )
        setContentView(root)
    }

    override fun surfaceCreated(holder: SurfaceHolder) {
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) ==
            PackageManager.PERMISSION_GRANTED
        ) {
            startPreview(holder)
        } else {
            ActivityCompat.requestPermissions(
                this,
                arrayOf(Manifest.permission.CAMERA),
                REQ_CAMERA
            )
        }
    }

    override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) = Unit

    override fun surfaceDestroyed(holder: SurfaceHolder) {
        stopPreview()
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode != REQ_CAMERA) return
        if (grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED) {
            surfaceView?.holder?.let { startPreview(it) }
        } else {
            Toast.makeText(this, "需要相机权限才能扫码添加好友", Toast.LENGTH_SHORT).show()
            finish()
        }
    }

    private fun startPreview(holder: SurfaceHolder) {
        if (camera != null) return
        try {
            val cam = Camera.open()
                ?: throw IllegalStateException("没有可用相机")
            camera = cam
            val params = cam.parameters
            val size = params.supportedPreviewSizes
                ?.filter { it.width >= 640 && it.height >= 480 }
                ?.minByOrNull { it.width * it.height }
                ?: params.supportedPreviewSizes?.lastOrNull()
            if (size != null) {
                params.setPreviewSize(size.width, size.height)
                // 相机预览是横向画面，setDisplayOrientation(90) 后显示为「短边×长边」的竖向画面。
                // 交给 SurfaceView 的比例 = 显示宽 / 显示高，预览因此不会被拉成屏幕比例。
                val longSide = maxOf(size.width, size.height).toFloat()
                val shortSide = minOf(size.width, size.height).toFloat()
                surfaceView?.setAspect(shortSide / longSide)
            }
            val focusModes = params.supportedFocusModes
            if (focusModes != null) {
                when {
                    focusModes.contains(Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE) ->
                        params.focusMode = Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE
                    focusModes.contains(Camera.Parameters.FOCUS_MODE_CONTINUOUS_VIDEO) ->
                        params.focusMode = Camera.Parameters.FOCUS_MODE_CONTINUOUS_VIDEO
                    focusModes.contains(Camera.Parameters.FOCUS_MODE_AUTO) ->
                        params.focusMode = Camera.Parameters.FOCUS_MODE_AUTO
                }
            }
            cam.parameters = params
            cam.setDisplayOrientation(90)
            cam.setPreviewDisplay(holder)
            cam.setPreviewCallback(this)
            cam.startPreview()
        } catch (exc: Exception) {
            Log.w(TAG, "start preview failed", exc)
            Toast.makeText(this, "无法打开相机：${exc.message}", Toast.LENGTH_SHORT).show()
            finish()
        }
    }

    private fun stopPreview() {
        val cam = camera ?: return
        camera = null
        try {
            cam.setPreviewCallback(null)
            cam.stopPreview()
            cam.release()
        } catch (_: Exception) {
        }
    }

    /**
     * 把预览帧里的二维码定位点映射到屏幕坐标。
     * 帧坐标 (x, y) 经顺时针旋转 90° 后为 (frameH - y, x)，再按预览层的缩放与偏移换算。
     * QR 的三个定位点在左上/右上/左下，包围盒稍向外扩即可作为「大概框选框」。
     */
    private fun mapQrRect(points: List<FloatArray>, frameW: Int, frameH: Int): RectF? {
        val sv = surfaceView ?: return null
        if (points.isEmpty() || frameW <= 0 || frameH <= 0 || sv.width <= 0 || sv.height <= 0) return null
        val rotW = frameH.toFloat()
        val rotH = frameW.toFloat()
        val scaleX = sv.width / rotW
        val scaleY = sv.height / rotH
        var minX = Float.MAX_VALUE
        var minY = Float.MAX_VALUE
        var maxX = -Float.MAX_VALUE
        var maxY = -Float.MAX_VALUE
        for (p in points) {
            val sx = (rotW - p[1]) * scaleX + sv.left
            val sy = p[0] * scaleY + sv.top
            if (sx < minX) minX = sx
            if (sx > maxX) maxX = sx
            if (sy < minY) minY = sy
            if (sy > maxY) maxY = sy
        }
        if (minX > maxX || minY > maxY) return null
        val padX = (maxX - minX) * 0.12f + 10f
        val padY = (maxY - minY) * 0.12f + 10f
        return RectF(minX - padX, minY - padY, maxX + padX, maxY + padY)
    }

    override fun onPreviewFrame(data: ByteArray?, cam: Camera?) {
        if (data == null || cam == null || finished) return
        if (!decodeBusy.compareAndSet(false, true)) return
        val size = try {
            cam.parameters.previewSize
        } catch (_: Exception) {
            decodeBusy.set(false)
            return
        } ?: run {
            decodeBusy.set(false)
            return
        }
        val width = size.width
        val height = size.height
        if (data.size < width * height) {
            decodeBusy.set(false)
            return
        }
        val frame = data.copyOf(width * height)
        executor.execute {
            try {
                val source = PlanarYUVLuminanceSource(
                    frame, width, height, 0, 0, width, height, false
                )
                val result = reader.decode(
                    BinaryBitmap(HybridBinarizer(source)), decodeHints
                )
                val text = result.text
                val points = result.resultPoints?.map { floatArrayOf(it.x, it.y) } ?: emptyList()
                if (!text.isNullOrBlank() && !finished) {
                    finished = true
                    mainHandler.post {
                        // 先把识别到的二维码用动画框出来，停留一会儿再返回，用户能看清「框住了」
                        overlay?.showDetected(mapQrRect(points, width, height))
                        hintView?.text = "已识别到二维码，正在添加好友…"
                        mainHandler.postDelayed({
                            if (isFinishing || isDestroyed) return@postDelayed
                            setResult(Activity.RESULT_OK, Intent().putExtra(EXTRA_QR_TEXT, text))
                            finish()
                        }, RESULT_HOLD_MS)
                    }
                }
            } catch (_: Exception) {
                // 当前帧没有二维码，继续下一帧
            } finally {
                decodeBusy.set(false)
            }
        }
    }

    override fun onDestroy() {
        mainHandler.removeCallbacksAndMessages(null)
        stopPreview()
        executor.shutdownNow()
        super.onDestroy()
    }
}

/** 按相机显示比例 center-crop 的 SurfaceView：尺寸始终等于「画面比例 × 最大缩放」，居中后超出部分裁掉。 */
private class AspectSurfaceView(context: Context) : SurfaceView(context) {
    private var aspect = 0f   // 显示宽 / 显示高

    fun setAspect(ratio: Float) {
        if (ratio <= 0f || Math.abs(aspect - ratio) < 0.0001f) return
        aspect = ratio
        requestLayout()
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val w = View.MeasureSpec.getSize(widthMeasureSpec)
        val h = View.MeasureSpec.getSize(heightMeasureSpec)
        if (aspect > 0f && w > 0 && h > 0) {
            val viewW: Int
            val viewH: Int
            if (w.toFloat() / h < aspect) {
                // 屏幕更瘦：以高为准，左右裁掉
                viewH = h
                viewW = (h * aspect).toInt()
            } else {
                // 屏幕更宽：以宽为准，上下裁掉
                viewW = w
                viewH = (w / aspect).toInt()
            }
            setMeasuredDimension(viewW, viewH)
        } else {
            super.onMeasure(widthMeasureSpec, heightMeasureSpec)
        }
    }
}

/** 圆角简约取景框（压暗挖空 + 圆角四角 + 扫描线），命中后动画画出圆角高亮框。 */
private class ScanOverlay(context: Context) : View(context) {
    private val dimPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0x66000000
        style = Paint.Style.FILL
    }
    private val cornerPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.WHITE
        style = Paint.Style.STROKE
        strokeWidth = 4f
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
    }
    private val scanPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0x66FFFFFF
        style = Paint.Style.STROKE
        strokeWidth = 2f
        strokeCap = Paint.Cap.ROUND
    }
    private val hitFill = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFF3DDC84.toInt()
        style = Paint.Style.FILL
    }
    private val hitPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFF3DDC84.toInt()
        style = Paint.Style.STROKE
        strokeWidth = 5f
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
    }
    private val hitCorner = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFF3DDC84.toInt()
        style = Paint.Style.STROKE
        strokeWidth = 8f
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
    }

    private val box = RectF()
    private var detected: RectF? = null
    private var boxRadius = 28f
    private var hitProgress = 0f        // 0→1：弹出 + 描边生长
    private var hitPulse = 0f           // 0..1：持续呼吸
    private var scanPhase = 0f
    private var scanAnimator: ValueAnimator? = null
    private var hitAnimator: ValueAnimator? = null
    private var pulseAnimator: ValueAnimator? = null

    private val dimPath = Path()
    private val outlinePath = Path()
    private val segmentPath = Path()
    private val cornerPath = Path()
    private val pathMeasure = PathMeasure()
    private val overshoot = OvershootInterpolator(2.6f)

    init {
        scanAnimator = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = 2200L
            repeatCount = ValueAnimator.INFINITE
            repeatMode = ValueAnimator.REVERSE
            addUpdateListener {
                scanPhase = it.animatedValue as Float
                invalidate()
            }
            start()
        }
    }

    /** rect 为 null 时用取景框兜底（极少数设备不返回定位点）。 */
    fun showDetected(rect: RectF?) {
        detected = rect ?: RectF(box)
        scanAnimator?.cancel()
        hitAnimator?.cancel()
        pulseAnimator?.cancel()
        hitProgress = 0f
        hitPulse = 0f
        // 弹出：0.72 → 1.0 带明显过冲；同一进度驱动「一笔画出」圆角描边
        hitAnimator = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = 420L
            interpolator = DecelerateInterpolator(1.5f)
            addUpdateListener {
                hitProgress = it.animatedValue as Float
                invalidate()
            }
            start()
        }
        // 停留期间持续呼吸，让高亮框一直有动感
        pulseAnimator = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = 560L
            repeatCount = ValueAnimator.INFINITE
            repeatMode = ValueAnimator.REVERSE
            addUpdateListener {
                hitPulse = it.animatedValue as Float
                invalidate()
            }
            start()
        }
        invalidate()
    }

    override fun onDetachedFromWindow() {
        scanAnimator?.cancel()
        hitAnimator?.cancel()
        pulseAnimator?.cancel()
        super.onDetachedFromWindow()
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        val side = minOf(w, h) * 0.72f
        val l = (w - side) / 2f
        val t = (h - side) / 2f - h * 0.035f
        box.set(l, t, l + side, t + side)
        boxRadius = side * 0.085f
    }

    /**
     * 画一个「圆角 L」：从 (cx+sx*len, cy) 沿水平边回到拐角，以角点为控制点
     * 圆滑转向后沿竖直边走到 (cx, cy+sy*len)。sx/sy 为朝向框内的 ±1。
     */
    private fun drawRoundedCorner(
        canvas: Canvas, cx: Float, cy: Float,
        sx: Float, sy: Float, r: Float, len: Float, paint: Paint
    ) {
        cornerPath.reset()
        cornerPath.moveTo(cx + sx * len, cy)
        cornerPath.lineTo(cx + sx * r, cy)
        cornerPath.quadTo(cx, cy, cx, cy + sy * r)
        cornerPath.lineTo(cx, cy + sy * len)
        canvas.drawPath(cornerPath, paint)
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 0f || h <= 0f) return

        // 四周压暗，中间用 EVEN_ODD 挖出圆角取景框
        dimPath.reset()
        dimPath.addRect(0f, 0f, w, h, Path.Direction.CW)
        dimPath.addRoundRect(box, boxRadius, boxRadius, Path.Direction.CW)
        dimPath.fillType = Path.FillType.EVEN_ODD
        canvas.drawPath(dimPath, dimPaint)

        // 圆角四角（简约取景框），不再是直角 L
        val cl = box.width() * 0.13f
        drawRoundedCorner(canvas, box.left, box.top, 1f, 1f, boxRadius, cl, cornerPaint)
        drawRoundedCorner(canvas, box.right, box.top, -1f, 1f, boxRadius, cl, cornerPaint)
        drawRoundedCorner(canvas, box.left, box.bottom, 1f, -1f, boxRadius, cl, cornerPaint)
        drawRoundedCorner(canvas, box.right, box.bottom, -1f, -1f, boxRadius, cl, cornerPaint)

        // 命中前的扫描线，两端内缩避免压到圆角
        if (detected == null) {
            val y = box.top + boxRadius + (box.height() - 2f * boxRadius) * scanPhase
            canvas.drawLine(box.left + boxRadius + 8f, y, box.right - boxRadius - 8f, y, scanPaint)
        }

        val d = detected ?: return
        val p = hitProgress.coerceIn(0f, 1f)
        val scale = 0.72f + 0.28f * overshoot.getInterpolation(p)
        val hw = d.width() / 2f * scale
        val hh = d.height() / 2f * scale
        val rect = RectF(d.centerX() - hw, d.centerY() - hh, d.centerX() + hw, d.centerY() + hh)
        val radius = minOf(rect.width(), rect.height()) * 0.14f

        outlinePath.reset()
        outlinePath.addRoundRect(rect, radius, radius, Path.Direction.CW)

        // 淡绿填充渐入，随呼吸轻微起伏
        hitFill.alpha = (0x22 * p * (0.8f + 0.2f * hitPulse)).toInt()
        canvas.drawPath(outlinePath, hitFill)

        // 一笔画出圆角描边（进度由 hitProgress 驱动）
        hitPaint.alpha = (185 + 70 * hitPulse).toInt()
        pathMeasure.setPath(outlinePath, true)
        val segLen = pathMeasure.length * p
        if (segLen > 0f) {
            segmentPath.reset()
            pathMeasure.getSegment(0f, segLen, segmentPath, true)
            canvas.drawPath(segmentPath, hitPaint)
        }

        // 四角圆角加粗高亮：随进度渐显并呼吸
        hitCorner.alpha = (255 * p * (0.75f + 0.25f * hitPulse)).toInt().coerceIn(0, 255)
        val hl = minOf(rect.width(), rect.height()) * 0.20f
        drawRoundedCorner(canvas, rect.left, rect.top, 1f, 1f, radius, hl, hitCorner)
        drawRoundedCorner(canvas, rect.right, rect.top, -1f, 1f, radius, hl, hitCorner)
        drawRoundedCorner(canvas, rect.left, rect.bottom, 1f, -1f, radius, hl, hitCorner)
        drawRoundedCorner(canvas, rect.right, rect.bottom, -1f, -1f, radius, hl, hitCorner)
    }
}
