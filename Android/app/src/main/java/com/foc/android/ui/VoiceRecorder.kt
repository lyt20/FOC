/*
 * FOC - Freedom Of Communication
 * Copyright (C) 2026 lyt20
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Licensed under GNU AGPL v3.0 or later; see LICENSE for the full text.
 */

package com.foc.android.ui

import android.media.AudioFormat
import android.media.AudioRecord
import android.media.MediaRecorder
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import kotlin.concurrent.thread

/**
 * 语音条录音：8kHz / 16-bit / 单声道 PCM，停止时封装成标准 WAV。
 *
 * 用原生 [AudioRecord] 而非 WebView 的 `getUserMedia`：后者在部分机型的
 * WebView 音频栈上会返回 `NotReadableError`（权限已授予却读不到麦），
 * 原生路径只依赖 RECORD_AUDIO 权限，且能精确控制采样率与位深。
 */
class VoiceRecorder(private val cacheDir: File) {

    companion object {
        const val SAMPLE_RATE = 8000
        const val MAX_SECONDS = 60
        private const val CHANNEL = AudioFormat.CHANNEL_IN_MONO
        private const val ENCODING = AudioFormat.ENCODING_PCM_16BIT
        private const val BYTES_PER_SECOND = SAMPLE_RATE * 2   // 16-bit 单声道
        private const val WAV_HEADER_BYTES = 44
    }

    private var record: AudioRecord? = null
    private var worker: Thread? = null
    private var stream: FileOutputStream? = null
    private var target: File? = null

    @Volatile
    private var capturing = false
    private var dataBytes = 0L

    /** 采集过程中回调实时电平（0..1），供录音浮层画真实波形。 */
    var onLevel: ((Float) -> Unit)? = null

    val isRecording: Boolean get() = capturing

    /** 开始录音；返回 false 表示没权限、设备被占用或初始化失败。 */
    fun start(): Boolean {
        if (capturing) return false
        val minBuffer = try {
            AudioRecord.getMinBufferSize(SAMPLE_RATE, CHANNEL, ENCODING)
        } catch (_: Exception) {
            -1
        }
        if (minBuffer <= 0) return false
        // 缓冲区取小一点：电平回调更密（约 128ms 一次），波形更接近实时
        val bufferSize = maxOf(minBuffer, 2048)

        val rec = try {
            AudioRecord(
                MediaRecorder.AudioSource.MIC,
                SAMPLE_RATE,
                CHANNEL,
                ENCODING,
                bufferSize
            )
        } catch (_: Exception) {
            return false
        }
        if (rec.state != AudioRecord.STATE_INITIALIZED) {
            safeRelease(rec)
            return false
        }

        val file = File(cacheDir, "voice-rec.raw.wav")
        val out = try {
            FileOutputStream(file)
        } catch (_: Exception) {
            safeRelease(rec)
            return false
        }
        try {
            out.write(ByteArray(WAV_HEADER_BYTES))   // 先占位，停止时回填长度
        } catch (_: Exception) {
            try {
                out.close()
            } catch (_: Exception) {
            }
            safeRelease(rec)
            return false
        }

        record = rec
        stream = out
        target = file
        dataBytes = 0L
        capturing = true
        try {
            rec.startRecording()
        } catch (_: Exception) {
            capturing = false
            cleanup()
            target = null
            return false
        }

        worker = thread(name = "foc-voice-rec") {
            val buffer = ByteArray(bufferSize)
            while (capturing) {
                val read = try {
                    rec.read(buffer, 0, buffer.size)
                } catch (_: Exception) {
                    -1
                }
                if (read > 0) {
                    try {
                        stream?.write(buffer, 0, read)
                        dataBytes += read
                    } catch (_: Exception) {
                        break
                    }
                    onLevel?.invoke(peakOf(buffer, read))
                    if (dataBytes >= BYTES_PER_SECOND.toLong() * MAX_SECONDS) break
                } else if (read < 0) {
                    break
                }
            }
        }
        return true
    }

    /** 停止并封装 WAV；没录到数据时返回 null。返回 (文件, 秒数)。 */
    fun stop(): Pair<File, Int>? {
        if (!capturing) return null
        capturing = false
        try {
            worker?.join(600)
        } catch (_: Exception) {
        }
        worker = null
        onLevel = null
        cleanup()
        val file = target
        target = null
        val bytes = dataBytes
        dataBytes = 0L
        if (file == null || bytes <= 0) {
            if (file != null) {
                try {
                    file.delete()
                } catch (_: Exception) {
                }
            }
            return null
        }
        if (!writeWavHeader(file, bytes)) return null
        val seconds = Math.max(
            1,
            Math.min(
                MAX_SECONDS,
                Math.round(bytes / BYTES_PER_SECOND.toDouble()).toInt()
            )
        )
        return file to seconds
    }

    /** 放弃本次录音并删除临时文件。 */
    fun cancel() {
        val wasCapturing = capturing
        capturing = false
        if (wasCapturing) {
            try {
                worker?.join(400)
            } catch (_: Exception) {
            }
            worker = null
            onLevel = null
            cleanup()
        }
        target?.let {
            try {
                it.delete()
            } catch (_: Exception) {
            }
        }
        target = null
        dataBytes = 0L
    }

    /** 取一块 16-bit 小端 PCM 的峰值，归一化到 0..1。 */
    private fun peakOf(buffer: ByteArray, length: Int): Float {
        var peak = 0
        var i = 0
        while (i + 1 < length) {
            val raw = ((buffer[i + 1].toInt() shl 8) or (buffer[i].toInt() and 0xFF)).toShort()
            val abs = if (raw < 0) -raw.toInt() else raw.toInt()
            if (abs > peak) peak = abs
            i += 2
        }
        return if (peak == 0) 0f else (peak / 32768f).coerceIn(0f, 1f)
    }

    private fun cleanup() {        record?.let { safeRelease(it) }
        record = null
        try {
            stream?.flush()
        } catch (_: Exception) {
        }
        try {
            stream?.close()
        } catch (_: Exception) {
        }
        stream = null
    }

    private fun safeRelease(rec: AudioRecord) {
        try {
            rec.stop()
        } catch (_: Exception) {
        }
        try {
            rec.release()
        } catch (_: Exception) {
        }
    }

    /** 回填 44 字节 WAV 头（PCM / 单声道 / 16-bit / 8kHz）。 */
    private fun writeWavHeader(file: File, dataLen: Long): Boolean {
        return try {
            RandomAccessFile(file, "rw").use { raf ->
                val head = ByteArray(WAV_HEADER_BYTES)
                fun ascii(offset: Int, text: String) {
                    for (k in text.indices) head[offset + k] = text[k].code.toByte()
                }
                fun u32(offset: Int, value: Int) {
                    head[offset] = (value and 0xFF).toByte()
                    head[offset + 1] = ((value ushr 8) and 0xFF).toByte()
                    head[offset + 2] = ((value ushr 16) and 0xFF).toByte()
                    head[offset + 3] = ((value ushr 24) and 0xFF).toByte()
                }
                fun u16(offset: Int, value: Int) {
                    head[offset] = (value and 0xFF).toByte()
                    head[offset + 1] = ((value ushr 8) and 0xFF).toByte()
                }
                ascii(0, "RIFF")
                u32(4, (36 + dataLen).toInt())
                ascii(8, "WAVE")
                ascii(12, "fmt ")
                u32(16, 16)
                u16(20, 1)
                u16(22, 1)
                u32(24, SAMPLE_RATE)
                u32(28, BYTES_PER_SECOND)
                u16(32, 2)
                u16(34, 16)
                ascii(36, "data")
                u32(40, dataLen.toInt())
                raf.seek(0)
                raf.write(head)
            }
            true
        } catch (_: Exception) {
            false
        }
    }
}
