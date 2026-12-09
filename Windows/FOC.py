#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# FOC - Freedom Of Communication
# Copyright (C) 2026 lyt20
# SPDX-License-Identifier: AGPL-3.0-or-later
# Licensed under GNU AGPL v3.0 or later; see LICENSE for the full text.

"""
FOC - Freedom Of Communication（去中心化即时通讯，单文件 Python 实现）

特性：
  - 公钥即身份：Ed25519 签名密钥 + X25519 加密密钥
  - 私钥加密存储：PBKDF2-HMAC-SHA256 + AES-256-GCM，首次启动设置密码，之后每次启动输入密码解锁
  - 本地数据加密：从身份私钥派生存储密钥，SQLite 敏感字段与接收文件加密保存，读取时透明解密
  - 每条消息签名，可验证发送者、内容、收件人、发送时间
  - 消息端到端加密：X25519 + HKDF + AES-256-GCM
  - 文件传输：正文 [files=base64(JSON)] 承载分片，接收端重组校验 SHA-256 后落盘
  - 每个节点同时运行 WebSocket 服务端与客户端
  - 直连优先；无法直连时经已连接节点中继，中继只转发密文，无法解密
  - 中继按信封 SHA-256 哈希防环：收到或转发过的哈希不再转发
  - 每条消息必须携带工作量证明（SHA-256，20 位前导零，约 0.5–1 秒算力）
  - 中继与接收端先验 PoW 再验签：垃圾流量被挡在昂贵的签名校验之前
  - 中继聚合转发：以 1 秒为窗口收齐本窗口内所有信封，合并成一批帧发给每个邻居
  - 收到消息自动回执；发送状态（待送达/已送达/失败）记录在本地并在 /history 标注
  - 联系人仅由用户手动添加；节点列表自动传播（去重、退避重连），不传播联系人
  - 双向联系人：只接收已添加为联系人的节点消息；陌生人消息不落库、不回执
  - 节点列表条目只是候选：逐条实际连接并通过身份校验后才写入本机节点表
  - 手动/引导/联系人拨号可使用临时 burst 名额，连接稳定后自动转为普通连接
  - 握手 PoW：拨号方必须完成工作量证明，数据绑定目标节点 ID、自身 ID、时间戳与对端挑战
  - 聊天记录容量阈值可配置（config.json 的 history_limit_mb 或 --history-limit-mb，0 为不限制）
  - SQLite 本地持久化，交互式 CLI
  - 内置本地 Web 操作界面（HTTP + SSE，默认 127.0.0.1:8780），浏览器收发消息替代 CLI

依赖：
  pip install websockets cryptography prompt_toolkit

用法：
  python FOC.py                 # 直接运行：自动使用当前目录的 FOCDATA（不存在则初始化）
  python FOC.py init
  python FOC.py id
  python FOC.py start --listen 0.0.0.0:8765            # 同时启动 CLI 与 Web 界面
  python FOC.py start --web --web-listen 0.0.0.0:8780  # 仅 Web 界面（不进入 CLI）
  python FOC.py start --listen "[::]:8765"             # IPv6 + IPv4 双栈监听
  python FOC.py start --advertise ws://example.com:8765/dchat   # 用域名对外公布

密码说明：
  - 首次运行会要求设置身份密码，之后每次启动都需要输入密码解锁私钥。
  - 私钥使用 PBKDF2-HMAC-SHA256 + AES-256-GCM 加密后保存在 identity.json。
  - 密码无法找回：忘记密码只能删除数据目录并重新生成身份。

本地数据：
  - 消息正文、原始信封、联系人别名/头像、文件名等敏感字段加密后写入 SQLite，读取时透明解密。
  - 接收文件以加密形式保存在 files/，通过 Web 界面下载或 /exportfile 导出为普通文件。
  - 本地存储密钥从身份私钥派生，启动解锁后自动可用。

地址说明：
  - 节点地址支持 IPv4、IPv6（字面量需方括号）与域名，如 ws://[::1]:8765/dchat、ws://example.com:8765/dchat
  - 监听 :: 时会同时绑定 IPv4，避免 Windows 上 v6only 导致 IPv4 不可达

打包（Nuitka）：
  python -m nuitka --onefile --console FOC.py

预留扩展：
  - 内容类型通过 DchatNode.register_content_handler 注册（图片等）
  - 信封 meta 字段用于分片元数据，已纳入签名与 AES-GCM AAD
  - Transport 协议允许替换 WebSocket 传输
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import concurrent.futures
import contextlib
import errno
import getpass
import hashlib
import io
import ipaddress
import json
import logging
import os
import queue
import re
import secrets
import shutil
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import zipfile
import zlib
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Callable, Iterator, Optional, Protocol
from urllib.parse import parse_qs, quote, unquote, urlparse, urlunparse

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from websockets.asyncio.client import connect as ws_connect
from websockets.asyncio.server import serve as ws_serve
from websockets.exceptions import ConnectionClosed

try:
    from prompt_toolkit import PromptSession
    from prompt_toolkit.history import FileHistory
    from prompt_toolkit.patch_stdout import patch_stdout

    HAS_PROMPT_TOOLKIT = True
except Exception:  # 允许在未安装 prompt_toolkit 时降级
    PromptSession = None  # type: ignore[assignment]
    FileHistory = None  # type: ignore[assignment]
    patch_stdout = None  # type: ignore[assignment]
    HAS_PROMPT_TOOLKIT = False

APP_NAME = "foc"
APP_DISPLAY_NAME = "FOC"
APP_FULL_NAME = "Freedom Of Communication"
AUTO_DATA_DIR_NAME = "FOCDATA"
APP_VERSION = "0.8.0"
PROTOCOL_VERSION = 3       # 帧/握手/信封协议版本（v3 引入握手挑战响应）
IDENTITY_VERSION = 2       # 身份卡版本，与协议版本解耦，旧身份卡继续有效
IDENTITY_KDF_ALG = "pbkdf2-sha256"
IDENTITY_KDF_ITERATIONS = 300000       # 密码派生迭代次数
IDENTITY_KDF_MIN_ITERATIONS = 100000   # 读取时允许的最小迭代次数
IDENTITY_KDF_MAX_ITERATIONS = 2000000  # 防止恶意文件用超高迭代次数拖慢启动
IDENTITY_CIPHER = "aes-256-gcm"
IDENTITY_CIPHER_AAD = b"foc/identity/v1"
LOCAL_STORE_PREFIX = "enc:v1:"       # SQLite 敏感字段密文前缀
LOCAL_STORE_AAD = b"foc/local-store/v1"
LOCAL_FILE_AAD = b"foc/local-file/v1"
LOCAL_STORE_KEY_CHECK = "foc-local-store-key-check"
LOCAL_FILE_MAGIC = b"FOCENC01"        # 本地加密文件头
LOCAL_FILE_NONCE_BYTES = 12
LOCAL_FILE_TAG_BYTES = 16
POW_ALG = "sha256"
POW_BITS = 20          # 每条消息必须完成的工作量证明难度（前导零 bit）
POW_MIN_BITS = 20      # 接收与中继接受的最低难度
POW_MAX_BITS = 24      # 允许对端索要的最高难度，防止难度勒索
POW_NONCE_RE = re.compile(r"^[0-9a-f]{16}$")
DEFAULT_PORT = 8765
DEFAULT_WEB_PORT = 8780
PORT_FALLBACK_MIN = 20000      # 端口被占用时随机重试的端口范围下界
PORT_FALLBACK_MAX = 50000      # 上界（不含）：尽量避开系统动态端口段
PORT_FALLBACK_RETRIES = 30     # 随机重试次数上限，仍未成功则交给系统分配
MAX_FRAME_BYTES = 128 * 1024
MAX_ENVELOPE_BYTES = 96 * 1024    # 单个信封上限：给中继批量重打包留出帧头余量
MAX_TEXT_BYTES = 64 * 1024
MAX_AVATAR_BYTES = 8 * 1024
MAX_AVATAR_B64_CHARS = ((MAX_AVATAR_BYTES + 2) // 3) * 4
AVATAR_MAX_DIMENSION = 1024            # 头像单边像素上限，防解压炸弹
AVATAR_MAX_PIXELS = 1024 * 1024        # 头像总像素上限
AVATAR_RENDER_SIZE = 80                # 本地统一按 80x80 渲染/压缩
AVATAR_TAG_PREFIX = "[user-logo="
AVATAR_TAG_RE = re.compile(
    r"^\[user-logo=([A-Za-z0-9+/=]{1,%d})\]" % MAX_AVATAR_B64_CHARS
)
# 文件消息：正文为 [files=base64(JSON)]，JSON 含分片元数据与分片数据
MAX_FILE_BYTES = 50 * 1024 * 1024       # 单文件上限 50 MiB
FILE_CHUNK_BYTES = 34 * 1024            # 每个分片的原始字节数（base64 后仍低于 64 KiB 正文上限）
MAX_FILE_CHUNKS = (MAX_FILE_BYTES + FILE_CHUNK_BYTES - 1) // FILE_CHUNK_BYTES
FILE_SEND_INFLIGHT = 8                  # 单个文件允许的在途未确认分片数
FILE_SEND_PRECOMPUTE = 16               # 预计算并缓存的待发分片数：ACK 到达后可直接投递下一片
MAX_FILE_NAME_BYTES = 120               # 文件名 UTF-8 字节上限
MAX_FILE_TAG_B64_CHARS = 64000          # [files=...] 中 base64 字符数上限
MAX_FILE_PENDING_BYTES = 256 * 1024 * 1024  # 同时接收中的文件总字节上限
MAX_FILE_ASSEMBLIES = 64                # 同时接收中的文件数量上限
MAX_FILE_ASSEMBLIES_PER_PEER = 8        # 单个联系人同时接收中的文件数量上限
MAX_INLINE_IMAGE_BYTES = 16 * 1024 * 1024  # 桌面无端口模式内联图片最大缓冲大小
MAX_INLINE_MEDIA_BYTES = 32 * 1024 * 1024  # 桌面无端口模式内联音频/视频最大缓冲大小
MAX_EMOJI_BYTES = 32 * 1024             # 表情原始文件上限（base64 后仍能放进群消息）
MAX_EMOJI_B64_CHARS = ((MAX_EMOJI_BYTES + 2) // 3) * 4
MAX_EMOJI_TAGS = 20                     # 单条消息最多内联表情数
MAX_EMOJI_LIBRARY = 500                 # 本地表情包库条目上限
EMOJI_MAX_DIMENSION = 2048              # 防止超大尺寸图片解压占用内存
EMOJI_MAX_PIXELS = 4_000_000
EMOJI_TAG_RE = re.compile(r"\[emoji=([A-Za-z0-9+/=]+)\]")  # 长度在回调里校验，超限统一替换
EMOJI_TAG_REPLACEMENT = "[表情]"
IMAGE_MIME_TYPES = {                    # Web 端可直接预览的图片类型（不含 SVG，避免脚本执行）
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".bmp": "image/bmp",
}
VIDEO_MIME_TYPES = {                    # Web 端可直接内联播放的视频类型
    ".mp4": "video/mp4",
    ".m4v": "video/mp4",
    ".webm": "video/webm",
    ".ogv": "video/ogg",
    ".ogg": "video/ogg",
    ".3gp": "video/3gpp",
}
AUDIO_MIME_TYPES = {                    # Web 端可直接内联播放的音频类型（语音条 / 音频文件）
    ".wav": "audio/wav",
    ".mp3": "audio/mpeg",
    ".m4a": "audio/mp4",
    ".aac": "audio/aac",
    ".opus": "audio/opus",
    ".amr": "audio/amr",
    ".flac": "audio/flac",
}
# 发送后需要保留本地加密副本、且可在 Web 端内联播放的媒体类型
INLINE_MEDIA_MIME_TYPES = {
    **IMAGE_MIME_TYPES,
    **VIDEO_MIME_TYPES,
    **AUDIO_MIME_TYPES,
}
# 历史消息里允许发送方直接预览的扩展名（图片 + 音频；视频维持原有行为）
INLINE_PREVIEW_SUFFIXES = frozenset(IMAGE_MIME_TYPES) | frozenset(AUDIO_MIME_TYPES)
IMAGE_MAX_PREVIEW_PIXELS = 24_000_000   # 自动预览的最大像素数（约 24MP）
IMAGE_MAX_PREVIEW_DIMENSION = 12_000    # 自动预览的最大单边像素
IMAGE_PLACEHOLDER_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" width="320" height="200">'
    '<rect width="320" height="200" rx="12" fill="#e8eaec"/>'
    '<text x="160" y="100" font-family="sans-serif" font-size="14" '
    'fill="#666b70" text-anchor="middle" dominant-baseline="middle">'
    "图片尺寸过大，请下载查看</text></svg>"
)
FILE_PART_TTL_SECONDS = 24 * 60 * 60    # 未完成分片的保留时长
FILE_UPLOAD_TTL_SECONDS = 60 * 60       # Web 上传临时文件保留时长
FILE_CLEANUP_INTERVAL_SECONDS = 600     # 文件临时数据清理间隔
FILE_UPLOAD_CHUNK_BYTES = 512 * 1024    # Web 上传时每个 HTTP 分片的原始字节数
FILE_TAG_PREFIX = "[files="
FILE_TAG_RE = re.compile(
    r"^\[files=([A-Za-z0-9+/=]{1,%d})\]$" % MAX_FILE_TAG_B64_CHARS
)
TS_WINDOW_MS = 5 * 60 * 1000
GOSSIP_TS_WINDOW_MS = 10 * 60 * 1000
DEFAULT_MAX_CONNECTIONS = 100          # 主动邻居上限（本机拨号建立），0 表示不限制
DEFAULT_MAX_PASSIVE_CONNECTIONS = 100  # 被动邻居上限（对端连入），0 表示不限制
DEFAULT_MANUAL_BURST = 2               # 手动/引导/联系人拨号可临时超出的额外名额
MAX_MANUAL_BURST = 32                  # 临时手动名额上限
MANUAL_STABILIZE_SECONDS = 60          # 手动连接稳定多久后转为普通连接
MANUAL_OVERFLOW_SECONDS = 300          # 超员持续多久后允许回收连接
MAX_PREAUTH_INBOUND = 64               # 未完成握手的并发上限
MAX_PREAUTH_PER_IP = 16                # 单个远端 IP 的未完成握手上限
MAX_INBOUND_PER_IP = 32                # 单个远端 IP 的已建立被动连接上限
NEIGHBOR_ROTATE_SECONDS = 60           # 主动邻居满员后，每隔多久轮换一批
NEIGHBOR_ROTATE_BATCH = 10             # 每批最多轮换多少个主动邻居（同时不超过上限的 10%）
NEIGHBOR_MIN_AGE_SECONDS = 30          # 新建立的连接至少保持多久才允许被轮换
MULTI_DEVICE_MODE = True               # 临时关闭单会话顶号，允许同一账号多设备同时在线
MAX_EXTRA_CONNECTIONS_PER_NODE = 4     # 同一节点最多保留的额外设备连接（不含主连接）
MULTIDEV_CAP = "multidev"              # 新版节点在握手 hello 中声明：同账号允许多条连接
SUB_OWN_CAP = "sub-own"                # 握手能力：只接收发件/收件为自己的数据，不转发他人数据
SUB_OWN_WATCH_MAX = 1024               # 握手时最多声明多少个“代收联系人”的哈希
TRANSPORT_IDENTITY_FILE = "transport.json"  # 每台设备独有的拨号传输身份，不随备份导出
PASSIVE_NEIGHBOR_CHECK_SECONDS = 50    # 被动邻居检查周期：未达到被动连接上限时不主动断开
MAX_PEER_LIST = 100
MAX_PEER_ROWS = 2000
MAX_PEERS_PER_IP = 2      # 同一解析后 IP 最多保留几个已验证节点，避免一台服务器用大量域名占满节点表
MAX_ALIAS_CHARS = 64
MAX_ENDPOINTS_PER_PEER = 3
MAX_META_BYTES = 4096
MAX_IDENTITY_BYTES = 4096
MAX_ENDPOINT_CHARS = 512
# 端点里不允许出现的字符：避免把 HTML/JS 片段当作地址存下来或展示出去
_ENDPOINT_FORBIDDEN_CHARS = '<>"\'`\\'
SEEN_RETENTION_MS = 7 * 24 * 60 * 60 * 1000
PENDING_RETRY_SECONDS = 10
PENDING_RETRY_ATTEMPTS = 3
MAINTENANCE_SECONDS = 5
PEER_LIST_BROADCAST_SECONDS = 120
PEER_RETRY_SECONDS = 10             # 离线节点固定每 10 秒重试一次
PEER_RECONNECT_COOLDOWN_SECONDS = 60  # 主动连接断开后，该节点冷却多久再允许重拨
PEER_REMOVE_IGNORE_SECONDS = 600      # 用户删除节点后，忽略其自动重连/推荐的时长
MAX_DIAL_FAILURES = 10              # 连续失败达到 10 次后从节点列表移除
RATE_LIMIT_PER_SECOND = 120
BAD_FRAME_WINDOW_SECONDS = 10.0      # 无效帧计数窗口
BAD_FRAME_LIMIT = 30                 # 单连接窗口内无效帧上限，超过则断开
FAKE_PACKET_MUTE_SECONDS = 30.0     # 收到伪造签名数据包后，静默丢弃该设备数据的时长（保持连接，不主动断开）
HANDSHAKE_TIMEOUT_SECONDS = 10
HANDSHAKE_POW_BITS = 18              # 拨号方 hello 的工作量证明难度（约 0.2 秒）
HANDSHAKE_POW_MIN_BITS = 18          # 服务端接受的最低握手难度
RELAY_TTL_DEFAULT = 8
RELAY_TTL_MAX = 16
MAX_RELAY_HASHES = 50000
MAX_RELAY_DROPPED = 10000   # 已验证但因 TTL/投递失败未转发的摘要上限
RELAY_BATCH_INTERVAL_SECONDS = 1.0  # 中继聚合窗口：每秒把窗口内的信封合并成一批转发
RELAY_BATCH_MAX_ITEMS = 64
RELAY_BATCH_MAX_BYTES = 96 * 1024
MAX_RELAY_QUEUE_ITEMS = 512  # 过载保护：待转发条目上限
MAX_RELAY_QUEUE_BYTES = 8 * 1024 * 1024  # 待转发条目总字节上限
PEER_VERIFY_TIMEOUT_SECONDS = 6      # 节点列表候选地址的连接验证超时
PEER_VERIFY_COOLDOWN_SECONDS = 600   # 同一 (节点, 地址) 验证失败后的冷却时间
PEER_VERIFY_CONCURRENCY = 8          # 候选节点并发探测数
MAX_PEER_VERIFY_QUEUE = 512          # 待验证候选上限，溢出直接丢弃
PEER_VERIFY_PER_WINDOW = 20          # 单个邻居每个窗口最多提交的候选数
PEER_VERIFY_GLOBAL_PER_WINDOW = 60   # 全节点每个窗口的候选探测总配额
PEER_VERIFY_WINDOW_SECONDS = 60.0    # 候选配额窗口长度
HELLO_TS_WINDOW_MS = 2 * 60 * 1000   # 握手时间戳允许的偏差窗口
ACK_CACHE_LIMIT = 2048               # 已发送 ACK 信封缓存上限（防重复重放触发重新挖矿）
ACK_DUP_MIN_INTERVAL_MS = 1000       # 同一消息重复 ACK 的最小重发间隔
MAX_HTTP_BODY_BYTES = 1024 * 1024    # Web API 请求体上限
MAX_SSE_QUEUE_ITEMS = 500            # 单个 SSE 客户端的待发送事件上限
MAX_LOG_BYTES = 10 * 1024 * 1024     # 日志轮转阈值
LOG_BACKUP_COUNT = 3
FINGERPRINT_HEX_CHARS = 32           # 指纹长度：128 bit
DEFAULT_HISTORY_LIMIT_MB = 200       # 聊天记录容量阈值默认值（MB，0 表示不限制）
MAX_HISTORY_LIMIT_MB = 1024 * 1024   # 聊天记录容量阈值上限（MB）

CONTENT_TEXT = "text/plain"
CONTENT_JSON = "application/json"
CONTENT_IMAGE_JPEG = "image/jpeg"  # 预留：图片分片
CONTENT_GROUP2 = "application/x-foc-group2"
CONTENT_GROUP2_CTRL = "application/x-foc-group2-ctrl"
CONTENT_GROUP2_STATE = "application/x-foc-group2-state"
LEGACY_GROUP_CONTENT_TYPES = frozenset(
    {"application/x-foc-group", "application/x-foc-group-ctrl"}
)
CAP_GROUP2 = "group2"
GROUP2_PROTOCOL_VERSION = 2
GROUP2_CONV_PREFIX = "g2_"           # 与旧群 g_ 会话隔离
GROUP2_BINDING_PREFIX = b"foc/group/v2"
MAX_GROUP2_MEMBERS = 32              # 单群成员上限（含群主）
GROUP2_MEMBER_CARD_MAX_BYTES = 1792  # 群成员身份卡上限：32 人约 56KB，保证群名册装得进 96KB 信封
MAX_GROUP2_GROUPS = 50              # 活跃/待处理群数量上限
MAX_GROUP2_PENDING = 10             # 本地待处理邀请上限
MAX_GROUP2_NAME_CHARS = 32
GROUP2_WRAP_BYTES = 12 + 32 + 16
GROUP2_MAX_TEXT_BYTES = 48 * 1024   # 给老中继 96 KiB 信封上限留余量
GROUP2_INVITE_TTL_MS = 7 * 24 * 60 * 60 * 1000
GROUP2_SYNC_MIN_INTERVAL_SECONDS = 10.0
GROUP2_SYNC_REPLY_MIN_SECONDS = 5.0
GROUP2_JOIN_RETRY_INITIAL_SECONDS = 15.0
GROUP2_JOIN_RETRY_MAX_SECONDS = 300.0
GROUP2_MAINTENANCE_TICK_SECONDS = 15.0
GROUP2_STALE_MESSAGE_MS = 10 * 60 * 1000
# 离线数据归档与联系人互同步
CONTENT_OFFLINE_SYNC = "application/x-foc-offline-sync"
CAP_OFFLINE_DATA = "offline_data1"
OFFLINE_PROTOCOL_VERSION = 1
OFFLINE_DEFAULT_LIMIT_MB = 200
OFFLINE_MIN_LIMIT_MB = 200
OFFLINE_MAX_LIMIT_MB = 4096
OFFLINE_DEFAULT_RETENTION_HOURS = 24
OFFLINE_MAX_RETENTION_HOURS = 24
OFFLINE_DEFAULT_INTERVAL_HOURS = 6
OFFLINE_DEFAULT_ROUND_MAX_MB = 32
OFFLINE_SYNC_CHUNK_BYTES = 56 * 1024
OFFLINE_SYNC_MAGIC = b"FOCSYNC1\n"
OFFLINE_SYNC_MAX_META_BYTES = 2048
OFFLINE_SYNC_HAVE_PAGE_ITEMS = 2000
OFFLINE_SYNC_MAX_HAVE_ITEMS = 50000
OFFLINE_SYNC_BUNDLE_PAGE_PACKETS = 256
OFFLINE_SYNC_BUNDLE_PAGE_BYTES = 8 * 1024 * 1024
OFFLINE_SYNC_MAX_ASSEMBLY_BYTES = 64 * 1024 * 1024
OFFLINE_SYNC_MAX_ASSEMBLIES = 4
OFFLINE_SYNC_MAX_ASSEMBLIES_PER_PEER = 2
OFFLINE_SYNC_MAX_HAVE_PAGES = 100
OFFLINE_SYNC_MAX_HAVE_BYTES = 16 * 1024 * 1024
OFFLINE_SYNC_MAX_WANT_PAGES = 128
OFFLINE_SYNC_MAX_QUEUED_WANT_HASHES = 50000
OFFLINE_SYNC_ROUND_TIMEOUT_SECONDS = 180
OFFLINE_SYNC_ABSOLUTE_TIMEOUT_SECONDS = 1800
OFFLINE_SYNC_RETRY_DELAYS = (30, 120, 300)
OFFLINE_SYNC_WAIT_HAVE_SECONDS = 45
OFFLINE_SYNC_PART_TTL_SECONDS = 900
OFFLINE_SYNC_PART_MAX_AGE_SECONDS = 1800
OFFLINE_SYNC_MIN_OFFER_INTERVAL_SECONDS = 600   # 本机自动发起 OFFER 的最小间隔
OFFLINE_SYNC_IN_OFFER_INTERVAL_SECONDS = 30     # 对方同步任务仍在进行时的 OFFER 最小间隔
OFFLINE_SYNC_IN_OFFER_COOLDOWN_SECONDS = 3      # 对方空闲时允许快速重试/重新同步
OFFLINE_TOMBSTONE_RETENTION_MS = 7 * 24 * 60 * 60 * 1000
OFFLINE_TRIM_TICK_SECONDS = 60
# 在线心跳
CONTENT_PRESENCE = "application/x-foc-presence"
# 订阅“只收自己数据”的连接仍需要收到的群聊广播与在线心跳
SUBSCRIBER_RELAY_TYPES = frozenset(
    {CONTENT_GROUP2, CONTENT_GROUP2_CTRL, CONTENT_PRESENCE}
) | LEGACY_GROUP_CONTENT_TYPES
CAP_PRESENCE = "presence1"
PRESENCE_ACTIVE_WINDOW_MS = 120 * 1000
PRESENCE_INTERVAL_SECONDS = 60
PRESENCE_JITTER_SECONDS = 5
PRESENCE_MIN_ACCEPT_INTERVAL_MS = 20 * 1000
PRESENCE_VIRTUAL_ID = "dc1" + base64.b32encode(
    hashlib.sha256(b"foc/presence/v1").digest()[:20]
).decode("ascii").lower()
NODE_ID_RE = re.compile(r"^dc1[a-z2-7]{32}$")
SUB_OWN_WATCH_RE = re.compile(r"^[0-9a-f]{64}$")
REPL_COMMANDS = frozenset(
    {
        "/quit",
        "/exit",
        "/help",
        "/id",
        "/add",
        "/peers",
        "/contacts",
        "/chat",
        "/back",
        "/send",
        "/file",
        "/exportfile",
        "/history",
        "/verify",
        "/alias",
        "/offsync",
        "/offlinestatus",
        "/offlinepurge",
        "/delcontact",
        "/delpeer",
    }
)

log = logging.getLogger(APP_NAME)
log.addHandler(logging.NullHandler())


class DchatError(Exception):
    """可向用户展示的错误。"""


class ProtocolError(DchatError):
    """协议或密码学校验失败。"""


class FakePacketError(ProtocolError):
    """信封或身份卡签名验证失败：数据包系伪造或被篡改。

    与普通协议错误分开处理：触发方只被临时静默丢弃数据，不累计
    bad_count、不主动断开连接。
    """


class Transport(Protocol):
    async def serve(self, handler: Callable[[Any], Any], host: str, port: int) -> Any: ...

    async def connect(
        self, endpoint: str, open_timeout: float = 10, sock: Any = None
    ) -> Any: ...


# ---------------------------------------------------------------------------
# 通用工具
# ---------------------------------------------------------------------------


def now_ms() -> int:
    return int(time.time() * 1000)


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def canonical(obj: Any) -> bytes:
    """协议唯一的规范化序列化形式（签名与 AAD 都基于它）。"""
    try:
        return json.dumps(
            obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    except UnicodeEncodeError as exc:
        # JSON 允许 \ud800 之类的孤立代理字符，但 UTF-8 无法编码
        raise ProtocolError("内容包含无法编码的字符") from exc


def envelope_hash(envelope: dict) -> str:
    """用于环路防护：整个信封（含签名）的 SHA-256。"""
    return hashlib.sha256(canonical(envelope)).hexdigest()


def sub_own_watch_hash(node_id: str) -> str:
    """“不中继数据”白名单的哈希：只公布哈希，不向邻居泄露联系人 ID 列表。"""
    return hashlib.sha256(node_id.encode("utf-8")).hexdigest()


def mine_pow(envelope: dict, bits: Optional[int] = None) -> str:
    """为信封寻找满足难度要求的工作量证明 nonce，返回 16 位十六进制字符串。

    先对“除 pow/sig 外的所有字段”做一次锚定哈希，再对锚定值 + nonce 反复求哈希：
    这样每次尝试只哈希 48 字节，且 msg_id/to/密文/时间戳都被绑定，
    解出的答案不能跨消息或跨收件人复用。
    """
    bits = POW_BITS if bits is None else bits
    if bits <= 0 or bits > POW_MAX_BITS:
        raise DchatError("工作量证明难度超出范围")
    anchor = _pow_anchor(envelope)
    target = (1 << (256 - bits)).to_bytes(32, "big")
    sha256 = hashlib.sha256
    counter = 0
    while counter < (1 << 32):
        if sha256(anchor + counter.to_bytes(8, "big")).digest() < target:
            return f"{counter:016x}"
        counter += 1
    raise DchatError("工作量证明计算失败")


def _pow_anchor(envelope: dict) -> bytes:
    unsigned = {
        k: v for k, v in envelope.items() if k not in ("sig", "pow")
    }
    return hashlib.sha256(canonical(unsigned)).digest()


def verify_envelope_pow(envelope: dict, min_bits: Optional[int] = None) -> int:
    """校验信封携带的工作量证明，返回 bits；不合格抛 ProtocolError。"""
    min_bits = POW_MIN_BITS if min_bits is None else min_bits
    pow_obj = envelope.get("pow")
    if not isinstance(pow_obj, dict):
        raise ProtocolError("缺少工作量证明")
    if pow_obj.get("alg") != POW_ALG:
        raise ProtocolError("工作量证明算法不支持")
    bits = pow_obj.get("bits")
    if not isinstance(bits, int) or bits < min_bits or bits > POW_MAX_BITS:
        raise ProtocolError("工作量证明难度不符合要求")
    nonce = pow_obj.get("nonce")
    if not isinstance(nonce, str) or not POW_NONCE_RE.match(nonce):
        raise ProtocolError("工作量证明 nonce 无效")
    digest = hashlib.sha256(_pow_anchor(envelope) + bytes.fromhex(nonce)).digest()
    if digest >= (1 << (256 - bits)).to_bytes(32, "big"):
        raise ProtocolError("工作量证明不足")
    return bits


def chunk_relay_items(items: list[dict]) -> list[list[dict]]:
    """把待转发条目按条数与序列化体积拆成批次，保证单帧不超过上限。"""
    chunks: list[list[dict]] = []
    current: list[dict] = []
    size = 0
    for item in items:
        item_size = len(canonical(item)) + 2
        if current and (
            len(current) >= RELAY_BATCH_MAX_ITEMS
            or size + item_size > RELAY_BATCH_MAX_BYTES
        ):
            chunks.append(current)
            current, size = [], 0
        current.append(item)
        size += item_size
    if current:
        chunks.append(current)
    return chunks


def random_msg_id() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(16)).decode("ascii").rstrip("=")


def new_group2_nonce() -> str:
    return secrets.token_hex(16)


def derive_group2_id(owner_sign_pub: str, nonce: str) -> str:
    """群 v2 ID：绑定群主签名公钥与随机 nonce，格式保持与节点 ID 一致。"""
    if not isinstance(owner_sign_pub, str) or not isinstance(nonce, str):
        return ""
    try:
        owner_raw = b64d(owner_sign_pub)
        nonce_raw = bytes.fromhex(nonce)
    except Exception:
        return ""
    if len(owner_raw) != 32 or len(nonce_raw) != 16:
        return ""
    digest = hashlib.sha256(
        GROUP2_BINDING_PREFIX + owner_raw + nonce_raw
    ).digest()[:20]
    return "dc1" + base64.b32encode(digest).decode("ascii").lower().rstrip("=")


def group2_binding_valid(owner_sign_pub: str, nonce: str, group_id: str) -> bool:
    return bool(group_id) and derive_group2_id(owner_sign_pub, nonce) == group_id


def group2_conv_id(group_id: str) -> str:
    return GROUP2_CONV_PREFIX + group_id


def group2_id_from_conv(conv: Any) -> Optional[str]:
    if isinstance(conv, str) and conv.startswith(GROUP2_CONV_PREFIX):
        group_id = conv[len(GROUP2_CONV_PREFIX) :]
        if NODE_ID_RE.match(group_id):
            return group_id
    return None


def group2_wrap_aad(
    group_id: str, version: int, msg_id: str, from_id: str, ts_ms: int
) -> bytes:
    """群 v2 内容密钥的包裹 AAD：绑定群、名册版本、消息、发送者与时间。"""
    return canonical(
        {
            "group_id": group_id,
            "version": version,
            "msg_id": msg_id,
            "from_id": from_id,
            "ts_ms": ts_ms,
        }
    )


def short_node(node_id: str) -> str:
    if len(node_id) <= 18:
        return node_id
    return f"{node_id[:10]}...{node_id[-4:]}"


def format_time(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000).strftime("%H:%M:%S")


def format_datetime(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000).strftime("%Y-%m-%d %H:%M:%S")


def style(text: str, code: str) -> str:
    stdout = sys.stdout
    if (
        os.environ.get("NO_COLOR") is not None
        or stdout is None
        or not hasattr(stdout, "isatty")
        or not stdout.isatty()
    ):
        return text
    return f"\x1b[{code}m{text}\x1b[0m"


def enable_ansi() -> None:
    if os.name != "nt":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:
        pass


def is_ipv6_host(host: str) -> bool:
    return ":" in (host or "")


def format_host_for_url(host: str) -> str:
    """URL/展示用主机名：IPv6 字面量需要方括号包裹。"""
    host = host or ""
    if is_ipv6_host(host) and not host.startswith("["):
        return f"[{host}]"
    return host


def _is_ipv6_literal(text: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET6, text)
        return True
    except OSError:
        return False


def normalize_endpoint(raw: str, default_port: int = DEFAULT_PORT) -> str:
    raw = (raw or "").strip()
    if not raw:
        raise DchatError("地址不能为空")
    if len(raw) > MAX_ENDPOINT_CHARS:
        raise DchatError("地址过长")
    if "://" not in raw:
        raw = "ws://" + raw
    try:
        parsed = urlparse(raw)
        host = parsed.hostname
    except ValueError as exc:
        raise DchatError("地址格式无效") from exc
    if parsed.scheme not in ("ws", "wss"):
        raise DchatError("只支持 ws:// 或 wss:// 地址")
    if not host:
        if ":" in raw:
            raise DchatError(
                "地址缺少主机名（IPv6 字面量请用方括号，如 ws://[::1]:8765/dchat）"
            )
        raise DchatError("地址缺少主机名")
    try:
        port = parsed.port if parsed.port is not None else default_port
    except ValueError as exc:
        raise DchatError("端口无效") from exc
    if not (1 <= port <= 65535):
        raise DchatError("端口超出范围")
    host_display = f"[{host}]" if ":" in host else host
    path = parsed.path or "/dchat"
    if any(ch in host for ch in _ENDPOINT_FORBIDDEN_CHARS) or any(
        ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in host
    ):
        raise DchatError("地址包含非法字符")
    if any(ch in path for ch in _ENDPOINT_FORBIDDEN_CHARS) or any(
        ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in path
    ):
        raise DchatError("地址路径包含非法字符")
    return urlunparse((parsed.scheme, f"{host_display}:{port}", path, "", "", ""))


def parse_listen(raw: str) -> tuple[str, int]:
    if raw is not None and not isinstance(raw, str):
        raise DchatError("监听地址必须是字符串")
    raw = (raw or "").strip()
    if not raw:
        return "0.0.0.0", DEFAULT_PORT
    if raw.isdigit():
        port = int(raw)
        if not (0 <= port <= 65535):
            raise DchatError("监听端口超出范围")
        return "0.0.0.0", port
    if raw.startswith("["):
        # [::1]:8765 或 [::]（省略端口）
        host_body, _, port_text = raw.rpartition("]:")
        if host_body:
            host = host_body[1:]
        elif raw.endswith("]"):
            host, port_text = raw[1:-1], ""
        else:
            raise DchatError("IPv6 监听地址格式错误，示例：[::]:8765")
    elif _is_ipv6_literal(raw):
        # 允许不带方括号、也不带端口的 IPv6 字面量，如 ::、::1
        host, port_text = raw, ""
    elif ":" in raw:
        host, _, port_text = raw.rpartition(":")
    else:
        return raw, DEFAULT_PORT
    if not port_text:
        return host or "0.0.0.0", DEFAULT_PORT
    try:
        port = int(port_text)
    except ValueError as exc:
        raise DchatError("监听端口无效") from exc
    if not (0 <= port <= 65535):
        raise DchatError("监听端口超出范围")
    return host or "0.0.0.0", port


def is_port_unavailable_error(exc: OSError) -> bool:
    """判断异常是否表示端口不可用：已被占用，或被系统排除/无权限绑定。"""
    if exc.errno == errno.EADDRINUSE or getattr(exc, "winerror", None) == 10048:
        return True
    # Windows 的排除端口段（如 Hyper-V 保留端口）会返回 WSAEACCES 10013
    return exc.errno == errno.EACCES or getattr(exc, "winerror", None) == 10013


def random_listen_port(exclude: int = 0) -> int:
    """随机挑一个监听端口，并避免与上一次尝试的端口相同。"""
    while True:
        port = PORT_FALLBACK_MIN + secrets.randbelow(
            PORT_FALLBACK_MAX - PORT_FALLBACK_MIN
        )
        if port != exclude:
            return port


def detect_lan_ip(family: int = socket.AF_INET) -> str:
    """探测本机对外地址；family 决定取 IPv4 还是 IPv6。"""
    probe = (
        ("2001:4860:4860::8888", 80) if family == socket.AF_INET6 else ("8.8.8.8", 80)
    )
    sock = socket.socket(family, socket.SOCK_DGRAM)
    try:
        sock.connect(probe)
        return sock.getsockname()[0]
    except OSError:
        return "::1" if family == socket.AF_INET6 else "127.0.0.1"
    finally:
        sock.close()


def format_fingerprint(fp_hex: str) -> str:
    return "-".join(fp_hex[i : i + 4] for i in range(0, len(fp_hex), 4))


def normalize_fingerprint(text: str) -> str:
    return re.sub(r"[^0-9a-f]", "", text.lower())


_TERMINAL_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?)"
)
_TERMINAL_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def sanitize_terminal(text: str) -> str:
    """移除 ANSI/OSC 转义与行控制字符，防止远端消息注入终端控制序列。"""
    text = _TERMINAL_ESCAPE_RE.sub("", text)
    return _TERMINAL_CONTROL_RE.sub("", text)


_AVATAR_DATA_URL_RE = re.compile(
    r"^data:image/(png|jpe?g|gif|webp);base64,([A-Za-z0-9+/=]+)$",
    re.IGNORECASE,
)


def detect_image_mime(data: bytes) -> Optional[str]:
    """按文件头识别头像格式，不信任声明的 MIME。"""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


def avatar_dimensions_ok(data: bytes) -> bool:
    """只按文件头校验头像尺寸，不真正解码；避免小文件解压成巨图（解压炸弹）。"""
    mime = detect_image_mime(data)
    suffix = {
        "image/png": ".png",
        "image/jpeg": ".jpg",
        "image/gif": ".gif",
        "image/webp": ".webp",
    }.get(mime or "")
    if suffix is None:
        return False
    dimensions = image_dimensions(data, suffix)
    if dimensions is None:
        return False
    width, height = dimensions
    return (
        0 < width <= AVATAR_MAX_DIMENSION
        and 0 < height <= AVATAR_MAX_DIMENSION
        and width * height <= AVATAR_MAX_PIXELS
    )


def avatar_data_url_from_b64(b64_text: str) -> Optional[str]:
    """把裸 base64 头像转成 data URL；格式或大小不合法时返回 None。"""
    if not b64_text or len(b64_text) > MAX_AVATAR_B64_CHARS:
        return None
    try:
        raw = b64d(b64_text)
    except Exception:
        return None
    if not raw or len(raw) > MAX_AVATAR_BYTES:
        return None
    mime = detect_image_mime(raw)
    if mime is None:
        return None
    if not avatar_dimensions_ok(raw):
        return None
    return f"data:{mime};base64,{b64_text}"


def normalize_avatar(value: str) -> str:
    """校验并规范化用户设置的头像；空字符串表示清除。"""
    text = (value or "").strip()
    if not text:
        return ""
    match = _AVATAR_DATA_URL_RE.match(text)
    b64_text = match.group(2) if match else text
    if len(b64_text) > MAX_AVATAR_B64_CHARS:
        raise DchatError(f"头像过大（上限 {MAX_AVATAR_BYTES // 1024} KiB）")
    try:
        raw = b64d(b64_text)
    except Exception as exc:
        raise DchatError("头像不是有效的 base64") from exc
    if not raw:
        raise DchatError("头像内容为空")
    if len(raw) > MAX_AVATAR_BYTES:
        raise DchatError(f"头像过大（上限 {MAX_AVATAR_BYTES // 1024} KiB）")
    mime = detect_image_mime(raw)
    if mime is None:
        raise DchatError("头像只支持 PNG/JPEG/GIF/WebP")
    if not avatar_dimensions_ok(raw):
        raise DchatError(
            f"头像尺寸过大（单边最多 {AVATAR_MAX_DIMENSION} 像素）"
        )
    return f"data:{mime};base64,{b64_text}"


def avatar_base64_from_data_url(data_url: str) -> str:
    if not data_url:
        return ""
    _, sep, b64_text = data_url.rpartition(",")
    return b64_text if sep else ""


def split_avatar_prefix(text: str) -> tuple[str, Optional[str]]:
    """拆分正文开头的 [user-logo=...]；返回 (正文, 头像 data URL)。"""
    match = AVATAR_TAG_RE.match(text)
    if match is None:
        return text, None
    return text[match.end():], avatar_data_url_from_b64(match.group(1))


_FILENAME_FORBIDDEN_RE = re.compile(r'[\x00-\x1f\x7f<>:"/\\|?*]')


def sanitize_filename(name: str, fallback: str = "file") -> str:
    """把任意文件名清洗成可安全落盘的单段名称（去掉路径与特殊字符）。"""
    text = (name or "").strip().replace("\\", "/").rsplit("/", 1)[-1]
    text = _FILENAME_FORBIDDEN_RE.sub("_", text).strip(" .")
    if not text or text in (".", ".."):
        text = fallback
    while text and len(text.encode("utf-8")) > MAX_FILE_NAME_BYTES:
        text = text[:-1]
    return text or fallback


def format_file_size(size: int) -> str:
    value = max(0, int(size or 0))
    if value >= 1024 * 1024 * 1024:
        return f"{value / 1024 / 1024 / 1024:.2f} GB"
    if value >= 1024 * 1024:
        return f"{value / 1024 / 1024:.1f} MB"
    if value >= 1024:
        return f"{value / 1024:.1f} KB"
    return f"{value} B"


def build_file_tag(chunk: dict) -> str:
    """构造文件分片正文：[files=base64(JSON)]。"""
    raw = json.dumps(chunk, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return f"{FILE_TAG_PREFIX}{b64e(raw)}]"


def parse_file_tag(text: str) -> Optional[dict]:
    """解析文件分片正文；不是文件消息时返回 None，格式错误时抛 ProtocolError。"""
    if not text.startswith(FILE_TAG_PREFIX):
        return None
    match = FILE_TAG_RE.fullmatch(text)
    if match is None:
        raise ProtocolError("文件消息格式无效")
    try:
        raw = b64d(match.group(1))
        payload = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("文件消息编码无效") from exc
    if not isinstance(payload, dict) or payload.get("v") != 1:
        raise ProtocolError("文件消息版本不支持")
    file_id = payload.get("id")
    if not isinstance(file_id, str) or re.fullmatch(r"[0-9a-f]{64}", file_id) is None:
        raise ProtocolError("文件 ID 无效")
    name = payload.get("n")
    if (
        not isinstance(name, str)
        or not name
        or len(name.encode("utf-8")) > MAX_FILE_NAME_BYTES
    ):
        raise ProtocolError("文件名无效")
    size = payload.get("s")
    if not isinstance(size, int) or size <= 0 or size > MAX_FILE_BYTES:
        raise ProtocolError("文件大小无效")
    total = payload.get("t")
    expected_total = (size + FILE_CHUNK_BYTES - 1) // FILE_CHUNK_BYTES
    if not isinstance(total, int) or total != expected_total:
        raise ProtocolError("文件分片数量无效")
    index = payload.get("i")
    if not isinstance(index, int) or index < 0 or index >= total:
        raise ProtocolError("文件分片序号无效")
    data_b64 = payload.get("d")
    if not isinstance(data_b64, str) or not data_b64:
        raise ProtocolError("文件分片内容无效")
    try:
        data = b64d(data_b64)
    except Exception as exc:
        raise ProtocolError("文件分片编码无效") from exc
    expected_size = (
        FILE_CHUNK_BYTES
        if index < total - 1
        else size - FILE_CHUNK_BYTES * (total - 1)
    )
    if len(data) != expected_size:
        raise ProtocolError("文件分片长度不符")
    return {
        "file_id": file_id,
        "name": sanitize_filename(name),
        "size": size,
        "index": index,
        "total": total,
        "data": data,
    }


def encode_offline_sync_file(obj: dict) -> bytes:
    """把同步清单/数据包编码为带魔数的压缩文件。"""
    raw = json.dumps(
        obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return OFFLINE_SYNC_MAGIC + zlib.compress(raw, 6)


def decode_offline_sync_file(data: bytes, max_plain_bytes: int) -> dict:
    """校验魔数并按上限解压同步文件，防止压缩炸弹。"""
    if not isinstance(data, (bytes, bytearray)) or not data.startswith(OFFLINE_SYNC_MAGIC):
        raise ProtocolError("同步文件格式错误")
    if len(data) > max_plain_bytes * 2:
        raise ProtocolError("同步文件过大")
    body = bytes(data[len(OFFLINE_SYNC_MAGIC) :])
    try:
        decompressor = zlib.decompressobj()
        raw = decompressor.decompress(body, max_plain_bytes)
        if decompressor.unconsumed_tail:
            raise ProtocolError("同步文件解压后超过上限")
        raw += decompressor.flush()
    except zlib.error as exc:
        raise ProtocolError("同步文件解压失败") from exc
    if len(raw) > max_plain_bytes:
        raise ProtocolError("同步文件解压后超过上限")
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("同步文件内容不是有效 JSON") from exc
    if not isinstance(obj, dict):
        raise ProtocolError("同步文件内容格式错误")
    return obj


def contact_identity(contact: Optional[dict]) -> Optional[dict]:
    """返回联系人身份卡；占位联系人（identity_json 为空）返回 None。"""
    if not contact:
        return None
    raw = contact.get("identity_json")
    if not raw:
        return None
    try:
        identity = json.loads(raw)
    except Exception:
        return None
    if (
        not isinstance(identity, dict)
        or not isinstance(identity.get("sign_pub"), str)
        or not isinstance(identity.get("dh_pub"), str)
    ):
        return None
    return identity


def resolve_data_dir(raw: Optional[str]) -> Path:
    if raw:
        return Path(raw).expanduser().resolve()
    env = os.environ.get("DCHAT_HOME")
    if env:
        return Path(env).expanduser().resolve()
    return (Path.home() / ".dchat").resolve()


def resolve_auto_data_dir() -> Path:
    """无子命令启动时使用当前目录下的 FOCDATA。"""
    return (Path.cwd() / AUTO_DATA_DIR_NAME).resolve()


def prepare_auto_data_dir(data_dir: Path) -> bool:
    """确保自动数据目录可用；返回是否缺少身份文件（需要首次设置密码）。"""
    if data_dir.exists() and not data_dir.is_dir():
        raise DchatError(f"{AUTO_DATA_DIR_NAME} 已存在但不是目录：{data_dir}")
    identity_path = data_dir / "identity.json"
    try:
        data_dir.mkdir(parents=True, exist_ok=True)
        if identity_path.exists():
            config_path = data_dir / "config.json"
            if not config_path.exists():
                config_path.write_text(
                    json.dumps(default_config(), ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
            return False
        return True
    except OSError as exc:
        raise DchatError(f"无法初始化数据目录 {data_dir}：{exc}") from exc


# ---------------------------------------------------------------------------
# 身份与密码学
# ---------------------------------------------------------------------------


def _ed_priv_bytes(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )


def _ed_pub_bytes(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def _x_priv_bytes(key: X25519PrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )


def _x_pub_bytes(key: X25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def node_id_from_sign_pub(sign_pub_b64: str) -> str:
    digest = hashlib.sha256(b64d(sign_pub_b64)).digest()[:20]
    encoded = base64.b32encode(digest).decode("ascii").rstrip("=").lower()
    return "dc1" + encoded


def fingerprint_from_sign_pub(sign_pub_b64: str) -> str:
    return hashlib.sha256(b64d(sign_pub_b64)).hexdigest()[:FINGERPRINT_HEX_CHARS]


def identity_caps(record: Any) -> list[str]:
    """读取身份卡能力位；旧身份卡没有该字段时返回空列表。"""
    if not isinstance(record, dict):
        return []
    raw = record.get("caps")
    if not isinstance(raw, list):
        return []
    caps: list[str] = []
    for item in raw[:32]:
        if isinstance(item, str) and item and len(item) <= 32 and item not in caps:
            caps.append(item)
    return caps


def identity_has_cap(record: Any, cap: str) -> bool:
    return cap in identity_caps(record)


def sign_blob(sign_priv_b64: str, data: bytes) -> str:
    key = Ed25519PrivateKey.from_private_bytes(b64d(sign_priv_b64))
    return b64e(key.sign(data))


def verify_blob(sign_pub_b64: str, data: bytes, sig_b64: str) -> bool:
    try:
        key = Ed25519PublicKey.from_public_bytes(b64d(sign_pub_b64))
        key.verify(b64d(sig_b64), data)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def create_identity_data() -> dict:
    ed_key = Ed25519PrivateKey.generate()
    dh_key = X25519PrivateKey.generate()
    record = {
        "v": IDENTITY_VERSION,
        "sign_pub": b64e(_ed_pub_bytes(ed_key)),
        "dh_pub": b64e(_x_pub_bytes(dh_key)),
        "created_ms": now_ms(),
        "caps": [CAP_GROUP2, CAP_OFFLINE_DATA, CAP_PRESENCE],
    }
    record["sig"] = sign_blob(b64e(_ed_priv_bytes(ed_key)), canonical(record))
    return {
        "v": IDENTITY_VERSION,
        "sign_priv": b64e(_ed_priv_bytes(ed_key)),
        "dh_priv": b64e(_x_priv_bytes(dh_key)),
        "identity": record,
    }


def check_identity_record(record: Any) -> str:
    """校验身份卡自签名与密钥长度，返回节点 ID。"""
    if not isinstance(record, dict):
        raise ProtocolError("身份卡格式错误")
    if record.get("v") != IDENTITY_VERSION:
        raise ProtocolError("身份卡版本不支持")
    sign_pub = record.get("sign_pub")
    dh_pub = record.get("dh_pub")
    sig = record.get("sig")
    if not isinstance(sign_pub, str) or not isinstance(dh_pub, str) or not isinstance(sig, str):
        raise ProtocolError("身份卡字段类型错误")
    try:
        sign_pub_bytes = b64d(sign_pub)
        dh_pub_bytes = b64d(dh_pub)
    except Exception as exc:
        raise ProtocolError("身份卡公钥编码错误") from exc
    if len(sign_pub_bytes) != 32 or len(dh_pub_bytes) != 32:
        raise ProtocolError("身份卡公钥长度错误")
    if len(canonical(record)) > MAX_IDENTITY_BYTES:
        raise ProtocolError("身份卡过大")
    unsigned = {k: v for k, v in record.items() if k != "sig"}
    if not verify_blob(sign_pub, canonical(unsigned), sig):
        raise FakePacketError("身份卡签名无效")
    return node_id_from_sign_pub(sign_pub)


def group2_member_card_fits(card: Any) -> bool:
    """群成员身份卡是否在预算内：32 张卡合计仍需装进 96KB 的群控制信封。"""
    try:
        return len(canonical(card)) <= GROUP2_MEMBER_CARD_MAX_BYTES
    except Exception:
        return False


def _normalize_group2_members(members: Any) -> list[dict]:
    if not isinstance(members, list) or not (1 <= len(members) <= MAX_GROUP2_MEMBERS):
        raise ProtocolError("群成员名册无效")
    result: list[dict] = []
    seen: set[str] = set()
    for card in members:
        if not isinstance(card, dict):
            raise ProtocolError("群成员身份卡无效")
        member_id = check_identity_record(card)
        if not identity_has_cap(card, CAP_GROUP2):
            raise ProtocolError("群成员不支持群聊 v2")
        if member_id in seen:
            continue
        seen.add(member_id)
        result.append(
            {
                "id": member_id,
                "identity": card,
                "sign_pub": card["sign_pub"],
                "dh_pub": card["dh_pub"],
            }
        )
    result.sort(key=lambda item: item["id"])
    return result


def build_group2_state(
    identity_file: dict,
    group_id: str,
    name: str,
    version: int,
    status: str,
    members: list[dict],
    nonce: str,
    updated_ms: Optional[int] = None,
) -> dict:
    """构造群主签名的群 v2 名册。members 为成员的自签名身份卡。"""
    owner_card = identity_file["identity"]
    cards = [dict(item) if isinstance(item, dict) else item for item in members]
    if not any(isinstance(card, dict) and card.get("sign_pub") == owner_card.get("sign_pub") for card in cards):
        cards.append(dict(owner_card))
    normalized = _normalize_group2_members(cards)
    state = {
        "pv": GROUP2_PROTOCOL_VERSION,
        "group_id": group_id,
        "name": name,
        "owner_id": identity_file["_node_id"],
        "version": int(version),
        "status": status,
        "nonce": nonce,
        "members": [item["identity"] for item in normalized],
        "updated_ms": int(updated_ms if updated_ms is not None else now_ms()),
    }
    state["sig"] = sign_blob(identity_file["sign_priv"], canonical(state))
    return state


def verify_group2_state(
    state: Any,
    expect_group_id: Optional[str] = None,
    expect_owner_id: Optional[str] = None,
) -> dict:
    """校验证群主签名名册，返回规范化结构；不信任外层转发者。"""
    if not isinstance(state, dict):
        raise ProtocolError("群名册格式错误")
    if state.get("pv") != GROUP2_PROTOCOL_VERSION:
        raise ProtocolError("群名册协议版本不支持")
    group_id = state.get("group_id")
    if not isinstance(group_id, str) or NODE_ID_RE.match(group_id) is None:
        raise ProtocolError("群名册群 ID 无效")
    if expect_group_id is not None and group_id != expect_group_id:
        raise ProtocolError("群名册群 ID 不一致")
    name = state.get("name")
    if not isinstance(name, str) or not name or len(name) > MAX_GROUP2_NAME_CHARS:
        raise ProtocolError("群名册群名称无效")
    version = state.get("version")
    if not isinstance(version, int) or version < 1 or version > 1_000_000_000:
        raise ProtocolError("群名册版本无效")
    status = state.get("status")
    if status not in ("active", "dissolved"):
        raise ProtocolError("群名册状态无效")
    owner_id = state.get("owner_id")
    if not isinstance(owner_id, str) or NODE_ID_RE.match(owner_id) is None:
        raise ProtocolError("群名册群主无效")
    if expect_owner_id is not None and owner_id != expect_owner_id:
        raise ProtocolError("群名册群主不一致")
    nonce = state.get("nonce")
    if not isinstance(nonce, str):
        raise ProtocolError("群名册随机数无效")
    members = _normalize_group2_members(state.get("members"))
    owner_member = next((item for item in members if item["id"] == owner_id), None)
    if owner_member is None:
        raise ProtocolError("群主不在群成员名册中")
    owner_sign_pub = owner_member["sign_pub"]
    if node_id_from_sign_pub(owner_sign_pub) != owner_id:
        raise ProtocolError("群主身份与节点 ID 不一致")
    if not group2_binding_valid(owner_sign_pub, nonce, group_id):
        raise ProtocolError("群 ID 与群主身份不匹配")
    sig = state.get("sig")
    if not isinstance(sig, str):
        raise ProtocolError("群名册缺少签名")
    unsigned = {key: value for key, value in state.items() if key != "sig"}
    if not verify_blob(owner_sign_pub, canonical(unsigned), sig):
        raise ProtocolError("群名册群主签名无效")
    return {
        "group_id": group_id,
        "name": name,
        "owner_id": owner_id,
        "owner_identity": owner_member["identity"],
        "owner_sign_pub": owner_sign_pub,
        "version": version,
        "status": status,
        "nonce": nonce,
        "members": members,
        "sig": sig,
        "state_hash": hashlib.sha256(canonical(state)).hexdigest(),
        "raw": state,
    }


def _identity_key(password: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations, dklen=32
    )


def _encrypt_identity_data(identity_data: dict, password: str) -> dict:
    """把私钥字段加密后包装成 identity.json 的加密格式。"""
    if not password:
        raise DchatError("密码不能为空")
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _identity_key(password, salt, IDENTITY_KDF_ITERATIONS)
    plaintext = canonical(
        {
            "sign_priv": identity_data["sign_priv"],
            "dh_priv": identity_data["dh_priv"],
        }
    )
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, IDENTITY_CIPHER_AAD)
    return {
        "v": IDENTITY_VERSION,
        "encrypted": True,
        "identity": identity_data["identity"],
        "kdf": {
            "alg": IDENTITY_KDF_ALG,
            "iterations": IDENTITY_KDF_ITERATIONS,
            "salt": b64e(salt),
        },
        "cipher": IDENTITY_CIPHER,
        "nonce": b64e(nonce),
        "ciphertext": b64e(ciphertext),
    }


def _decrypt_identity_private(raw: dict, password: Optional[str]) -> dict:
    """解密加密身份文件中的私钥字段；密码错误或文件损坏时抛 DchatError。"""
    if not password:
        raise DchatError("身份文件已加密，需要输入密码")
    kdf = raw.get("kdf")
    if not isinstance(kdf, dict) or kdf.get("alg") != IDENTITY_KDF_ALG:
        raise DchatError("身份文件加密参数无效")
    try:
        iterations = int(kdf.get("iterations"))
        salt = b64d(str(kdf.get("salt", "")))
        nonce = b64d(str(raw.get("nonce", "")))
        ciphertext = b64d(str(raw.get("ciphertext", "")))
    except Exception as exc:
        raise DchatError("身份文件加密参数无效") from exc
    if not (IDENTITY_KDF_MIN_ITERATIONS <= iterations <= IDENTITY_KDF_MAX_ITERATIONS):
        raise DchatError("身份文件加密参数超出范围")
    if len(salt) < 8 or len(nonce) != 12 or len(ciphertext) < 16:
        raise DchatError("身份文件加密参数无效")
    if raw.get("cipher") != IDENTITY_CIPHER:
        raise DchatError("身份文件加密算法不支持")
    key = _identity_key(password, salt, iterations)
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, IDENTITY_CIPHER_AAD)
    except InvalidTag as exc:
        raise DchatError("密码错误或身份文件已损坏") from exc
    try:
        private = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DchatError("身份文件解密内容无效") from exc
    if not isinstance(private, dict):
        raise DchatError("身份文件解密内容无效")
    sign_priv = private.get("sign_priv")
    dh_priv = private.get("dh_priv")
    if not isinstance(sign_priv, str) or not isinstance(dh_priv, str):
        raise DchatError("身份文件私钥字段无效")
    return {"sign_priv": sign_priv, "dh_priv": dh_priv}


def save_identity(
    data_dir: Path, identity_data: dict, password: Optional[str] = None
) -> None:
    """写入身份文件；password 为 None 时写旧版明文格式（仅测试/兼容用）。"""
    data_dir.mkdir(parents=True, exist_ok=True)
    if password is not None:
        raw = _encrypt_identity_data(identity_data, password)
    else:
        raw = {
            "v": IDENTITY_VERSION,
            "sign_priv": identity_data["sign_priv"],
            "dh_priv": identity_data["dh_priv"],
            "identity": identity_data["identity"],
        }
    identity_path = data_dir / "identity.json"
    tmp_path = data_dir / ".identity.json.tmp"
    try:
        tmp_path.write_text(
            json.dumps(raw, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        with contextlib.suppress(OSError):
            os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, identity_path)
        with contextlib.suppress(OSError):
            os.chmod(identity_path, 0o600)
    finally:
        with contextlib.suppress(OSError):
            if tmp_path.exists():
                tmp_path.unlink()


def identity_file_state(data_dir: Path) -> str:
    """返回身份文件状态：missing / encrypted / legacy / invalid。"""
    identity_path = data_dir / "identity.json"
    if not identity_path.exists():
        return "missing"
    try:
        raw = json.loads(identity_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return "invalid"
    if not isinstance(raw, dict):
        return "invalid"
    if raw.get("encrypted") is True:
        return "encrypted"
    if isinstance(raw.get("sign_priv"), str) and isinstance(raw.get("dh_priv"), str):
        return "legacy"
    return "invalid"


def load_public_identity(data_dir: Path) -> dict:
    """只读取并校验公开身份卡，不需要密码。"""
    identity_path = data_dir / "identity.json"
    if not identity_path.exists():
        raise DchatError(
            f"未找到身份文件：{identity_path}\n请直接运行程序自动初始化，或先执行 init"
        )
    try:
        raw = json.loads(identity_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DchatError(f"身份文件读取失败：{exc}") from exc
    if not isinstance(raw, dict):
        raise DchatError("身份文件格式错误")
    record = raw.get("identity")
    if not isinstance(record, dict):
        raise DchatError("身份文件格式错误")
    return {"identity": record, "_node_id": check_identity_record(record)}


def init_identity(
    data_dir: Path, force: bool = False, password: Optional[str] = None
) -> dict:
    data_dir.mkdir(parents=True, exist_ok=True)
    identity_path = data_dir / "identity.json"
    if identity_path.exists() and not force:
        raise DchatError(f"身份已存在：{identity_path}（使用 --force 覆盖）")
    identity_data = create_identity_data()
    save_identity(data_dir, identity_data, password)
    config_path = data_dir / "config.json"
    if not config_path.exists():
        config_path.write_text(
            json.dumps(default_config(), ensure_ascii=False, indent=2), encoding="utf-8"
        )
    identity_data["_node_id"] = node_id_from_sign_pub(identity_data["identity"]["sign_pub"])
    return identity_data


def load_transport_identity(data_dir: Path) -> dict:
    """加载或生成这台设备独有的“传输身份”。

    老版本节点按 node_id 只保留一条连接，同账号多设备会互相顶掉。
    拨号时改用本地传输身份（虚拟账号），消息信封仍由真实账号签名：
    老节点把每台设备当成不同节点同时接纳，收件人仍按真实账号校验联系人。
    文件保存在数据目录且不写入备份，因此导入同一备份的两台设备各自生成。
    """
    path = data_dir / TRANSPORT_IDENTITY_FILE
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if (
            isinstance(raw, dict)
            and isinstance(raw.get("sign_priv"), str)
            and isinstance(raw.get("dh_priv"), str)
        ):
            check_identity_record(raw.get("identity"))
            return raw
    except Exception:  # noqa: BLE001 - 文件损坏/缺失时直接重建
        log.info("传输身份不可用，将重新生成：%s", path)
    data = create_identity_data()
    try:
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, path)
    except OSError as exc:
        log.warning("传输身份保存失败：%s", exc)
    return data


def load_identity(data_dir: Path, password: Optional[str] = None) -> dict:
    identity_path = data_dir / "identity.json"
    if not identity_path.exists():
        raise DchatError(
            f"未找到身份文件：{identity_path}\n请直接运行程序自动初始化，或先执行 init"
        )
    try:
        raw = json.loads(identity_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DchatError(f"身份文件读取失败：{exc}") from exc
    if not isinstance(raw, dict):
        raise DchatError("身份文件格式错误")
    encrypted = raw.get("encrypted") is True
    if encrypted:
        data = {"v": IDENTITY_VERSION, "identity": raw.get("identity")}
        data.update(_decrypt_identity_private(raw, password))
    else:
        data = raw
    sign_priv_b64 = data.get("sign_priv")
    dh_priv_b64 = data.get("dh_priv")
    if not isinstance(sign_priv_b64, str) or not isinstance(dh_priv_b64, str):
        raise DchatError("身份私钥格式错误")
    try:
        sign_priv = b64d(sign_priv_b64)
        dh_priv = b64d(dh_priv_b64)
    except Exception as exc:
        raise DchatError("身份私钥编码错误") from exc
    if len(sign_priv) != 32 or len(dh_priv) != 32:
        raise DchatError("身份私钥长度错误")
    record = data.get("identity")
    if not isinstance(record, dict):
        raise DchatError("身份文件格式错误")
    if record.get("v") != IDENTITY_VERSION:
        # 身份卡升级：用原签名私钥重签身份卡，节点 ID 与密钥都不变
        migrated = {
            "v": IDENTITY_VERSION,
            "sign_pub": record.get("sign_pub"),
            "dh_pub": record.get("dh_pub"),
            "created_ms": record.get("created_ms") or now_ms(),
        }
        if not isinstance(migrated["sign_pub"], str) or not isinstance(migrated["dh_pub"], str):
            raise DchatError("身份文件格式错误")
        migrated["sig"] = sign_blob(sign_priv_b64, canonical(migrated))
        record = migrated
        data["identity"] = record
        data["v"] = IDENTITY_VERSION
        if encrypted and not password:
            raise DchatError("身份文件已加密，需要输入密码")
        # 加密文件绝不能回写成明文：用同一密码重新加密
        save_identity(
            data_dir,
            {
                "sign_priv": sign_priv_b64,
                "dh_priv": dh_priv_b64,
                "identity": record,
            },
            password if encrypted else None,
        )
        data.pop("_node_id", None)
        log.info("身份卡已升级到身份版本 %s", IDENTITY_VERSION)
    required_caps = {CAP_GROUP2, CAP_OFFLINE_DATA, CAP_PRESENCE}
    missing_caps = required_caps - set(identity_caps(record))
    if missing_caps:
        # 能力位是普通签名字段，旧节点会忽略；节点 ID 和密钥保持不变
        upgraded = dict(record)
        upgraded["caps"] = sorted(set(identity_caps(record)) | missing_caps)
        upgraded.pop("sig", None)
        upgraded["sig"] = sign_blob(sign_priv_b64, canonical(upgraded))
        record = upgraded
        data["identity"] = record
        if encrypted and not password:
            raise DchatError("身份文件已加密，需要输入密码")
        save_identity(
            data_dir,
            {
                "sign_priv": sign_priv_b64,
                "dh_priv": dh_priv_b64,
                "identity": record,
            },
            password if encrypted else None,
        )
        data.pop("_node_id", None)
        log.info("身份卡已补充能力位：%s", ", ".join(sorted(missing_caps)))
    node_id_from_record = check_identity_record(record)
    derived_sign_pub = b64e(
        _ed_pub_bytes(Ed25519PrivateKey.from_private_bytes(sign_priv))
    )
    derived_dh_pub = b64e(_x_pub_bytes(X25519PrivateKey.from_private_bytes(dh_priv)))
    if record.get("sign_pub") != derived_sign_pub:
        raise DchatError("身份文件中的签名公钥与私钥不匹配")
    if record.get("dh_pub") != derived_dh_pub:
        raise DchatError("身份文件中的加密公钥与私钥不匹配")
    data["_node_id"] = node_id_from_record
    return data


def prompt_password(
    prompt: str = "请输入身份密码：",
    provider: Optional[Callable[[str], Optional[str]]] = None,
) -> str:
    """读取密码；provider 用于桌面窗口等无法读取终端的场景。"""
    if provider is not None:
        value = provider(prompt)
        if value is None:
            raise DchatError("已取消密码输入")
        return value
    try:
        return getpass.getpass(prompt)
    except (EOFError, OSError, AttributeError) as exc:
        raise DchatError("需要从终端输入密码（当前环境无法读取密码）") from exc


def prompt_new_password(
    provider: Optional[Callable[[str], Optional[str]]] = None,
    notify_error: Optional[Callable[[str], None]] = None,
) -> str:
    def report(message: str) -> None:
        if notify_error is not None:
            notify_error(message)
        else:
            print(style(message, "31"))

    for _ in range(3):
        first = prompt_password("设置身份密码（输入不会显示）：", provider)
        if not first:
            report("密码不能为空，请重新输入")
            continue
        second = prompt_password("请再次输入密码：", provider)
        if first != second:
            report("两次输入的密码不一致，请重试")
            continue
        return first
    raise DchatError("密码设置失败")


def migrate_identity_to_encrypted(data_dir: Path, password: str) -> dict:
    """把旧版明文身份文件迁移为加密格式，节点 ID 与密钥保持不变。"""
    identity_data = load_identity(data_dir)
    save_identity(data_dir, identity_data, password)
    return load_identity(data_dir, password=password)


def change_identity_password(
    data_dir: Path, old_password: str, new_password: str
) -> dict:
    """校验旧密码后，用新密码重新加密身份私钥（新 salt/nonce）。"""
    if identity_file_state(data_dir) != "encrypted":
        raise DchatError("身份文件未加密，无需修改密码")
    if not new_password:
        raise DchatError("新密码不能为空")
    if len(new_password) < 8:
        raise DchatError("新密码至少需要 8 个字符")
    if len(new_password) > 256:
        raise DchatError("新密码过长")
    if new_password == old_password:
        raise DchatError("新密码不能与当前密码相同")
    identity_data = load_identity(data_dir, password=old_password)
    save_identity(data_dir, identity_data, new_password)
    log.info("身份密码已更新")
    return {"changed": True}


def ensure_identity_unlocked(
    data_dir: Path,
    password_provider: Optional[Callable[[str], Optional[str]]] = None,
    notify_error: Optional[Callable[[str], None]] = None,
) -> str:
    """启动前准备身份：首次设置密码、旧版迁移、已加密则验证密码。"""

    def report(message: str) -> None:
        if notify_error is not None:
            notify_error(message)
        else:
            print(style(message, "31"))

    state = identity_file_state(data_dir)
    if state == "missing":
        print(style("首次启动：需要为身份私钥设置密码。", "36"))
        print(style("密码无法找回：忘记后只能删除数据目录并重新生成身份。", "33"))
        password = prompt_new_password(
            provider=password_provider, notify_error=notify_error
        )
        init_identity(data_dir, password=password)
        print(style("身份已创建，私钥已加密保存。", "32"))
        return password
    if state == "legacy":
        print(style("检测到未加密的旧版身份文件，需要设置密码后才能启动。", "33"))
        password = prompt_new_password(
            provider=password_provider, notify_error=notify_error
        )
        migrate_identity_to_encrypted(data_dir, password)
        print(style("旧身份已加密保存，节点 ID 保持不变。", "32"))
        return password
    if state == "encrypted":
        for attempt in range(3):
            password = prompt_password(provider=password_provider)
            try:
                load_identity(data_dir, password=password)
                return password
            except DchatError as exc:
                report(f"无法解锁：{exc}")
                if attempt < 2:
                    report("请重新输入密码。")
        raise DchatError("密码错误次数过多，程序退出")
    raise DchatError(f"身份文件状态异常：{data_dir / 'identity.json'}")


def unlock_identity_for_read(data_dir: Path) -> Optional[dict]:
    """只读命令使用：解锁并返回身份，不创建、不迁移身份文件。"""
    state = identity_file_state(data_dir)
    if state == "missing":
        return None
    if state == "legacy":
        return load_identity(data_dir)
    if state == "encrypted":
        for attempt in range(3):
            password = prompt_password()
            try:
                return load_identity(data_dir, password=password)
            except DchatError as exc:
                print(style(f"无法解锁：{exc}", "31"))
                if attempt < 2:
                    print(style("请重新输入密码。", "33"))
        raise DchatError("密码错误次数过多，程序退出")
    raise DchatError(f"身份文件状态异常：{data_dir / 'identity.json'}")


def derive_storage_key(identity_file: dict) -> bytes:
    """从已解锁的身份私钥派生本地存储密钥；同一身份始终得到同一密钥。"""
    ikm = b64d(identity_file["sign_priv"]) + b64d(identity_file["dh_priv"])
    salt = hashlib.sha256(b"foc/local-store-key/salt/v1").digest()
    info = f"foc/local-store/v1|{identity_file['_node_id']}".encode("utf-8")
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=salt, info=info
    ).derive(ikm)


def encrypt_local_text(value: Optional[str], key: Optional[bytes]) -> Optional[str]:
    """加密 SQLite 中的敏感文本；无密钥时保持明文（测试/兼容模式）。"""
    if value is None or key is None:
        return value
    if value.startswith(LOCAL_STORE_PREFIX):
        return value
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(
        nonce, value.encode("utf-8"), LOCAL_STORE_AAD
    )
    return LOCAL_STORE_PREFIX + b64e(nonce + ciphertext)


def decrypt_local_text(value: Optional[str], key: Optional[bytes]) -> Optional[str]:
    """解密 SQLite 敏感文本；没有密文前缀的值视为旧版明文原样返回。"""
    if value is None or not value.startswith(LOCAL_STORE_PREFIX):
        return value
    if key is None:
        raise DchatError("本地数据已加密，需要输入身份密码解锁")
    try:
        raw = b64d(value[len(LOCAL_STORE_PREFIX):])
    except Exception as exc:
        raise DchatError("本地数据密文格式无效") from exc
    if len(raw) < 12 + 16:
        raise DchatError("本地数据密文格式无效")
    try:
        plaintext = AESGCM(key).decrypt(raw[:12], raw[12:], LOCAL_STORE_AAD)
    except InvalidTag as exc:
        raise DchatError("本地数据解密失败：身份不匹配或数据已损坏") from exc
    try:
        return plaintext.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DchatError("本地数据解密内容无效") from exc


def encrypt_local_bytes(data: bytes, key: Optional[bytes]) -> bytes:
    """加密小段二进制（文件分片）；带文件头以便识别。"""
    if key is None:
        return data
    nonce = os.urandom(LOCAL_FILE_NONCE_BYTES)
    return (
        LOCAL_FILE_MAGIC
        + nonce
        + AESGCM(key).encrypt(nonce, data, LOCAL_FILE_AAD)
    )


def decrypt_local_bytes(blob: bytes, key: Optional[bytes]) -> bytes:
    if not blob.startswith(LOCAL_FILE_MAGIC):
        return blob
    if key is None:
        raise DchatError("本地文件已加密，需要输入身份密码解锁")
    raw = blob[len(LOCAL_FILE_MAGIC):]
    if len(raw) < LOCAL_FILE_NONCE_BYTES + LOCAL_FILE_TAG_BYTES:
        raise DchatError("本地加密文件格式无效")
    try:
        return AESGCM(key).decrypt(
            raw[:LOCAL_FILE_NONCE_BYTES],
            raw[LOCAL_FILE_NONCE_BYTES:],
            LOCAL_FILE_AAD,
        )
    except InvalidTag as exc:
        raise DchatError("本地文件解密失败：身份不匹配或文件已损坏") from exc


def is_encrypted_file(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return handle.read(len(LOCAL_FILE_MAGIC)) == LOCAL_FILE_MAGIC
    except OSError:
        return False


def encrypt_file_from_parts(
    parts: list[Path],
    target: Path,
    key: Optional[bytes],
    digest: Optional[Any] = None,
) -> int:
    """按序读取明文分片，边哈希边加密写入目标文件，返回明文字节数。"""
    target.parent.mkdir(parents=True, exist_ok=True)
    total = 0
    if key is None:
        with target.open("wb") as out:
            for part in parts:
                with part.open("rb") as src:
                    while True:
                        block = src.read(1024 * 1024)
                        if not block:
                            break
                        if digest is not None:
                            digest.update(block)
                        total += len(block)
                        out.write(block)
        return total
    nonce = os.urandom(LOCAL_FILE_NONCE_BYTES)
    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    encryptor.authenticate_additional_data(LOCAL_FILE_AAD)
    with target.open("wb") as out:
        out.write(LOCAL_FILE_MAGIC)
        out.write(nonce)
        for part in parts:
            with part.open("rb") as src:
                while True:
                    block = src.read(1024 * 1024)
                    if not block:
                        break
                    if digest is not None:
                        digest.update(block)
                    total += len(block)
                    out.write(encryptor.update(block))
        out.write(encryptor.finalize())
        out.write(encryptor.tag)
    return total


def iter_decrypted_file(
    path: Path, key: Optional[bytes], chunk_size: int = 1024 * 1024
) -> Iterator[bytes]:
    """按块解密本地文件；旧版明文文件原样输出。"""
    with path.open("rb") as handle:
        magic = handle.read(len(LOCAL_FILE_MAGIC))
        if magic != LOCAL_FILE_MAGIC:
            handle.seek(0)
            while True:
                block = handle.read(chunk_size)
                if not block:
                    break
                yield block
            return
        if key is None:
            raise DchatError("本地文件已加密，需要输入身份密码解锁")
        nonce = handle.read(LOCAL_FILE_NONCE_BYTES)
        handle.seek(0, os.SEEK_END)
        end = handle.tell()
        tag_pos = end - LOCAL_FILE_TAG_BYTES
        header_end = len(LOCAL_FILE_MAGIC) + LOCAL_FILE_NONCE_BYTES
        if tag_pos < header_end:
            raise DchatError("本地加密文件格式无效")
        handle.seek(tag_pos)
        tag = handle.read(LOCAL_FILE_TAG_BYTES)
        handle.seek(header_end)
        decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()
        decryptor.authenticate_additional_data(LOCAL_FILE_AAD)
        remaining = tag_pos - header_end
        while remaining > 0:
            block = handle.read(min(chunk_size, remaining))
            if not block:
                raise DchatError("本地加密文件已损坏")
            remaining -= len(block)
            yield decryptor.update(block)
        try:
            yield decryptor.finalize()
        except InvalidTag as exc:
            raise DchatError("本地文件解密失败：身份不匹配或文件已损坏") from exc


def image_dimensions(prefix: bytes, suffix: str) -> Optional[tuple[int, int]]:
    """从图片文件头解析宽高，不依赖 Pillow/Qt。"""
    if suffix == ".png":
        if len(prefix) >= 24 and prefix[:8] == b"\x89PNG\r\n\x1a\n":
            return (
                int.from_bytes(prefix[16:20], "big"),
                int.from_bytes(prefix[20:24], "big"),
            )
    elif suffix == ".gif":
        if len(prefix) >= 10 and prefix[:6] in (b"GIF87a", b"GIF89a"):
            return (
                int.from_bytes(prefix[6:8], "little"),
                int.from_bytes(prefix[8:10], "little"),
            )
    elif suffix == ".bmp":
        if len(prefix) >= 26 and prefix[:2] == b"BM":
            return (
                abs(int.from_bytes(prefix[18:22], "little", signed=True)),
                abs(int.from_bytes(prefix[22:26], "little", signed=True)),
            )
    elif suffix in (".jpg", ".jpeg"):
        if len(prefix) < 4 or prefix[:2] != b"\xff\xd8":
            return None
        index = 2
        sof_markers = {
            0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
            0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF,
        }
        while index < len(prefix):
            if prefix[index] != 0xFF:
                return None
            # 跳过填充字节：浏览器解码器同样把连续 FF 视为标记前缀
            while index < len(prefix) and prefix[index] == 0xFF:
                index += 1
            if index >= len(prefix):
                return None
            marker = prefix[index]
            index += 1
            if marker in (0x01, 0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
                continue
            if marker == 0x00 or marker == 0xDA:
                # FF00 只应出现在压缩数据中；SOS 前必然已经过 SOF
                return None
            if index + 2 > len(prefix):
                return None
            segment = int.from_bytes(prefix[index : index + 2], "big")
            if segment < 2:
                return None
            if marker in sof_markers:
                if segment < 8 or index + 7 > len(prefix):
                    return None
                return (
                    int.from_bytes(prefix[index + 5 : index + 7], "big"),
                    int.from_bytes(prefix[index + 3 : index + 5], "big"),
                )
            index += segment
        return None
    elif suffix == ".webp":
        if (
            len(prefix) >= 30
            and prefix[:4] == b"RIFF"
            and prefix[8:12] == b"WEBP"
        ):
            fmt = prefix[12:16]
            if fmt == b"VP8X":
                return (
                    1 + int.from_bytes(prefix[24:27], "little"),
                    1 + int.from_bytes(prefix[27:30], "little"),
                )
            if fmt == b"VP8 " and prefix[23:26] == b"\x9d\x01\x2a":
                return (
                    int.from_bytes(prefix[26:28], "little") & 0x3FFF,
                    int.from_bytes(prefix[28:30], "little") & 0x3FFF,
                )
            if fmt == b"VP8L" and prefix[20] == 0x2F:
                bits = int.from_bytes(prefix[21:25], "little")
                return (
                    1 + (bits & 0x3FFF),
                    1 + ((bits >> 14) & 0x3FFF),
                )
    return None


_EMOJI_SVG_BAD_TOKENS = (
    b"<script",
    b"</script",
    b"<foreignobject",
    b"<iframe",
    b"<object",
    b"<embed",
    b"javascript:",
    b"@import",
    b"data:text/html",
    b"<!entity",
    b"<!doctype",
)
_EMOJI_SVG_EVENT_RE = re.compile(rb"\bon[a-z]+\s*=", re.IGNORECASE)
_EMOJI_SVG_EXTERNAL_RE = re.compile(
    rb"(?:href|xlink:href)\s*=\s*[\"']\s*(?!#)", re.IGNORECASE
)
_EMOJI_SVG_URL_RE = re.compile(
    rb"url\s*\(\s*[\"']?\s*(?!#)", re.IGNORECASE
)


def detect_emoji_mime(data: bytes) -> Optional[str]:
    """识别表情格式；与头像不同，这里额外支持 SVG 和 BMP。"""
    mime = detect_image_mime(data)
    if mime:
        return mime
    if len(data) >= 2 and data[:2] == b"BM":
        return "image/bmp"
    head = data[:16384].lstrip()
    if head.startswith(b"\xef\xbb\xbf"):
        head = head[3:].lstrip()
    head = head.lower()
    if head.startswith(b"<svg") or (
        head.startswith(b"<?xml") and b"<svg" in head
    ):
        return "image/svg+xml"
    return None


def validate_emoji_image(data: bytes) -> tuple[Optional[str], str]:
    """校验证表情原始字节，返回 (MIME, 错误信息)。"""
    if not data:
        return None, "表情内容为空"
    if len(data) > MAX_EMOJI_BYTES:
        return None, f"表情文件不能超过 {MAX_EMOJI_BYTES // 1024} KiB"
    mime = detect_emoji_mime(data)
    if mime is None:
        return None, "不支持的表情格式"
    if mime == "image/svg+xml":
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            return None, "SVG 表情不是有效 UTF-8"
        lowered = data.lower()
        if any(token in lowered for token in _EMOJI_SVG_BAD_TOKENS):
            return None, "SVG 表情包含不安全内容"
        if _EMOJI_SVG_EVENT_RE.search(data):
            return None, "SVG 表情包含事件脚本"
        if _EMOJI_SVG_EXTERNAL_RE.search(data) or _EMOJI_SVG_URL_RE.search(data):
            return None, "SVG 表情只能引用文档内片段，不能引用外部资源"
        return mime, ""
    suffix = {
        "image/png": ".png",
        "image/jpeg": ".jpg",
        "image/gif": ".gif",
        "image/webp": ".webp",
        "image/bmp": ".bmp",
    }.get(mime)
    if suffix is None:
        return None, "不支持的表情格式"
    dimensions = image_dimensions(data, suffix)
    if dimensions is None:
        return None, "无法识别表情图片尺寸"
    width, height = dimensions
    if (
        width <= 0
        or height <= 0
        or width > EMOJI_MAX_DIMENSION
        or height > EMOJI_MAX_DIMENSION
        or width * height > EMOJI_MAX_PIXELS
    ):
        return None, (
            f"表情尺寸过大（单边最多 {EMOJI_MAX_DIMENSION} 像素）"
        )
    return mime, ""


def normalize_emoji_text(text: str, strict: bool = False) -> str:
    """把正文中的 [emoji=base64] 校验并规范化为安全的表情标签。"""
    if not isinstance(text, str) or not text:
        return ""
    count = 0

    def repl(match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        if count > MAX_EMOJI_TAGS:
            if strict:
                raise DchatError(f"单条消息最多 {MAX_EMOJI_TAGS} 个表情")
            return EMOJI_TAG_REPLACEMENT
        encoded = match.group(1)
        if len(encoded) > MAX_EMOJI_B64_CHARS:
            if strict:
                raise DchatError("表情数据过大")
            return EMOJI_TAG_REPLACEMENT
        try:
            raw = b64d(encoded)
        except Exception:
            if strict:
                raise DchatError("表情数据不是有效 base64")
            return EMOJI_TAG_REPLACEMENT
        _mime, error = validate_emoji_image(raw)
        if error:
            if strict:
                raise DchatError(error)
            return EMOJI_TAG_REPLACEMENT
        return f"[emoji={b64e(raw)}]"

    return EMOJI_TAG_RE.sub(repl, text)


def emoji_preview_text(text: Any) -> str:
    if not isinstance(text, str):
        return ""
    return EMOJI_TAG_RE.sub(EMOJI_TAG_REPLACEMENT, text)


def local_image_dimensions(
    path: Path, key: Optional[bytes], suffix: str
) -> Optional[tuple[int, int]]:
    """读取本地文件头部并解析图片尺寸；读取失败返回 None。"""
    try:
        gen = iter_decrypted_file(path, key)
    except Exception:  # noqa: BLE001
        return None
    try:
        data = b""
        for _ in range(2):
            block = next(gen, b"")
            if not block:
                break
            data += block
            dims = image_dimensions(data, suffix)
            if dims is not None:
                return dims
            if len(data) >= 2 * 1024 * 1024:
                break
    except Exception:  # noqa: BLE001
        return None
    finally:
        with contextlib.suppress(Exception):
            gen.close()
    return None


def image_preview_allowed(path: Path, name: str, key: Optional[bytes]) -> bool:
    """限制自动内联预览的图片尺寸，避免解压炸弹拖垮渲染进程。"""
    dims = local_image_dimensions(path, key, Path(name).suffix.lower())
    if dims is None:
        return False
    width, height = dims
    return (
        0 < width <= IMAGE_MAX_PREVIEW_DIMENSION
        and 0 < height <= IMAGE_MAX_PREVIEW_DIMENSION
        and width * height <= IMAGE_MAX_PREVIEW_PIXELS
    )


def decrypt_file_to_path(path: Path, target: Path, key: Optional[bytes]) -> None:
    """把本地加密文件解密导出到指定路径。"""
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.with_name(target.name + ".tmp")
    try:
        with tmp_path.open("wb") as out:
            for block in iter_decrypted_file(path, key):
                out.write(block)
        os.replace(tmp_path, target)
    except Exception:
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise


def derive_message_key(
    dh_priv_b64: str, peer_dh_pub_b64: str, sender_id: str, recipient_id: str
) -> bytes:
    try:
        priv = X25519PrivateKey.from_private_bytes(b64d(dh_priv_b64))
        pub = X25519PublicKey.from_public_bytes(b64d(peer_dh_pub_b64))
        shared = priv.exchange(pub)
    except Exception as exc:
        raise ProtocolError("密钥协商失败") from exc
    salt = hashlib.sha256(f"{min(sender_id, recipient_id)}|{max(sender_id, recipient_id)}".encode()).digest()
    info = f"dchat/v1/dm|{sender_id}->{recipient_id}".encode()
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=salt, info=info
    ).derive(shared)


def envelope_aad(envelope: dict, from_id: str) -> bytes:
    return canonical(
        {
            "v": envelope["v"],
            "kind": envelope["kind"],
            "msg_id": envelope["msg_id"],
            "from_id": from_id,
            "to": envelope["to"],
            "ts_ms": envelope["ts_ms"],
            "content_type": envelope["content_type"],
            "meta": envelope.get("meta") or {},
        }
    )


def _unsigned_envelope(
    sender_identity_file: dict,
    sender_id: str,
    recipient_id: str,
    recipient_dh_pub: str,
    content_type: str,
    plaintext: bytes,
    meta: Optional[dict],
    msg_id: Optional[str],
) -> dict:
    """构造并加密信封（尚未附加油耗证明与签名）。"""
    meta = meta or {}
    if len(canonical(meta)) > MAX_META_BYTES:
        raise DchatError("消息元数据过大")
    key = derive_message_key(
        sender_identity_file["dh_priv"], recipient_dh_pub, sender_id, recipient_id
    )
    nonce = os.urandom(12)
    envelope = {
        "v": PROTOCOL_VERSION,
        "kind": "msg",
        "msg_id": msg_id or random_msg_id(),
        "from": sender_identity_file["identity"],
        "to": recipient_id,
        "ts_ms": now_ms(),
        "content_type": content_type,
        "meta": meta,
        "nonce": b64e(nonce),
        "ciphertext": "",
    }
    aad = envelope_aad(envelope, sender_id)
    envelope["ciphertext"] = b64e(AESGCM(key).encrypt(nonce, plaintext, aad))
    return envelope


def _seal_envelope(
    envelope: dict, sender_identity_file: dict, pow_bits: int, nonce: str
) -> dict:
    envelope["pow"] = {"alg": POW_ALG, "bits": pow_bits, "nonce": nonce}
    unsigned = {k: v for k, v in envelope.items() if k != "sig"}
    envelope["sig"] = sign_blob(
        sender_identity_file["sign_priv"], canonical(unsigned)
    )
    return envelope


def build_envelope(
    sender_identity_file: dict,
    sender_id: str,
    recipient_id: str,
    recipient_dh_pub: str,
    content_type: str,
    plaintext: bytes,
    meta: Optional[dict] = None,
    msg_id: Optional[str] = None,
    pow_bits: Optional[int] = None,
) -> dict:
    bits = POW_BITS if pow_bits is None else pow_bits
    envelope = _unsigned_envelope(
        sender_identity_file, sender_id, recipient_id, recipient_dh_pub,
        content_type, plaintext, meta, msg_id,
    )
    return _seal_envelope(
        envelope, sender_identity_file, bits, mine_pow(envelope, bits)
    )


async def mine_pow_async(
    envelope: dict, bits: Optional[int] = None, chunk: int = 20000
) -> str:
    """分片挖矿：每 2 万次哈希让出一次事件循环，避免长时间独占。"""
    bits = POW_BITS if bits is None else bits
    if bits <= 0 or bits > POW_MAX_BITS:
        raise DchatError("工作量证明难度超出范围")
    anchor = _pow_anchor(envelope)
    target = (1 << (256 - bits)).to_bytes(32, "big")
    sha256 = hashlib.sha256
    counter = 0
    while counter < (1 << 32):
        limit = min(counter + chunk, 1 << 32)
        while counter < limit:
            if sha256(anchor + counter.to_bytes(8, "big")).digest() < target:
                return f"{counter:016x}"
            counter += 1
        await asyncio.sleep(0)
    raise DchatError("工作量证明计算失败")


async def build_envelope_async(
    sender_identity_file: dict,
    sender_id: str,
    recipient_id: str,
    recipient_dh_pub: str,
    content_type: str,
    plaintext: bytes,
    meta: Optional[dict] = None,
    msg_id: Optional[str] = None,
    pow_bits: Optional[int] = None,
) -> dict:
    """异步版本：分片挖矿，期间事件循环仍可处理其他连接（20 bit 约 0.5–1 秒）。"""
    bits = POW_BITS if pow_bits is None else pow_bits
    envelope = _unsigned_envelope(
        sender_identity_file, sender_id, recipient_id, recipient_dh_pub,
        content_type, plaintext, meta, msg_id,
    )
    nonce = await mine_pow_async(envelope, bits)
    return _seal_envelope(envelope, sender_identity_file, bits, nonce)


def open_envelope(
    envelope: Any,
    self_identity_file: dict,
    self_id: str,
    ts_window_ms: Optional[int] = TS_WINDOW_MS,
) -> dict:
    """完整验证并解密信封，返回 {msg_id, from_id, identity, ts_ms, content_type, meta, payload}。"""
    if not isinstance(envelope, dict):
        raise ProtocolError("信封格式错误")
    required = (
        "v",
        "kind",
        "msg_id",
        "from",
        "to",
        "ts_ms",
        "content_type",
        "nonce",
        "ciphertext",
        "pow",
        "sig",
    )
    for key in required:
        if key not in envelope:
            raise ProtocolError(f"信封缺少字段：{key}")
    if envelope["v"] != PROTOCOL_VERSION:
        raise ProtocolError("协议版本不支持")
    if envelope["kind"] != "msg":
        raise ProtocolError("未知信封类型")
    if not isinstance(envelope["msg_id"], str) or len(envelope["msg_id"]) > 64:
        raise ProtocolError("消息 ID 无效")
    if not isinstance(envelope["to"], str):
        raise ProtocolError("收件人字段无效")
    if not isinstance(envelope["content_type"], str) or len(envelope["content_type"]) > 128:
        raise ProtocolError("内容类型无效")
    meta = envelope.get("meta") or {}
    if not isinstance(meta, dict) or len(canonical(meta)) > MAX_META_BYTES:
        raise ProtocolError("消息元数据无效")
    if len(canonical(envelope)) > MAX_ENVELOPE_BYTES:
        raise ProtocolError("信封过大")
    # 先校验工作量证明（一次哈希），再做昂贵的身份卡与信封验签
    verify_envelope_pow(envelope)

    from_id = check_identity_record(envelope["from"])
    unsigned = {k: v for k, v in envelope.items() if k != "sig"}
    if not verify_blob(envelope["from"]["sign_pub"], canonical(unsigned), envelope["sig"]):
        raise FakePacketError("签名验证失败：发送者或内容可能被篡改")
    if envelope["to"] != self_id:
        raise ProtocolError("收件人不是本节点")
    ts_ms = envelope["ts_ms"]
    if not isinstance(ts_ms, int):
        raise ProtocolError("时间戳格式错误")
    if ts_window_ms is not None and abs(now_ms() - ts_ms) > ts_window_ms:
        raise ProtocolError("消息时间超出允许窗口")
    try:
        nonce = b64d(envelope["nonce"])
        ciphertext = b64d(envelope["ciphertext"])
    except Exception as exc:
        raise ProtocolError("消息编码错误") from exc
    if len(nonce) != 12 or len(ciphertext) < 16:
        raise ProtocolError("消息密文长度错误")

    key = derive_message_key(
        self_identity_file["dh_priv"],
        envelope["from"]["dh_pub"],
        from_id,
        self_id,
    )
    aad = envelope_aad(envelope, from_id)
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise ProtocolError("解密失败：密钥不匹配或内容被篡改") from exc
    return {
        "msg_id": envelope["msg_id"],
        "from_id": from_id,
        "identity": envelope["from"],
        "ts_ms": ts_ms,
        "content_type": envelope["content_type"],
        "meta": meta,
        "payload": plaintext,
    }


async def build_group2_envelope_async(
    sender_identity_file: dict,
    sender_id: str,
    group_id: str,
    version: int,
    content_type: str,
    plaintext: bytes,
    member_dh_pubs: dict[str, str],
    msg_id: Optional[str] = None,
    pow_bits: Optional[int] = None,
) -> dict:
    """构造群 v2 信封：正文用一次性 K 加密，K 按当前名册成员分别包裹。"""
    bits = POW_BITS if pow_bits is None else pow_bits
    msg_id = msg_id or random_msg_id()
    ts_ms = now_ms()
    meta = {
        "gv": GROUP2_PROTOCOL_VERSION,
        "group_id": group_id,
        "version": int(version),
        "wraps": "",
    }
    envelope = {
        "v": PROTOCOL_VERSION,
        "kind": "msg",
        "msg_id": msg_id,
        "from": sender_identity_file["identity"],
        "to": group_id,
        "ts_ms": ts_ms,
        "content_type": content_type,
        "meta": meta,
        "nonce": "",
        "ciphertext": "",
    }
    content_key = os.urandom(32)
    wrap_aad = group2_wrap_aad(group_id, int(version), msg_id, sender_id, ts_ms)
    chunks = []
    for member_id, member_dh_pub in member_dh_pubs.items():
        try:
            pairwise_key = derive_message_key(
                sender_identity_file["dh_priv"], member_dh_pub, sender_id, member_id
            )
        except Exception:
            continue
        wrap_nonce = os.urandom(12)
        chunks.append(
            wrap_nonce + AESGCM(pairwise_key).encrypt(wrap_nonce, content_key, wrap_aad)
        )
    if not chunks:
        raise DchatError("群内没有可加密的成员")
    meta["wraps"] = b64e(b"".join(chunks))
    if len(canonical(meta)) > MAX_META_BYTES:
        raise DchatError("群成员过多，无法构造群消息")
    body_nonce = os.urandom(12)
    envelope["nonce"] = b64e(body_nonce)
    envelope["ciphertext"] = b64e(
        AESGCM(content_key).encrypt(
            body_nonce, plaintext, envelope_aad(envelope, sender_id)
        )
    )
    if len(canonical(envelope)) > MAX_ENVELOPE_BYTES:
        raise DchatError("群消息过大，无法通过旧中继")
    pow_nonce = await mine_pow_async(envelope, bits)
    return _seal_envelope(envelope, sender_identity_file, bits, pow_nonce)


def open_group2_envelope(
    envelope: Any,
    self_identity_file: dict,
    self_id: str,
    ts_window_ms: int = TS_WINDOW_MS,
) -> dict:
    """验证群 v2 信封公开部分；正文解密由调用方按名册成员关系完成。"""
    if not isinstance(envelope, dict):
        raise ProtocolError("群信封格式错误")
    required = (
        "v",
        "kind",
        "msg_id",
        "from",
        "to",
        "ts_ms",
        "content_type",
        "nonce",
        "ciphertext",
        "pow",
        "sig",
    )
    for key in required:
        if key not in envelope:
            raise ProtocolError(f"群信封缺少字段：{key}")
    if envelope["v"] != PROTOCOL_VERSION or envelope["kind"] != "msg":
        raise ProtocolError("群信封版本或类型不支持")
    if not isinstance(envelope["msg_id"], str) or len(envelope["msg_id"]) > 64:
        raise ProtocolError("群消息 ID 无效")
    group_id = envelope["to"]
    if not isinstance(group_id, str) or NODE_ID_RE.match(group_id) is None:
        raise ProtocolError("群 ID 无效")
    if envelope["content_type"] not in (CONTENT_GROUP2, CONTENT_GROUP2_CTRL):
        raise ProtocolError("群内容类型无效")
    meta = envelope.get("meta") or {}
    if not isinstance(meta, dict) or len(canonical(meta)) > MAX_META_BYTES:
        raise ProtocolError("群消息元数据无效")
    if (
        meta.get("gv") != GROUP2_PROTOCOL_VERSION
        or meta.get("group_id") != group_id
        or not isinstance(meta.get("version"), int)
        or not (1 <= int(meta["version"]) <= 1_000_000_000)
        or not isinstance(meta.get("wraps"), str)
        or len(meta["wraps"]) > MAX_META_BYTES
    ):
        raise ProtocolError("群消息元数据无效")
    if len(canonical(envelope)) > MAX_ENVELOPE_BYTES:
        raise ProtocolError("群信封过大")
    verify_envelope_pow(envelope)
    from_id = check_identity_record(envelope["from"])
    unsigned = {key: value for key, value in envelope.items() if key != "sig"}
    if not verify_blob(envelope["from"]["sign_pub"], canonical(unsigned), envelope["sig"]):
        raise FakePacketError("群信封签名验证失败")
    ts_ms = envelope["ts_ms"]
    if not isinstance(ts_ms, int) or abs(now_ms() - ts_ms) > ts_window_ms:
        raise ProtocolError("群消息时间无效")
    try:
        nonce = b64d(envelope["nonce"])
        ciphertext = b64d(envelope["ciphertext"])
    except Exception as exc:
        raise ProtocolError("群消息编码错误") from exc
    if len(nonce) != 12 or len(ciphertext) < 16:
        raise ProtocolError("群消息密文长度错误")
    return {
        "msg_id": envelope["msg_id"],
        "from_id": from_id,
        "identity": envelope["from"],
        "ts_ms": ts_ms,
        "content_type": envelope["content_type"],
        "meta": meta,
        "version": int(meta["version"]),
        "nonce": nonce,
        "ciphertext": ciphertext,
        "body_aad": envelope_aad(envelope, from_id),
        "wrap_aad": group2_wrap_aad(
            group_id, int(meta["version"]), envelope["msg_id"], from_id, ts_ms
        ),
    }


def verify_envelope_public(
    envelope: Any, ts_window_ms: Optional[int] = GOSSIP_TS_WINDOW_MS
) -> dict:
    """中继节点使用：只验证信封的公开签名，不检查收件人、不解密。"""
    if not isinstance(envelope, dict):
        raise ProtocolError("中继信封格式错误")
    required = (
        "v",
        "kind",
        "msg_id",
        "from",
        "to",
        "ts_ms",
        "content_type",
        "nonce",
        "ciphertext",
        "pow",
        "sig",
    )
    for key in required:
        if key not in envelope:
            raise ProtocolError(f"中继信封缺少字段：{key}")
    if envelope["v"] != PROTOCOL_VERSION or envelope["kind"] != "msg":
        raise ProtocolError("中继信封版本或类型不支持")
    if not isinstance(envelope["msg_id"], str) or len(envelope["msg_id"]) > 64:
        raise ProtocolError("中继消息 ID 无效")
    to_id = envelope["to"]
    if not isinstance(to_id, str) or not NODE_ID_RE.match(to_id):
        raise ProtocolError("中继收件人无效")
    if not isinstance(envelope["content_type"], str) or len(envelope["content_type"]) > 128:
        raise ProtocolError("中继内容类型无效")
    meta = envelope.get("meta") or {}
    if not isinstance(meta, dict) or len(canonical(meta)) > MAX_META_BYTES:
        raise ProtocolError("中继消息元数据无效")
    if len(canonical(envelope)) > MAX_ENVELOPE_BYTES:
        raise ProtocolError("中继信封过大")
    verify_envelope_pow(envelope)
    from_id = check_identity_record(envelope["from"])
    unsigned = {k: v for k, v in envelope.items() if k != "sig"}
    if not verify_blob(envelope["from"]["sign_pub"], canonical(unsigned), envelope["sig"]):
        raise FakePacketError("中继信封签名无效")
    if not isinstance(envelope["ts_ms"], int):
        raise ProtocolError("中继时间戳无效")
    # 中继侧也做时间窗检查，避免旧信封在重启后被反复验签/转发
    if ts_window_ms is not None and abs(now_ms() - envelope["ts_ms"]) > ts_window_ms:
        raise ProtocolError("中继时间戳超出允许窗口")
    try:
        nonce = b64d(envelope["nonce"])
        ciphertext = b64d(envelope["ciphertext"])
    except Exception as exc:
        raise ProtocolError("中继消息编码错误") from exc
    if len(nonce) != 12 or len(ciphertext) < 16:
        raise ProtocolError("中继消息密文长度错误")
    return {
        "msg_id": envelope["msg_id"],
        "from_id": from_id,
        "to": to_id,
        "ts_ms": envelope["ts_ms"],
        "identity": envelope["from"],
    }


# ---------------------------------------------------------------------------
# 本地存储
# ---------------------------------------------------------------------------

SCHEMA = """
CREATE TABLE IF NOT EXISTS contacts (
    node_id TEXT PRIMARY KEY,
    alias TEXT,
    identity_json TEXT,
    verified INTEGER NOT NULL DEFAULT 0,
    first_seen_ms INTEGER NOT NULL,
    last_seen_ms INTEGER NOT NULL,
    avatar TEXT,
    muted INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS messages (
    msg_id TEXT NOT NULL,
    peer_id TEXT NOT NULL,
    direction TEXT NOT NULL,
    ts_ms INTEGER NOT NULL,
    recv_ms INTEGER,
    content_type TEXT NOT NULL,
    body TEXT NOT NULL,
    status TEXT NOT NULL,
    delivered_ms INTEGER,
    raw TEXT,
    recovered INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (msg_id, peer_id)
);
CREATE INDEX IF NOT EXISTS idx_messages_peer ON messages(peer_id, ts_ms);
CREATE TABLE IF NOT EXISTS unread (
    peer_id TEXT PRIMARY KEY,
    count INTEGER NOT NULL DEFAULT 0,
    updated_ms INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS files (
    file_id TEXT NOT NULL,
    peer_id TEXT NOT NULL,
    direction TEXT NOT NULL,
    name TEXT NOT NULL,
    size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    status TEXT NOT NULL,
    path TEXT,
    msg_id TEXT NOT NULL,
    ts_ms INTEGER NOT NULL,
    chunks_total INTEGER NOT NULL,
    chunks_done INTEGER NOT NULL DEFAULT 0,
    updated_ms INTEGER NOT NULL,
    error TEXT,
    PRIMARY KEY (file_id, peer_id, direction, msg_id)
);
CREATE INDEX IF NOT EXISTS idx_files_msg ON files(msg_id, peer_id);
CREATE TABLE IF NOT EXISTS groups2 (
    group_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    owner_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    status TEXT NOT NULL,
    nonce TEXT,
    state_json TEXT,
    owner_identity TEXT,
    member_count INTEGER NOT NULL DEFAULT 0,
    expires_ms INTEGER NOT NULL DEFAULT 0,
    muted INTEGER NOT NULL DEFAULT 0,
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS group2_members (
    group_id TEXT NOT NULL,
    member_id TEXT NOT NULL,
    sign_pub TEXT,
    dh_pub TEXT,
    role TEXT NOT NULL,
    joined_ms INTEGER NOT NULL,
    PRIMARY KEY (group_id, member_id)
);
CREATE TABLE IF NOT EXISTS group2_messages (
    msg_id TEXT NOT NULL,
    group_id TEXT NOT NULL,
    sender_id TEXT NOT NULL,
    direction TEXT NOT NULL,
    version INTEGER NOT NULL,
    ts_ms INTEGER NOT NULL,
    body TEXT NOT NULL,
    status TEXT NOT NULL,
    PRIMARY KEY (msg_id, group_id, sender_id)
);
CREATE INDEX IF NOT EXISTS idx_group2_messages ON group2_messages(group_id, ts_ms);
CREATE TABLE IF NOT EXISTS group2_deliveries (
    msg_id TEXT NOT NULL,
    group_id TEXT NOT NULL,
    member_id TEXT NOT NULL,
    status TEXT NOT NULL,
    updated_ms INTEGER NOT NULL,
    PRIMARY KEY (msg_id, group_id, member_id)
);
CREATE INDEX IF NOT EXISTS idx_group2_deliveries_msg
    ON group2_deliveries(msg_id, group_id);
CREATE TABLE IF NOT EXISTS group2_tombstones (
    group_id TEXT NOT NULL,
    member_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    version INTEGER NOT NULL,
    notice_json TEXT,
    updated_ms INTEGER NOT NULL,
    PRIMARY KEY (group_id, member_id, kind)
);
CREATE TABLE IF NOT EXISTS group2_invites (
    group_id TEXT NOT NULL,
    member_id TEXT NOT NULL,
    identity_json TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL,
    PRIMARY KEY (group_id, member_id)
);
CREATE TABLE IF NOT EXISTS emojis (
    emoji_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    mime TEXT NOT NULL,
    data TEXT NOT NULL,
    size INTEGER NOT NULL,
    created_ms INTEGER NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS peers (
    node_id TEXT PRIMARY KEY,
    endpoints TEXT NOT NULL,
    last_seen_ms INTEGER NOT NULL DEFAULT 0,
    last_attempt_ms INTEGER NOT NULL DEFAULT 0,
    fail_count INTEGER NOT NULL DEFAULT 0,
    source TEXT,
    endpoint_trusted INTEGER NOT NULL DEFAULT 0,
    ip_key TEXT
);
CREATE TABLE IF NOT EXISTS seen (
    msg_id TEXT NOT NULL,
    from_id TEXT NOT NULL,
    seen_ms INTEGER NOT NULL,
    PRIMARY KEY (msg_id, from_id)
);
CREATE INDEX IF NOT EXISTS idx_seen_time ON seen(seen_ms);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS offline_packets (
    packet_hash TEXT PRIMARY KEY,
    msg_id TEXT NOT NULL,
    from_id TEXT NOT NULL,
    to_id TEXT NOT NULL,
    ts_ms INTEGER NOT NULL,
    archived_ms INTEGER NOT NULL,
    content_type TEXT NOT NULL,
    kind TEXT NOT NULL,
    size INTEGER NOT NULL,
    self_role TEXT NOT NULL,
    envelope TEXT NOT NULL,
    recovered INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_offline_logical
    ON offline_packets(from_id, msg_id);
CREATE INDEX IF NOT EXISTS idx_offline_ts ON offline_packets(ts_ms);
CREATE INDEX IF NOT EXISTS idx_offline_from ON offline_packets(from_id, ts_ms);
CREATE INDEX IF NOT EXISTS idx_offline_to ON offline_packets(to_id, ts_ms);
CREATE TABLE IF NOT EXISTS offline_tombstones (
    msg_id TEXT NOT NULL,
    peer_id TEXT NOT NULL,
    deleted_ms INTEGER NOT NULL,
    reason TEXT,
    PRIMARY KEY (msg_id, peer_id)
);
CREATE INDEX IF NOT EXISTS idx_offline_tombstones_time
    ON offline_tombstones(deleted_ms);
CREATE TABLE IF NOT EXISTS offline_sync_state (
    peer_id TEXT PRIMARY KEY,
    round_id TEXT,
    role TEXT,
    phase TEXT,
    started_ms INTEGER NOT NULL DEFAULT 0,
    updated_ms INTEGER NOT NULL DEFAULT 0,
    last_ok_ms INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    bytes_in INTEGER NOT NULL DEFAULT 0,
    bytes_out INTEGER NOT NULL DEFAULT 0,
    packets_in INTEGER NOT NULL DEFAULT 0,
    packets_out INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS contact_activity (
    node_id TEXT PRIMARY KEY,
    last_envelope_ms INTEGER NOT NULL,
    last_heartbeat_ms INTEGER NOT NULL DEFAULT 0,
    updated_ms INTEGER NOT NULL
);
"""


class Store:
    def __init__(
        self,
        db_path: Path,
        message_limit_bytes: Optional[int] = None,
        storage_key: Optional[bytes] = None,
    ):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._files_root = (db_path.parent / "files").resolve()
        self.storage_key = storage_key
        self.conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.executescript(SCHEMA)
        self.conn.commit()
        self._migrate()
        self._message_limit_bytes = (
            int(message_limit_bytes)
            if message_limit_bytes is not None and int(message_limit_bytes) > 0
            else None
        )
        self._message_bytes = (
            self._sum_message_bytes() if self._message_limit_bytes else 0
        )
        self._group2_message_bytes = (
            self._sum_group2_message_bytes() if self._message_limit_bytes else 0
        )
        if self._message_limit_bytes:
            self.trim_messages()
            self.trim_group2_messages()
            self.purge_orphan_files()

    def _migrate(self) -> None:
        columns = {
            row["name"]
            for row in self.conn.execute("PRAGMA table_info(messages)").fetchall()
        }
        if "delivered_ms" not in columns:
            try:
                with self.conn:
                    self.conn.execute(
                        "ALTER TABLE messages ADD COLUMN delivered_ms INTEGER"
                    )
            except sqlite3.OperationalError:
                pass
        # 迁移：contacts.identity_json 改为可空，支持身份未知的占位联系人
        contact_cols = self.conn.execute("PRAGMA table_info(contacts)").fetchall()
        notnull_map = {row["name"]: row["notnull"] for row in contact_cols}
        if notnull_map.get("identity_json") == 1:
            with self.conn:
                self.conn.executescript(
                    "CREATE TABLE contacts_new ("
                    "node_id TEXT PRIMARY KEY, alias TEXT, identity_json TEXT, "
                    "verified INTEGER NOT NULL DEFAULT 0, "
                    "first_seen_ms INTEGER NOT NULL, last_seen_ms INTEGER NOT NULL);"
                    "INSERT INTO contacts_new SELECT * FROM contacts;"
                    "DROP TABLE contacts;"
                    "ALTER TABLE contacts_new RENAME TO contacts;"
                )
        # 迁移：contacts 增加头像列
        contact_cols = {
            row["name"]
            for row in self.conn.execute("PRAGMA table_info(contacts)").fetchall()
        }
        if "avatar" not in contact_cols:
            with self.conn:
                self.conn.execute("ALTER TABLE contacts ADD COLUMN avatar TEXT")
        # 迁移：contacts 增加消息免打扰标记
        if "muted" not in contact_cols:
            with self.conn:
                self.conn.execute(
                    "ALTER TABLE contacts ADD COLUMN muted INTEGER NOT NULL DEFAULT 0"
                )
        # 迁移：peers 增加“端点已验证”标记；旧库中的端点默认不可信
        peer_cols = {
            row["name"]
            for row in self.conn.execute("PRAGMA table_info(peers)").fetchall()
        }
        if "endpoint_trusted" not in peer_cols:
            with self.conn:
                self.conn.execute(
                    "ALTER TABLE peers ADD COLUMN endpoint_trusted INTEGER NOT NULL DEFAULT 0"
                )
        # 迁移：记录验证/连接时解析到的 IP，用于限制同一服务器的节点数量
        if "ip_key" not in peer_cols:
            with self.conn:
                self.conn.execute("ALTER TABLE peers ADD COLUMN ip_key TEXT")
        # 迁移：groups2 增加群级消息免打扰标记
        group2_cols = {
            row["name"]
            for row in self.conn.execute("PRAGMA table_info(groups2)").fetchall()
        }
        if "muted" not in group2_cols:
            with self.conn:
                self.conn.execute(
                    "ALTER TABLE groups2 ADD COLUMN muted INTEGER NOT NULL DEFAULT 0"
                )
        # 迁移：emojis 增加排序字段，旧库按原有“最新在前”的显示顺序初始化
        emoji_cols = {
            row["name"]
            for row in self.conn.execute("PRAGMA table_info(emojis)").fetchall()
        }
        if "sort_order" not in emoji_cols:
            with self.conn:
                self.conn.execute(
                    "ALTER TABLE emojis ADD COLUMN sort_order INTEGER NOT NULL DEFAULT 0"
                )
                rows = self.conn.execute(
                    "SELECT emoji_id FROM emojis ORDER BY created_ms DESC, emoji_id"
                ).fetchall()
                for index, row in enumerate(rows):
                    self.conn.execute(
                        "UPDATE emojis SET sort_order=? WHERE emoji_id=?",
                        (index, row["emoji_id"]),
                    )
        # 迁移：msg_id 改为按发送者作用域，避免跨发送者冲突/抢占
        if self._pk_columns("seen") != ["msg_id", "from_id"]:
            with self.conn:
                self.conn.executescript(
                    "CREATE TABLE seen_new ("
                    "msg_id TEXT NOT NULL, from_id TEXT NOT NULL, seen_ms INTEGER NOT NULL, "
                    "PRIMARY KEY (msg_id, from_id));"
                    "INSERT OR IGNORE INTO seen_new(msg_id, from_id, seen_ms) "
                    "SELECT msg_id, from_id, seen_ms FROM seen;"
                    "DROP TABLE seen;"
                    "ALTER TABLE seen_new RENAME TO seen;"
                    "CREATE INDEX IF NOT EXISTS idx_seen_time ON seen(seen_ms);"
                )
        if self._pk_columns("messages") != ["msg_id", "peer_id"]:
            with self.conn:
                self.conn.executescript(
                    "CREATE TABLE messages_new ("
                    "msg_id TEXT NOT NULL, peer_id TEXT NOT NULL, direction TEXT NOT NULL, "
                    "ts_ms INTEGER NOT NULL, recv_ms INTEGER, content_type TEXT NOT NULL, "
                    "body TEXT NOT NULL, status TEXT NOT NULL, delivered_ms INTEGER, raw TEXT, "
                    "PRIMARY KEY (msg_id, peer_id));"
                    "INSERT OR IGNORE INTO messages_new("
                    "msg_id, peer_id, direction, ts_ms, recv_ms, content_type, body, "
                    "status, delivered_ms, raw) "
                    "SELECT msg_id, peer_id, direction, ts_ms, recv_ms, content_type, body, "
                    "status, delivered_ms, raw FROM messages;"
                    "DROP TABLE messages;"
                    "ALTER TABLE messages_new RENAME TO messages;"
                    "CREATE INDEX IF NOT EXISTS idx_messages_peer ON messages(peer_id, ts_ms);"
                )
        message_cols = {
            row["name"]
            for row in self.conn.execute("PRAGMA table_info(messages)").fetchall()
        }
        if "recovered" not in message_cols:
            with self.conn:
                self.conn.execute(
                    "ALTER TABLE messages ADD COLUMN recovered INTEGER NOT NULL DEFAULT 0"
                )
        # 迁移：files 主键纳入 msg_id，允许同一文件多次发送各自保留记录
        if self._pk_columns("files") != [
            "file_id", "peer_id", "direction", "msg_id"
        ]:
            with self.conn:
                self.conn.executescript(
                    "CREATE TABLE files_new ("
                    "file_id TEXT NOT NULL, peer_id TEXT NOT NULL, direction TEXT NOT NULL, "
                    "name TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL, "
                    "status TEXT NOT NULL, path TEXT, msg_id TEXT NOT NULL, "
                    "ts_ms INTEGER NOT NULL, chunks_total INTEGER NOT NULL, "
                    "chunks_done INTEGER NOT NULL DEFAULT 0, updated_ms INTEGER NOT NULL, "
                    "error TEXT, PRIMARY KEY (file_id, peer_id, direction, msg_id));"
                    "INSERT OR IGNORE INTO files_new("
                    "file_id, peer_id, direction, name, size, sha256, status, path, msg_id, "
                    "ts_ms, chunks_total, chunks_done, updated_ms, error) "
                    "SELECT file_id, peer_id, direction, name, size, sha256, status, path, "
                    "msg_id, ts_ms, chunks_total, chunks_done, updated_ms, error FROM files;"
                    "DROP TABLE files;"
                    "ALTER TABLE files_new RENAME TO files;"
                    "CREATE INDEX IF NOT EXISTS idx_files_msg ON files(msg_id, peer_id);"
                )
        # 迁移：群消息主键纳入 sender_id，避免不同成员使用同一 msg_id 时互相覆盖
        if self._pk_columns("group2_messages") != [
            "msg_id", "group_id", "sender_id"
        ]:
            with self.conn:
                self.conn.executescript(
                    "BEGIN;"
                    "CREATE TABLE group2_messages_new ("
                    "msg_id TEXT NOT NULL, group_id TEXT NOT NULL, sender_id TEXT NOT NULL, "
                    "direction TEXT NOT NULL, version INTEGER NOT NULL, ts_ms INTEGER NOT NULL, "
                    "body TEXT NOT NULL, status TEXT NOT NULL, "
                    "PRIMARY KEY (msg_id, group_id, sender_id));"
                    "INSERT OR IGNORE INTO group2_messages_new("
                    "msg_id, group_id, sender_id, direction, version, ts_ms, body, status) "
                    "SELECT msg_id, group_id, sender_id, direction, version, ts_ms, body, status "
                    "FROM group2_messages;"
                    "DROP TABLE group2_messages;"
                    "ALTER TABLE group2_messages_new RENAME TO group2_messages;"
                    "CREATE INDEX IF NOT EXISTS idx_group2_messages "
                    "ON group2_messages(group_id, ts_ms);"
                    "COMMIT;"
                )
        self.conn.commit()

    def _pk_columns(self, table: str) -> list[str]:
        """返回表的联合主键列（按主键顺序）；无主键返回空列表。"""
        try:
            rows = self.conn.execute(f"PRAGMA table_info({table})").fetchall()
        except sqlite3.DatabaseError:
            return []
        pk_columns = [
            (int(row["pk"]), row["name"])
            for row in rows
            if int(row["pk"] or 0) > 0
        ]
        pk_columns.sort(key=lambda item: item[0])
        return [name for _, name in pk_columns]

    # -- 本地存储加密 ---------------------------------------------------

    def _enc(self, value: Optional[str]) -> Optional[str]:
        return encrypt_local_text(value, self.storage_key)

    def _dec(self, value: Optional[str]) -> Optional[str]:
        return decrypt_local_text(value, self.storage_key)

    def _contact_row(self, row: sqlite3.Row) -> dict:
        item = dict(row)
        item["alias"] = self._dec(item.get("alias"))
        item["avatar"] = self._dec(item.get("avatar"))
        return item

    def _file_row(self, row: sqlite3.Row) -> dict:
        item = dict(row)
        item["name"] = self._dec(item.get("name")) or ""
        item["path"] = self._dec(item.get("path"))
        item["error"] = self._dec(item.get("error"))
        return item

    def get_meta(self, key: str) -> Optional[str]:
        row = self.conn.execute(
            "SELECT value FROM meta WHERE key=?", (key,)
        ).fetchone()
        return row["value"] if row else None

    def set_meta(self, key: str, value: str) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES(?, ?)", (key, value)
            )

    def needs_storage_migration(self) -> bool:
        return (
            self.storage_key is not None
            and self.get_meta("local_store_enc_version") != "1"
        )

    def verify_storage_key(self) -> None:
        """校验数据库确实属于当前身份，避免换身份后读到乱码。"""
        if self.storage_key is None:
            return
        value = self.get_meta("local_store_key_check")
        if not value:
            return
        try:
            check = self._dec(value)
        except DchatError as exc:
            raise DchatError("本地数据库与当前身份不匹配，无法解密本地数据") from exc
        if check != LOCAL_STORE_KEY_CHECK:
            raise DchatError("本地数据库与当前身份不匹配")

    def migrate_sensitive_columns(self) -> bool:
        """把旧版明文敏感字段原地加密；已加密字段不会重复加密。"""
        if self.storage_key is None:
            return False
        migrated = self.needs_storage_migration()
        if migrated:
            with self.conn:
                for row in self.conn.execute(
                    "SELECT rowid AS rid, body, raw FROM messages"
                ).fetchall():
                    body = self._enc(row["body"])
                    raw = self._enc(row["raw"])
                    if body != row["body"] or raw != row["raw"]:
                        self.conn.execute(
                            "UPDATE messages SET body=?, raw=? WHERE rowid=?",
                            (body, raw, row["rid"]),
                        )
                for row in self.conn.execute(
                    "SELECT node_id, alias, avatar FROM contacts"
                ).fetchall():
                    alias = self._enc(row["alias"])
                    avatar = self._enc(row["avatar"])
                    if alias != row["alias"] or avatar != row["avatar"]:
                        self.conn.execute(
                            "UPDATE contacts SET alias=?, avatar=? WHERE node_id=?",
                            (alias, avatar, row["node_id"]),
                        )
                for row in self.conn.execute(
                    "SELECT file_id, peer_id, direction, name, path, error FROM files"
                ).fetchall():
                    name = self._enc(row["name"])
                    path = self._enc(row["path"])
                    error = self._enc(row["error"])
                    if (
                        name != row["name"]
                        or path != row["path"]
                        or error != row["error"]
                    ):
                        self.conn.execute(
                            "UPDATE files SET name=?, path=?, error=? "
                            "WHERE file_id=? AND peer_id=? AND direction=?",
                            (
                                name,
                                path,
                                error,
                                row["file_id"],
                                row["peer_id"],
                                row["direction"],
                            ),
                        )
                for row in self.conn.execute(
                    "SELECT key, value FROM settings"
                ).fetchall():
                    value = self._enc(row["value"])
                    if value != row["value"]:
                        self.conn.execute(
                            "UPDATE settings SET value=? WHERE key=?",
                            (value, row["key"]),
                        )
                self.conn.execute(
                    "INSERT OR REPLACE INTO meta(key, value) "
                    "VALUES('local_store_enc_version','1')"
                )
        with self.conn:
            if not self.get_meta("local_store_key_check"):
                self.conn.execute(
                    "INSERT OR REPLACE INTO meta(key, value) "
                    "VALUES('local_store_key_check', ?)",
                    (self._enc(LOCAL_STORE_KEY_CHECK),),
                )
        if migrated and self._message_limit_bytes:
            self._message_bytes = self._sum_message_bytes()
            self.trim_messages()
        return migrated

    # -- 聊天记录容量 ---------------------------------------------------

    @staticmethod
    def _message_size(body: Optional[str], raw: Optional[str]) -> int:
        """单条消息占用的逻辑字节数（正文 + 原始信封，UTF-8）。"""
        return len((body or "").encode("utf-8")) + len((raw or "").encode("utf-8"))

    def _sum_message_bytes(self) -> int:
        row = self.conn.execute(
            "SELECT COALESCE(SUM("
            "length(CAST(COALESCE(body, '') AS BLOB)) + "
            "length(CAST(COALESCE(raw, '') AS BLOB))"
            "), 0) AS total FROM messages"
        ).fetchone()
        return int(row["total"] or 0) if row else 0

    def trim_messages(self) -> int:
        """按容量阈值删除最旧的聊天记录，返回删除条数。"""
        with self.conn:
            return self._trim_messages_locked()

    def _trim_messages_locked(self) -> int:
        """在调用方的事务内按阈值裁剪；未设置阈值时不动作。"""
        if not self._message_limit_bytes:
            return 0
        removed = 0
        while self._message_bytes > self._message_limit_bytes:
            overflow = self._message_bytes - self._message_limit_bytes
            rows = self.conn.execute(
                "SELECT rowid AS rid, msg_id, peer_id, "
                "length(CAST(COALESCE(body, '') AS BLOB)) + "
                "length(CAST(COALESCE(raw, '') AS BLOB)) AS size "
                "FROM messages ORDER BY rowid ASC LIMIT 200"
            ).fetchall()
            if not rows:
                self._message_bytes = 0
                break
            freed = 0
            rowids: list[int] = []
            trimmed: list[tuple[str, str]] = []
            for row in rows:
                rowids.append(int(row["rid"]))
                trimmed.append((str(row["msg_id"]), str(row["peer_id"])))
                freed += int(row["size"] or 0)
                if freed >= overflow:
                    break
            if not rowids:
                break
            # 被容量策略裁掉的消息也要加墓碑并删除离线归档，
            # 否则下一次同步会从对端把它们重新恢复回来。
            now = now_ms()
            self.conn.executemany(
                "INSERT OR REPLACE INTO offline_tombstones("
                "msg_id, peer_id, deleted_ms, reason) VALUES(?,?,?,?)",
                [(msg_id, peer_id, now, "history_trimmed") for msg_id, peer_id in trimmed],
            )
            for msg_id, peer_id in trimmed:
                self.conn.execute(
                    "DELETE FROM offline_packets WHERE msg_id=? AND "
                    "(from_id=? OR to_id=?)",
                    (msg_id, peer_id, peer_id),
                )
            placeholders = ",".join("?" for _ in rowids)
            self.conn.execute(
                f"DELETE FROM messages WHERE rowid IN ({placeholders})", rowids
            )
            self._message_bytes = max(0, self._message_bytes - freed)
            removed += len(rowids)
            self._purge_orphan_files_locked()
        return removed

    def purge_orphan_files(self) -> None:
        """清理没有对应消息的文件记录和磁盘文件。"""
        with self.conn:
            self._purge_orphan_files_locked()

    def _purge_orphan_files_locked(self) -> None:
        rows = self.conn.execute(
            "SELECT f.* FROM files f LEFT JOIN messages m "
            "ON m.msg_id=f.msg_id AND m.peer_id=f.peer_id "
            "WHERE m.msg_id IS NULL AND f.status NOT IN ('sending','receiving')"
        ).fetchall()
        for file_row in rows:
            self.conn.execute(
                "DELETE FROM files WHERE file_id=? AND peer_id=? AND direction=? "
                "AND msg_id=?",
                (
                    file_row["file_id"],
                    file_row["peer_id"],
                    file_row["direction"],
                    file_row["msg_id"],
                ),
            )
            alive = self.conn.execute(
                "SELECT 1 FROM files WHERE file_id=? AND peer_id=? LIMIT 1",
                (file_row["file_id"], file_row["peer_id"]),
            ).fetchone()
            if alive:
                continue
            path = self._file_row(file_row).get("path")
            if not path:
                continue
            try:
                target = Path(path).resolve()
                if str(target).startswith(str(self._files_root) + os.sep):
                    target.unlink(missing_ok=True)
            except OSError:
                continue

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self.conn.close()

    # -- 联系人 ---------------------------------------------------------

    def upsert_contact(self, node_id: str, identity: dict, alias: Optional[str] = None) -> None:
        now = now_ms()
        row = self.get_contact(node_id)
        if alias:
            alias = alias[:MAX_ALIAS_CHARS]
        identity_json = json.dumps(identity, ensure_ascii=False, sort_keys=True)
        with self.conn:
            if row is None:
                self.conn.execute(
                    "INSERT INTO contacts(node_id, alias, identity_json, verified, first_seen_ms, last_seen_ms) "
                    "VALUES(?,?,?,?,?,?)",
                    (node_id, self._enc(alias), identity_json, 0, now, now),
                )
            else:
                new_alias = alias if alias else row["alias"]
                self.conn.execute(
                    "UPDATE contacts SET identity_json=?, alias=?, last_seen_ms=? WHERE node_id=?",
                    (identity_json, self._enc(new_alias), now, node_id),
                )

    def get_contact(self, node_id: str) -> Optional[dict]:
        row = self.conn.execute(
            "SELECT * FROM contacts WHERE node_id=?", (node_id,)
        ).fetchone()
        return self._contact_row(row) if row else None

    # -- 未读计数（持久化，重启/切后台不丢） -------------------------

    def increase_unread(self, peer_id: str) -> int:
        peer_id = (peer_id or "").strip()
        if not peer_id:
            return 0
        now = now_ms()
        with self.conn:
            self.conn.execute(
                "INSERT OR IGNORE INTO unread(peer_id, count, updated_ms) VALUES(?, 0, ?)",
                (peer_id, now),
            )
            self.conn.execute(
                "UPDATE unread SET count=count+1, updated_ms=? WHERE peer_id=?",
                (now, peer_id),
            )
        row = self.conn.execute(
            "SELECT count FROM unread WHERE peer_id=?", (peer_id,)
        ).fetchone()
        return int(row["count"]) if row else 0

    def clear_unread(self, peer_id: str) -> None:
        peer_id = (peer_id or "").strip()
        if not peer_id:
            return
        with self.conn:
            self.conn.execute("DELETE FROM unread WHERE peer_id=?", (peer_id,))

    def unread_map(self) -> dict[str, int]:
        return {
            str(row["peer_id"]): int(row["count"])
            for row in self.conn.execute(
                "SELECT peer_id, count FROM unread WHERE count > 0"
            )
        }

    def find_contacts(self, query: str) -> list[dict]:
        query = query.strip()
        if not query:
            return []
        # 别名字段已加密，无法用 SQL LIKE，改为解密后在小规模联系人表中匹配
        lower = query.lower()
        result: dict[str, dict] = {}
        for row in self.conn.execute("SELECT * FROM contacts").fetchall():
            item = self._contact_row(row)
            alias = item.get("alias") or ""
            node_id = item["node_id"]
            if (
                node_id.lower() == lower
                or alias.lower() == lower
                or node_id.lower().startswith(lower)
            ):
                result[node_id] = item
        return list(result.values())

    def list_contacts(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM contacts ORDER BY last_seen_ms DESC"
        ).fetchall()
        return [self._contact_row(row) for row in rows]

    def set_alias(self, node_id: str, alias: str) -> None:
        alias = (alias or "")[:MAX_ALIAS_CHARS]
        with self.conn:
            self.conn.execute(
                "UPDATE contacts SET alias=? WHERE node_id=?",
                (self._enc(alias or None), node_id),
            )

    def set_verified(self, node_id: str, verified: bool) -> None:
        with self.conn:
            self.conn.execute(
                "UPDATE contacts SET verified=? WHERE node_id=?",
                (1 if verified else 0, node_id),
            )

    def set_contact_avatar(self, node_id: str, avatar: Optional[str]) -> bool:
        """更新联系人头像；未发生变化时返回 False。"""
        row = self.get_contact(node_id)
        if row is None:
            return False
        new_avatar = avatar or ""
        if (row.get("avatar") or "") == new_avatar:
            return False
        with self.conn:
            self.conn.execute(
                "UPDATE contacts SET avatar=? WHERE node_id=?",
                (self._enc(new_avatar or None), node_id),
            )
        return True

    def set_contact_muted(self, node_id: str, muted: bool) -> bool:
        """设置联系人消息免打扰；联系人不存在时返回 False。"""
        if self.get_contact(node_id) is None:
            return False
        with self.conn:
            self.conn.execute(
                "UPDATE contacts SET muted=? WHERE node_id=?",
                (1 if muted else 0, node_id),
            )
        return True

    def delete_contact(self, node_id: str) -> None:
        with self.conn:
            self.conn.execute("DELETE FROM contacts WHERE node_id=?", (node_id,))

    def delete_peer_messages(self, peer_id: str) -> int:
        """删除与某个联系人的全部聊天记录，返回删除条数。"""
        with self.conn:
            now = now_ms()
            self.conn.execute(
                "INSERT OR REPLACE INTO offline_tombstones(msg_id, peer_id, deleted_ms, reason) "
                "SELECT msg_id, peer_id, ?, 'peer_messages_deleted' FROM messages WHERE peer_id=?",
                (now, peer_id),
            )
            self.conn.execute(
                "DELETE FROM offline_packets WHERE from_id=? OR to_id=?",
                (peer_id, peer_id),
            )
            cursor = self.conn.execute(
                "DELETE FROM messages WHERE peer_id=?", (peer_id,)
            )
            removed = max(0, cursor.rowcount)
            self.conn.execute("DELETE FROM files WHERE peer_id=?", (peer_id,))
            if self._message_limit_bytes:
                self._message_bytes = self._sum_message_bytes()
        return removed

    def delete_message(self, msg_id: str, peer_id: str) -> Optional[dict]:
        """删除单条本地消息及其文件记录；文件仍被其他消息引用时保留。"""
        row = self.conn.execute(
            "SELECT msg_id FROM messages WHERE msg_id=? AND peer_id=?",
            (msg_id, peer_id),
        ).fetchone()
        if row is None:
            return None
        file_rows = self.conn.execute(
            "SELECT * FROM files WHERE msg_id=? AND peer_id=?",
            (msg_id, peer_id),
        ).fetchall()
        for file_row in file_rows:
            if file_row["status"] in ("sending", "receiving"):
                raise DchatError("文件传输中，无法删除这条消息")
        with self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO offline_tombstones(msg_id, peer_id, deleted_ms, reason) "
                "VALUES(?,?,?,?)",
                (msg_id, peer_id, now_ms(), "message_deleted"),
            )
            self.conn.execute(
                "DELETE FROM offline_packets WHERE msg_id=? AND (from_id=? OR to_id=?)",
                (msg_id, peer_id, peer_id),
            )
            self.conn.execute(
                "DELETE FROM files WHERE msg_id=? AND peer_id=?", (msg_id, peer_id)
            )
            self.conn.execute(
                "DELETE FROM messages WHERE msg_id=? AND peer_id=?", (msg_id, peer_id)
            )
            if self._message_limit_bytes:
                self._message_bytes = self._sum_message_bytes()
        paths: list[str] = []
        for file_row in file_rows:
            alive = self.conn.execute(
                "SELECT 1 FROM files WHERE file_id=? AND peer_id=? LIMIT 1",
                (file_row["file_id"], peer_id),
            ).fetchone()
            if alive:
                continue
            item = self._file_row(file_row)
            if item.get("path"):
                paths.append(str(item["path"]))
        return {"msg_id": msg_id, "paths": paths}

    # -- 离线数据归档 ---------------------------------------------------

    def archive_offline_packet(
        self,
        packet_hash: str,
        msg_id: str,
        from_id: str,
        to_id: str,
        ts_ms: int,
        content_type: str,
        kind: str,
        size: int,
        self_role: str,
        envelope_json: str,
        recovered: bool = False,
    ) -> bool:
        """归档一个信封或文件索引；同一 (from_id, msg_id) 只保留第一个变体。"""
        with self.conn:
            cursor = self.conn.execute(
                "INSERT OR IGNORE INTO offline_packets("
                "packet_hash, msg_id, from_id, to_id, ts_ms, archived_ms, "
                "content_type, kind, size, self_role, envelope, recovered) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    packet_hash,
                    msg_id,
                    from_id,
                    to_id,
                    int(ts_ms),
                    now_ms(),
                    content_type,
                    kind,
                    max(0, int(size)),
                    self_role,
                    self._enc(envelope_json) or "",
                    1 if recovered else 0,
                ),
            )
            return cursor.rowcount > 0

    def get_offline_packet(self, packet_hash: str) -> Optional[dict]:
        row = self.conn.execute(
            "SELECT * FROM offline_packets WHERE packet_hash=?", (packet_hash,)
        ).fetchone()
        if row is None:
            return None
        item = dict(row)
        text = self._dec(item.get("envelope")) or ""
        try:
            item["data"] = json.loads(text)
        except json.JSONDecodeError:
            return None
        return item

    def list_offline_manifest_for_peer(
        self, peer_id: str, since_ms: int, limit: int, offset: int = 0
    ) -> list[dict]:
        """只列出请求方是发件人或收件人的包，避免越权提供第三方数据。"""
        rows = self.conn.execute(
            "SELECT packet_hash, msg_id, from_id, to_id, ts_ms, content_type, kind, size "
            "FROM offline_packets "
            "WHERE ts_ms >= ? AND (from_id=? OR to_id=?) "
            "ORDER BY ts_ms ASC, packet_hash ASC LIMIT ? OFFSET ?",
            (int(since_ms), peer_id, peer_id, max(1, int(limit)), max(0, int(offset))),
        ).fetchall()
        return [dict(row) for row in rows]

    def count_offline_manifest_for_peer(self, peer_id: str, since_ms: int) -> int:
        row = self.conn.execute(
            "SELECT COUNT(*) AS total FROM offline_packets "
            "WHERE ts_ms >= ? AND (from_id=? OR to_id=?)",
            (int(since_ms), peer_id, peer_id),
        ).fetchone()
        return int(row["total"] or 0) if row else 0

    def list_offline_logical_for_peer(
        self, peer_id: str, since_ms: int
    ) -> set[tuple[str, str]]:
        rows = self.conn.execute(
            "SELECT from_id, msg_id FROM offline_packets "
            "WHERE ts_ms >= ? AND (from_id=? OR to_id=?)",
            (int(since_ms), peer_id, peer_id),
        ).fetchall()
        return {(row["from_id"], row["msg_id"]) for row in rows}

    def list_message_logical_for_peer(
        self, self_id: str, peer_id: str, since_ms: int
    ) -> set[tuple[str, str]]:
        """返回本地已有消息的逻辑键 (from_id, msg_id)，用于避免重复下载。"""
        rows = self.conn.execute(
            "SELECT direction, msg_id FROM messages WHERE peer_id=? AND ts_ms>=?",
            (peer_id, int(since_ms)),
        ).fetchall()
        return {
            (self_id if row["direction"] == "out" else peer_id, row["msg_id"])
            for row in rows
        }

    def offline_usage(self) -> dict:
        row = self.conn.execute(
            "SELECT COUNT(*) AS packets, "
            "COALESCE(SUM(length(CAST(envelope AS BLOB))), 0) AS total "
            "FROM offline_packets"
        ).fetchone()
        packets = int(row["packets"] or 0) if row else 0
        total = int(row["total"] or 0) if row else 0
        return {"packets": packets, "bytes": total}

    def trim_offline_packets(self, retention_ms: int, limit_bytes: int) -> int:
        """按时间和容量双上限淘汰最旧的归档包，返回删除条数。"""
        cutoff = now_ms() - max(0, int(retention_ms))
        removed = 0
        with self.conn:
            cursor = self.conn.execute(
                "DELETE FROM offline_packets WHERE ts_ms < ?", (cutoff,)
            )
            removed += max(0, cursor.rowcount)
            row = self.conn.execute(
                "SELECT COALESCE(SUM(length(CAST(envelope AS BLOB))), 0) AS total "
                "FROM offline_packets"
            ).fetchone()
            total = int(row["total"] or 0) if row else 0
            while total > max(0, int(limit_bytes)):
                rows = self.conn.execute(
                    "SELECT rowid AS rid, length(CAST(envelope AS BLOB)) AS size "
                    "FROM offline_packets "
                    "ORDER BY ts_ms ASC, rowid ASC LIMIT 200"
                ).fetchall()
                if not rows:
                    break
                overflow = total - max(0, int(limit_bytes))
                freed = 0
                rowids: list[int] = []
                for item in rows:
                    rowids.append(int(item["rid"]))
                    freed += int(item["size"] or 0)
                    if freed >= overflow:
                        break
                if not rowids:
                    break
                placeholders = ",".join("?" for _ in rowids)
                self.conn.execute(
                    f"DELETE FROM offline_packets WHERE rowid IN ({placeholders})",
                    rowids,
                )
                removed += len(rowids)
                total = max(0, total - freed)
        return removed

    def delete_offline_packets_for_peer(self, peer_id: str) -> int:
        with self.conn:
            cursor = self.conn.execute(
                "DELETE FROM offline_packets WHERE from_id=? OR to_id=?",
                (peer_id, peer_id),
            )
            return max(0, cursor.rowcount)

    def clear_offline_packets(self) -> int:
        with self.conn:
            cursor = self.conn.execute("DELETE FROM offline_packets")
            return max(0, cursor.rowcount)

    # -- 离线数据墓碑 ---------------------------------------------------

    def add_offline_tombstone(
        self, msg_id: str, peer_id: str, reason: str = ""
    ) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO offline_tombstones("
                "msg_id, peer_id, deleted_ms, reason) VALUES(?,?,?,?)",
                (msg_id, peer_id, now_ms(), reason),
            )

    def is_offline_tombstoned(self, msg_id: str, peer_id: str) -> bool:
        row = self.conn.execute(
            "SELECT 1 FROM offline_tombstones WHERE msg_id=? AND peer_id=? LIMIT 1",
            (msg_id, peer_id),
        ).fetchone()
        return row is not None

    def list_offline_tombstones(self) -> set[tuple[str, str]]:
        rows = self.conn.execute(
            "SELECT msg_id, peer_id FROM offline_tombstones"
        ).fetchall()
        return {(row["msg_id"], row["peer_id"]) for row in rows}

    def cleanup_offline_tombstones(self, cutoff_ms: int) -> int:
        with self.conn:
            cursor = self.conn.execute(
                "DELETE FROM offline_tombstones WHERE deleted_ms < ?", (int(cutoff_ms),)
            )
            return max(0, cursor.rowcount)

    # -- 联系人活动时间 -------------------------------------------------

    def touch_contact_activity(
        self, node_id: str, ts_ms: int, heartbeat: bool = False
    ) -> None:
        now = now_ms()
        self.conn.execute(
            "INSERT INTO contact_activity("
            "node_id, last_envelope_ms, last_heartbeat_ms, updated_ms) "
            "VALUES(?,?,?,?) "
            "ON CONFLICT(node_id) DO UPDATE SET "
            "last_envelope_ms=MAX(contact_activity.last_envelope_ms, excluded.last_envelope_ms), "
            "last_heartbeat_ms=MAX(contact_activity.last_heartbeat_ms, excluded.last_heartbeat_ms), "
            "updated_ms=excluded.updated_ms",
            (node_id, int(ts_ms), int(ts_ms) if heartbeat else 0, now),
        )
        self.conn.commit()

    def get_contact_activity(self, node_id: str) -> int:
        row = self.conn.execute(
            "SELECT last_envelope_ms FROM contact_activity WHERE node_id=?",
            (node_id,),
        ).fetchone()
        return int(row["last_envelope_ms"] or 0) if row else 0

    def list_contact_activity(self) -> dict[str, int]:
        rows = self.conn.execute(
            "SELECT node_id, last_envelope_ms FROM contact_activity"
        ).fetchall()
        return {row["node_id"]: int(row["last_envelope_ms"] or 0) for row in rows}

    def delete_contact_activity(self, node_id: str) -> None:
        with self.conn:
            self.conn.execute(
                "DELETE FROM contact_activity WHERE node_id=?", (node_id,)
            )

    # -- 离线同步状态 ---------------------------------------------------

    def update_offline_sync_state(self, peer_id: str, **fields: Any) -> None:
        allowed = {
            "round_id",
            "role",
            "phase",
            "started_ms",
            "last_ok_ms",
            "last_error",
            "bytes_in",
            "bytes_out",
            "packets_in",
            "packets_out",
        }
        data = {key: value for key, value in fields.items() if key in allowed}
        if not data:
            return
        with self.conn:
            self.conn.execute(
                "INSERT OR IGNORE INTO offline_sync_state(peer_id) VALUES(?)",
                (peer_id,),
            )
            assignments = ", ".join(f"{key}=?" for key in data)
            params = list(data.values())
            params.append(now_ms())
            self.conn.execute(
                f"UPDATE offline_sync_state SET {assignments}, updated_ms=? "
                "WHERE peer_id=?",
                [*params, peer_id],
            )

    def get_offline_sync_state(self, peer_id: str) -> Optional[dict]:
        row = self.conn.execute(
            "SELECT * FROM offline_sync_state WHERE peer_id=?", (peer_id,)
        ).fetchone()
        return dict(row) if row else None

    def list_offline_sync_states(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM offline_sync_state ORDER BY updated_ms DESC"
        ).fetchall()
        return [dict(row) for row in rows]

    def clear_offline_sync_state(self, peer_id: Optional[str] = None) -> int:
        with self.conn:
            if peer_id:
                cursor = self.conn.execute(
                    "DELETE FROM offline_sync_state WHERE peer_id=?", (peer_id,)
                )
            else:
                cursor = self.conn.execute("DELETE FROM offline_sync_state")
            return max(0, cursor.rowcount)

    def ensure_contact_placeholder(
        self, node_id: str, alias: Optional[str] = None
    ) -> bool:
        """创建/更新一个身份未知的联系人占位。已有真实身份时不覆盖。返回是否新建。"""
        row = self.get_contact(node_id)
        now = now_ms()
        if alias:
            alias = alias[:MAX_ALIAS_CHARS]
        with self.conn:
            if row is None:
                self.conn.execute(
                    "INSERT INTO contacts(node_id, alias, identity_json, verified, "
                    "first_seen_ms, last_seen_ms) VALUES(?,?,NULL,0,?,?)",
                    (node_id, self._enc(alias), now, now),
                )
                return True
            if row["identity_json"] is None:
                # 占位联系人：更新别名/时间，不覆盖（仍为空）
                new_alias = alias if alias else row["alias"]
                self.conn.execute(
                    "UPDATE contacts SET alias=?, last_seen_ms=? "
                    "WHERE node_id=? AND identity_json IS NULL",
                    (self._enc(new_alias), now, node_id),
                )
            elif alias:
                # 已有真实身份：仅更新别名
                self.conn.execute(
                    "UPDATE contacts SET alias=? WHERE node_id=?",
                    (self._enc(alias), node_id),
                )
        return False

    # -- 设置 -----------------------------------------------------------

    def get_setting(self, key: str) -> Optional[str]:
        row = self.conn.execute(
            "SELECT value FROM settings WHERE key=?", (key,)
        ).fetchone()
        return self._dec(row["value"]) if row else None

    def set_setting(self, key: str, value: str) -> None:
        with self.conn:
            if value:
                self.conn.execute(
                    "INSERT OR REPLACE INTO settings(key, value) VALUES(?, ?)",
                    (key, self._enc(value)),
                )
            else:
                self.conn.execute("DELETE FROM settings WHERE key=?", (key,))

    # -- 节点表 ---------------------------------------------------------

    def upsert_peer(
        self,
        node_id: str,
        endpoint: Optional[str] = None,
        source: str = "gossip",
        trusted: bool = False,
        ip_key: Optional[str] = None,
    ) -> bool:
        row = self.get_peer(node_id)
        endpoints = list(row["endpoints_list"]) if row else []
        changed = row is None
        trusted_flag = int(bool(row.get("endpoint_trusted"))) if row else 0
        if endpoint and trusted:
            if endpoint not in endpoints:
                endpoints = [endpoint] + [
                    item for item in endpoints if item != endpoint
                ]
                endpoints = endpoints[:MAX_ENDPOINTS_PER_PEER]
                changed = True
            trusted_flag = 1
        with self.conn:
            if row is None:
                self.conn.execute(
                    "INSERT INTO peers(node_id, endpoints, last_seen_ms, last_attempt_ms, "
                    "fail_count, source, endpoint_trusted, ip_key) "
                    "VALUES(?,?,?,?,?,?,?,?)",
                    (
                        node_id,
                        json.dumps(endpoints),
                        0,
                        0,
                        0,
                        source,
                        trusted_flag,
                        ip_key,
                    ),
                )
            else:
                # 手动添加视为用户明确意图：重置退避，允许重新拨号
                reset_backoff = source == "manual"
                self.conn.execute(
                    "UPDATE peers SET endpoints=?, source=?, endpoint_trusted=?, "
                    "fail_count=?, last_attempt_ms=?, ip_key=COALESCE(?, ip_key) "
                    "WHERE node_id=?",
                    (
                        json.dumps(endpoints),
                        source or row["source"],
                        trusted_flag,
                        0 if reset_backoff else row["fail_count"],
                        0 if reset_backoff else row["last_attempt_ms"],
                        ip_key,
                        node_id,
                    ),
                )
        return changed

    def count_peers_by_ip(self, ip_key: Optional[str]) -> int:
        """统计同一解析后 IP 下已入库的可信节点数，用于限制同服务器节点数量。"""
        if not ip_key:
            return 0
        row = self.conn.execute(
            "SELECT COUNT(*) AS n FROM peers WHERE ip_key=? AND endpoint_trusted=1",
            (ip_key,),
        ).fetchone()
        return int(row["n"] or 0) if row else 0

    def get_peer(self, node_id: str) -> Optional[dict]:
        row = self.conn.execute(
            "SELECT * FROM peers WHERE node_id=?", (node_id,)
        ).fetchone()
        if not row:
            return None
        peer = dict(row)
        try:
            peer["endpoints_list"] = json.loads(peer["endpoints"])
        except Exception:
            peer["endpoints_list"] = []
        return peer

    def list_peers(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM peers ORDER BY last_seen_ms DESC"
        ).fetchall()
        peers = []
        for row in rows:
            peer = dict(row)
            try:
                peer["endpoints_list"] = json.loads(peer["endpoints"])
            except Exception:
                peer["endpoints_list"] = []
            peers.append(peer)
        return peers

    def get_peer_endpoints(self, node_id: str, trusted_only: bool = True) -> list[str]:
        peer = self.get_peer(node_id)
        if not peer:
            return []
        if trusted_only and not peer.get("endpoint_trusted"):
            return []
        return list(peer["endpoints_list"])

    def mark_peer_seen(
        self,
        node_id: str,
        endpoint: Optional[str] = None,
        ip_key: Optional[str] = None,
    ) -> None:
        now = now_ms()
        row = self.get_peer(node_id)
        endpoints = list(row["endpoints_list"]) if row else []
        trusted = int(bool(row.get("endpoint_trusted"))) if row else 0
        if endpoint:
            endpoints = [endpoint] + [item for item in endpoints if item != endpoint]
            endpoints = endpoints[:MAX_ENDPOINTS_PER_PEER]
            # 只有实际拨号成功或由观测到的远端 IP 推导出的端点才可标记为可信
            trusted = 1
        with self.conn:
            if row is None:
                self.conn.execute(
                    "INSERT INTO peers(node_id, endpoints, last_seen_ms, last_attempt_ms, "
                    "fail_count, source, endpoint_trusted, ip_key) "
                    "VALUES(?,?,?,?,?,?,?,?)",
                    (
                        node_id,
                        json.dumps(endpoints),
                        now,
                        now,
                        0,
                        "handshake",
                        trusted,
                        ip_key,
                    ),
                )
            else:
                self.conn.execute(
                    "UPDATE peers SET endpoints=?, last_seen_ms=?, last_attempt_ms=?, "
                    "fail_count=0, endpoint_trusted=?, ip_key=COALESCE(?, ip_key) "
                    "WHERE node_id=?",
                    (
                        json.dumps(endpoints),
                        now,
                        now,
                        trusted,
                        ip_key,
                        node_id,
                    ),
                )

    def record_peer_attempt(self, node_id: str) -> None:
        now = now_ms()
        row = self.get_peer(node_id)
        with self.conn:
            if row is None:
                self.conn.execute(
                    "INSERT INTO peers(node_id, endpoints, last_seen_ms, last_attempt_ms, "
                    "fail_count, source, endpoint_trusted) VALUES(?,?,?,?,?,?,?)",
                    (node_id, "[]", 0, now, 0, "auto", 0),
                )
            else:
                self.conn.execute(
                    "UPDATE peers SET last_attempt_ms=? WHERE node_id=?", (now, node_id)
                )

    def record_peer_failure(self, node_id: str) -> int:
        """记录一次拨号失败，返回失败后的连续失败次数。"""
        with self.conn:
            self.conn.execute(
                "UPDATE peers SET fail_count=fail_count+1, last_attempt_ms=? WHERE node_id=?",
                (now_ms(), node_id),
            )
            row = self.conn.execute(
                "SELECT fail_count FROM peers WHERE node_id=?", (node_id,)
            ).fetchone()
        return int(row["fail_count"]) if row else 0

    def reset_peer_failures(self, node_id: str) -> None:
        """联系人等不允许删除的节点：失败计数归零后继续按间隔重试。"""
        with self.conn:
            self.conn.execute(
                "UPDATE peers SET fail_count=0, last_attempt_ms=0 WHERE node_id=?",
                (node_id,),
            )

    def prune_peers(self, max_rows: int, keep_ids: set[str]) -> int:
        """把节点表裁剪到上限；keep_ids 中的节点永不删除。"""
        if max_rows <= 0:
            return 0
        rows = self.conn.execute(
            "SELECT node_id FROM peers ORDER BY last_seen_ms DESC"
        ).fetchall()
        total = len(rows)
        if total <= max_rows:
            return 0
        removable = [row["node_id"] for row in rows if row["node_id"] not in keep_ids]
        overflow = total - max_rows
        if overflow <= 0 or not removable:
            return 0
        victims = removable[-min(overflow, len(removable)) :]
        deleted = 0
        with self.conn:
            # 分批删除，避免超过 SQLite 的 SQL 变量数量上限
            for start in range(0, len(victims), 500):
                chunk = victims[start : start + 500]
                placeholders = ",".join("?" for _ in chunk)
                self.conn.execute(
                    f"DELETE FROM peers WHERE node_id IN ({placeholders})", chunk
                )
                deleted += len(chunk)
        return deleted

    def delete_peer(self, node_id: str) -> None:
        with self.conn:
            self.conn.execute("DELETE FROM peers WHERE node_id=?", (node_id,))

    # -- 消息 -----------------------------------------------------------

    def save_message(
        self,
        msg_id: str,
        peer_id: str,
        direction: str,
        ts_ms: int,
        content_type: str,
        body: str,
        status: str,
        recv_ms: Optional[int] = None,
        raw: Optional[str] = None,
        recovered: bool = False,
    ) -> bool:
        stored_body = self._enc(body) or ""
        stored_raw = self._enc(raw)
        size = (
            self._message_size(stored_body, stored_raw)
            if self._message_limit_bytes
            else 0
        )
        try:
            with self.conn:
                self.conn.execute(
                    "INSERT INTO messages(msg_id, peer_id, direction, ts_ms, recv_ms, content_type, body, status, raw, recovered) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (
                        msg_id,
                        peer_id,
                        direction,
                        ts_ms,
                        recv_ms,
                        content_type,
                        stored_body,
                        status,
                        stored_raw,
                        1 if recovered else 0,
                    ),
                )
                if self._message_limit_bytes:
                    self._message_bytes += size
                    self._trim_messages_locked()
            return True
        except sqlite3.IntegrityError:
            log.debug("消息 %s 已存在，忽略重复写入", msg_id)
            return False

    def update_message_status(
        self, msg_id: str, status: str, peer_id: Optional[str] = None
    ) -> None:
        """更新消息状态；指定 peer_id 时只允许命中该会话的发出消息。"""
        where = "msg_id=?"
        params: list[Any] = [msg_id]
        if peer_id is not None:
            where += " AND peer_id=? AND direction='out'"
            params.append(peer_id)
        with self.conn:
            if status == "delivered":
                self.conn.execute(
                    f"UPDATE messages SET status=?, delivered_ms=COALESCE(delivered_ms, ?) "
                    f"WHERE {where}",
                    [status, now_ms(), *params],
                )
            else:
                self.conn.execute(
                    f"UPDATE messages SET status=? WHERE {where}",
                    [status, *params],
                )

    def get_message_status(
        self, msg_id: str, peer_id: Optional[str] = None
    ) -> Optional[str]:
        if peer_id is None:
            row = self.conn.execute(
                "SELECT status FROM messages WHERE msg_id=?", (msg_id,)
            ).fetchone()
        else:
            row = self.conn.execute(
                "SELECT status FROM messages WHERE msg_id=? AND peer_id=?",
                (msg_id, peer_id),
            ).fetchone()
        return row["status"] if row else None

    def list_messages(
        self,
        peer_id: str,
        limit: int = 50,
        before_ts: Optional[int] = None,
        before_msg_id: Optional[str] = None,
    ) -> list[dict]:
        """按时间倒序取一页消息，返回时改为正序；before_* 用于向上翻页。"""
        where = "peer_id=?"
        params: list[Any] = [peer_id]
        if before_ts is not None:
            if before_msg_id:
                where += " AND (ts_ms < ? OR (ts_ms = ? AND msg_id < ?))"
                params.extend([before_ts, before_ts, before_msg_id])
            else:
                where += " AND ts_ms < ?"
                params.append(before_ts)
        params.append(max(1, limit))
        rows = self.conn.execute(
            f"SELECT * FROM messages WHERE {where} "
            "ORDER BY ts_ms DESC, msg_id DESC LIMIT ?",
            params,
        ).fetchall()
        result = []
        for row in reversed(rows):
            item = dict(row)
            item["body"] = self._dec(item.get("body")) or ""
            item["raw"] = self._dec(item.get("raw"))
            result.append(item)
        if not result:
            return result
        msg_ids = [row["msg_id"] for row in result]
        placeholders = ",".join("?" for _ in msg_ids)
        file_rows = self.conn.execute(
            f"SELECT * FROM files WHERE peer_id=? AND msg_id IN ({placeholders})",
            [peer_id, *msg_ids],
        ).fetchall()
        files_by_msg = {row["msg_id"]: self._file_row(row) for row in file_rows}
        for row in result:
            file_row = files_by_msg.get(row["msg_id"])
            if file_row is not None:
                row["file"] = file_row
        return result

    def last_message(self, peer_id: str) -> Optional[dict]:
        """取某个联系人的最后一条消息，用于会话列表预览。"""
        row = self.conn.execute(
            "SELECT msg_id, peer_id, direction, ts_ms, content_type, body, status "
            "FROM messages WHERE peer_id=? ORDER BY ts_ms DESC, msg_id DESC LIMIT 1",
            (peer_id,),
        ).fetchone()
        if row is None:
            return None
        item = dict(row)
        item["body"] = self._dec(item.get("body")) or ""
        return item

    # -- 群聊 v2 --------------------------------------------------------

    def _group2_row(self, row: sqlite3.Row) -> dict:
        item = dict(row)
        item["name"] = self._dec(item.get("name")) or ""
        item["state_json"] = self._dec(item.get("state_json")) or ""
        item["owner_identity"] = self._dec(item.get("owner_identity")) or ""
        return item

    def get_group2(self, group_id: str) -> Optional[dict]:
        row = self.conn.execute(
            "SELECT * FROM groups2 WHERE group_id=?", (group_id,)
        ).fetchone()
        return self._group2_row(row) if row else None

    def list_group2(
        self, statuses: tuple[str, ...] = ("active", "invited", "joining")
    ) -> list[dict]:
        if not statuses:
            return []
        placeholders = ",".join("?" for _ in statuses)
        rows = self.conn.execute(
            f"SELECT * FROM groups2 WHERE status IN ({placeholders}) "
            "ORDER BY updated_ms DESC",
            statuses,
        ).fetchall()
        return [self._group2_row(row) for row in rows]

    def count_group2_used(self) -> int:
        row = self.conn.execute(
            "SELECT COUNT(*) AS n FROM groups2 "
            "WHERE status IN ('active','invited','joining')"
        ).fetchone()
        return int(row["n"] or 0) if row else 0

    def count_group2_pending(self) -> int:
        row = self.conn.execute(
            "SELECT COUNT(*) AS n FROM groups2 WHERE status IN ('invited','joining')"
        ).fetchone()
        return int(row["n"] or 0) if row else 0

    def save_group2_invited(
        self,
        group_id: str,
        name: str,
        owner_id: str,
        version: int,
        nonce: str,
        owner_identity: str,
        member_count: int,
        expires_ms: int,
    ) -> None:
        existing = self.get_group2(group_id)
        created = int(existing["created_ms"]) if existing else now_ms()
        muted = int(existing.get("muted") or 0) if existing else 0
        now = now_ms()
        with self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO groups2("
                "group_id, name, owner_id, version, status, nonce, state_json, "
                "owner_identity, member_count, expires_ms, muted, created_ms, updated_ms) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    group_id,
                    self._enc(name) or name,
                    owner_id,
                    int(version),
                    "invited",
                    nonce,
                    "",
                    self._enc(owner_identity) or owner_identity,
                    int(member_count),
                    int(expires_ms),
                    muted,
                    created,
                    now,
                ),
            )
            self.conn.execute(
                "DELETE FROM group2_members WHERE group_id=?", (group_id,)
            )

    def set_group2_state(
        self,
        group_id: str,
        name: str,
        owner_id: str,
        version: int,
        status: str,
        state_json: str,
        members: list[dict],
        owner_identity: str,
        member_count: int,
        nonce: str = "",
    ) -> None:
        existing = self.get_group2(group_id)
        created = int(existing["created_ms"]) if existing else now_ms()
        muted = int(existing.get("muted") or 0) if existing else 0
        stored_nonce = nonce or ((existing or {}).get("nonce") or "")
        now = now_ms()
        with self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO groups2("
                "group_id, name, owner_id, version, status, nonce, state_json, "
                "owner_identity, member_count, expires_ms, muted, created_ms, updated_ms) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    group_id,
                    self._enc(name) or name,
                    owner_id,
                    int(version),
                    status,
                    stored_nonce,
                    self._enc(state_json) or state_json,
                    self._enc(owner_identity) or owner_identity,
                    int(member_count),
                    0,
                    muted,
                    created,
                    now,
                ),
            )
            self.conn.execute(
                "DELETE FROM group2_members WHERE group_id=?", (group_id,)
            )
            for item in members:
                member_id = item.get("id") or item.get("member_id")
                if not isinstance(member_id, str):
                    continue
                self.conn.execute(
                    "INSERT OR REPLACE INTO group2_members("
                    "group_id, member_id, sign_pub, dh_pub, role, joined_ms) "
                    "VALUES(?,?,?,?,?,?)",
                    (
                        group_id,
                        member_id,
                        item.get("sign_pub") or "",
                        item.get("dh_pub") or "",
                        "owner" if member_id == owner_id else "member",
                        now,
                    ),
                )

    def set_group2_status(
        self, group_id: str, status: str, version: Optional[int] = None
    ) -> None:
        sets = ["status=?", "expires_ms=0", "updated_ms=?"]
        params: list[Any] = [status, now_ms()]
        if version is not None:
            sets.append("version=?")
            params.append(int(version))
        params.append(group_id)
        with self.conn:
            self.conn.execute(
                f"UPDATE groups2 SET {', '.join(sets)} WHERE group_id=?", params
            )

    def set_group2_muted(self, group_id: str, muted: bool) -> bool:
        """设置群级消息免打扰；群不存在时返回 False。"""
        with self.conn:
            cursor = self.conn.execute(
                "UPDATE groups2 SET muted=?, updated_ms=? WHERE group_id=?",
                (1 if muted else 0, now_ms(), group_id),
            )
        return cursor.rowcount > 0

    def delete_group2(self, group_id: str) -> None:
        with self.conn:
            self.conn.execute("DELETE FROM group2_members WHERE group_id=?", (group_id,))
            self.conn.execute("DELETE FROM group2_messages WHERE group_id=?", (group_id,))
            self.conn.execute(
                "DELETE FROM group2_deliveries WHERE group_id=?", (group_id,)
            )
            self.conn.execute(
                "DELETE FROM group2_tombstones WHERE group_id=?", (group_id,)
            )
            self.conn.execute("DELETE FROM group2_invites WHERE group_id=?", (group_id,))
            self.conn.execute("DELETE FROM groups2 WHERE group_id=?", (group_id,))
        if self._message_limit_bytes:
            self._group2_message_bytes = self._sum_group2_message_bytes()

    def get_group2_member(self, group_id: str, member_id: str) -> Optional[dict]:
        row = self.conn.execute(
            "SELECT * FROM group2_members WHERE group_id=? AND member_id=?",
            (group_id, member_id),
        ).fetchone()
        return dict(row) if row else None

    def list_group2_members(self, group_id: str) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM group2_members WHERE group_id=? "
            "ORDER BY CASE role WHEN 'owner' THEN 0 ELSE 1 END, joined_ms, member_id",
            (group_id,),
        ).fetchall()
        return [dict(row) for row in rows]

    def list_group2_member_ids(self, group_id: str) -> list[str]:
        return [item["member_id"] for item in self.list_group2_members(group_id)]

    def save_group2_message(
        self,
        msg_id: str,
        group_id: str,
        sender_id: str,
        direction: str,
        version: int,
        ts_ms: int,
        body: str,
        status: str,
    ) -> bool:
        stored_body = self._enc(body) or ""
        size = len(stored_body.encode("utf-8"))
        try:
            with self.conn:
                self.conn.execute(
                    "INSERT INTO group2_messages("
                    "msg_id, group_id, sender_id, direction, version, ts_ms, body, status) "
                    "VALUES(?,?,?,?,?,?,?,?)",
                    (
                        msg_id,
                        group_id,
                        sender_id,
                        direction,
                        int(version),
                        int(ts_ms),
                        stored_body,
                        status,
                    ),
                )
                if self._message_limit_bytes:
                    self._group2_message_bytes += size
                    self._trim_group2_messages_locked()
            return True
        except sqlite3.IntegrityError:
            return False

    def update_group2_message_status(
        self,
        msg_id: str,
        status: str,
        group_id: str,
        sender_id: Optional[str] = None,
    ) -> None:
        where = "msg_id=? AND group_id=?"
        params: list[Any] = [status, msg_id, group_id]
        if sender_id:
            where += " AND sender_id=?"
            params.append(sender_id)
        with self.conn:
            self.conn.execute(
                f"UPDATE group2_messages SET status=? WHERE {where}", params
            )
            if status == "failed":
                # 消息已失败时，仍在等待的成员不再算“待送达”，避免详情里
                # 同时出现“发送失败”和永远 pending 的送达记录。
                self.conn.execute(
                    "UPDATE group2_deliveries SET status='failed', updated_ms=? "
                    "WHERE msg_id=? AND group_id=? AND status='pending'",
                    (now_ms(), msg_id, group_id),
                )

    def list_group2_messages(
        self,
        group_id: str,
        limit: int = 50,
        before_ts: Optional[int] = None,
        before_msg_id: Optional[str] = None,
    ) -> list[dict]:
        where = "group_id=?"
        params: list[Any] = [group_id]
        if before_ts is not None:
            if before_msg_id:
                where += " AND (ts_ms < ? OR (ts_ms = ? AND msg_id < ?))"
                params.extend([before_ts, before_ts, before_msg_id])
            else:
                where += " AND ts_ms < ?"
                params.append(before_ts)
        params.append(max(1, limit))
        rows = self.conn.execute(
            f"SELECT * FROM group2_messages WHERE {where} "
            "ORDER BY ts_ms DESC, msg_id DESC LIMIT ?",
            params,
        ).fetchall()
        result = []
        for row in reversed(rows):
            item = dict(row)
            item["body"] = self._dec(item.get("body")) or ""
            result.append(item)
        return result

    def last_group2_message(self, group_id: str) -> Optional[dict]:
        row = self.conn.execute(
            "SELECT msg_id, group_id, sender_id, direction, version, ts_ms, body, status "
            "FROM group2_messages WHERE group_id=? "
            "ORDER BY ts_ms DESC, msg_id DESC LIMIT 1",
            (group_id,),
        ).fetchone()
        if row is None:
            return None
        item = dict(row)
        item["body"] = self._dec(item.get("body")) or ""
        return item

    def delete_group2_message(self, msg_id: str, group_id: str) -> bool:
        with self.conn:
            cursor = self.conn.execute(
                "DELETE FROM group2_messages WHERE msg_id=? AND group_id=?",
                (msg_id, group_id),
            )
            self.conn.execute(
                "DELETE FROM group2_deliveries WHERE msg_id=? AND group_id=?",
                (msg_id, group_id),
            )
        if cursor.rowcount and self._message_limit_bytes:
            self._group2_message_bytes = self._sum_group2_message_bytes()
        return cursor.rowcount > 0

    def save_group2_deliveries(
        self, msg_id: str, group_id: str, deliveries: list[tuple[str, str]]
    ) -> None:
        now = now_ms()
        with self.conn:
            for member_id, status in deliveries:
                self.conn.execute(
                    "INSERT OR REPLACE INTO group2_deliveries("
                    "msg_id, group_id, member_id, status, updated_ms) "
                    "VALUES(?,?,?,?,?)",
                    (msg_id, group_id, member_id, status, now),
                )

    def group2_delivery_summary(self, msg_id: str, group_id: str) -> dict:
        rows = self.conn.execute(
            "SELECT status, COUNT(*) AS n FROM group2_deliveries "
            "WHERE msg_id=? AND group_id=? GROUP BY status",
            (msg_id, group_id),
        ).fetchall()
        counts = {row["status"]: int(row["n"]) for row in rows}
        delivered = counts.get("delivered", 0)
        skipped = counts.get("skipped", 0)
        failed = counts.get("failed", 0)
        total = sum(counts.values())
        return {
            "delivered": delivered,
            "pending": max(0, total - delivered - skipped - failed),
            "failed": failed,
            "skipped": skipped,
            "total": total,
        }

    def has_group2_deliveries(self, msg_id: str) -> bool:
        row = self.conn.execute(
            "SELECT 1 FROM group2_deliveries WHERE msg_id=? LIMIT 1", (msg_id,)
        ).fetchone()
        return row is not None

    def list_group2_deliveries(self, msg_id: str, group_id: str) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM group2_deliveries WHERE msg_id=? AND group_id=? "
            "ORDER BY member_id",
            (msg_id, group_id),
        ).fetchall()
        return [dict(row) for row in rows]

    def acknowledge_group2_delivery(
        self, msg_id: str, member_id: str
    ) -> Optional[dict]:
        row = self.conn.execute(
            "SELECT group_id FROM group2_deliveries "
            "WHERE msg_id=? AND member_id=? LIMIT 1",
            (msg_id, member_id),
        ).fetchone()
        if row is None:
            return None
        group_id = row["group_id"]
        with self.conn:
            self.conn.execute(
                "UPDATE group2_deliveries SET status='delivered', updated_ms=? "
                "WHERE msg_id=? AND group_id=? AND member_id=?",
                (now_ms(), msg_id, group_id, member_id),
            )
            self.conn.execute(
                "UPDATE group2_messages SET status='delivered' "
                "WHERE msg_id=? AND group_id=?",
                (msg_id, group_id),
            )
        summary = self.group2_delivery_summary(msg_id, group_id)
        summary["group_id"] = group_id
        return summary

    def save_group2_tombstone(
        self,
        group_id: str,
        member_id: str,
        kind: str,
        version: int,
        notice_json: str,
    ) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO group2_tombstones("
                "group_id, member_id, kind, version, notice_json, updated_ms) "
                "VALUES(?,?,?,?,?,?)",
                (
                    group_id,
                    member_id,
                    kind,
                    int(version),
                    self._enc(notice_json) or notice_json,
                    now_ms(),
                ),
            )

    def get_group2_tombstone(
        self, group_id: str, member_id: str, kind: str
    ) -> Optional[dict]:
        row = self.conn.execute(
            "SELECT * FROM group2_tombstones "
            "WHERE group_id=? AND member_id=? AND kind=?",
            (group_id, member_id, kind),
        ).fetchone()
        if row is None:
            return None
        item = dict(row)
        item["notice_json"] = self._dec(item.get("notice_json")) or ""
        return item

    def save_group2_invite(
        self,
        group_id: str,
        member_id: str,
        identity_json: str,
        expires_ms: int,
    ) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO group2_invites("
                "group_id, member_id, identity_json, created_ms, expires_ms) "
                "VALUES(?,?,?,?,?)",
                (
                    group_id,
                    member_id,
                    self._enc(identity_json) or identity_json,
                    now_ms(),
                    int(expires_ms),
                ),
            )

    def get_group2_invite(self, group_id: str, member_id: str) -> Optional[dict]:
        row = self.conn.execute(
            "SELECT * FROM group2_invites WHERE group_id=? AND member_id=?",
            (group_id, member_id),
        ).fetchone()
        if row is None:
            return None
        item = dict(row)
        item["identity_json"] = self._dec(item.get("identity_json")) or ""
        return item

    def list_group2_invites(self, member_id: Optional[str] = None) -> list[dict]:
        """列出待发送的群邀请；可按被邀请成员过滤。"""
        if member_id is None:
            rows = self.conn.execute("SELECT * FROM group2_invites").fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM group2_invites WHERE member_id=?", (member_id,)
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["identity_json"] = self._dec(item.get("identity_json")) or ""
            result.append(item)
        return result

    def delete_group2_invite(self, group_id: str, member_id: str) -> None:
        with self.conn:
            self.conn.execute(
                "DELETE FROM group2_invites WHERE group_id=? AND member_id=?",
                (group_id, member_id),
            )

    def cleanup_group2_invites(self, now: int) -> int:
        with self.conn:
            cursor = self.conn.execute(
                "DELETE FROM group2_invites WHERE expires_ms > 0 AND expires_ms <= ?",
                (int(now),),
            )
        return cursor.rowcount

    def cleanup_group2_pending(self, now: int) -> list[str]:
        rows = self.conn.execute(
            "SELECT group_id FROM groups2 "
            "WHERE status IN ('invited','joining') AND expires_ms > 0 AND expires_ms <= ?",
            (int(now),),
        ).fetchall()
        group_ids = [row["group_id"] for row in rows]
        for group_id in group_ids:
            self.delete_group2(group_id)
        return group_ids

    def fail_stale_group2_messages(self, cutoff_ms: int) -> int:
        with self.conn:
            cursor = self.conn.execute(
                "UPDATE group2_messages SET status='failed' "
                "WHERE direction='out' AND status='pending' AND ts_ms < ?",
                (int(cutoff_ms),),
            )
            # 同步把失败消息里仍在等待的成员标记为 failed
            self.conn.execute(
                "UPDATE group2_deliveries SET status='failed', updated_ms=? "
                "WHERE status='pending' AND EXISTS ("
                "SELECT 1 FROM group2_messages gm WHERE "
                "gm.msg_id=group2_deliveries.msg_id AND "
                "gm.group_id=group2_deliveries.group_id AND gm.status='failed')",
                (now_ms(),),
            )
        return cursor.rowcount

    def _sum_group2_message_bytes(self) -> int:
        row = self.conn.execute(
            "SELECT COALESCE(SUM(length(CAST(COALESCE(body, '') AS BLOB))), 0) AS total "
            "FROM group2_messages"
        ).fetchone()
        return int(row["total"] or 0) if row else 0

    def trim_group2_messages(self) -> int:
        with self.conn:
            return self._trim_group2_messages_locked()

    def _trim_group2_messages_locked(self) -> int:
        if not self._message_limit_bytes:
            return 0
        removed = 0
        while self._group2_message_bytes > self._message_limit_bytes:
            overflow = self._group2_message_bytes - self._message_limit_bytes
            rows = self.conn.execute(
                "SELECT rowid AS rid, "
                "length(CAST(COALESCE(body, '') AS BLOB)) AS size "
                "FROM group2_messages ORDER BY rowid ASC LIMIT 200"
            ).fetchall()
            if not rows:
                self._group2_message_bytes = 0
                break
            freed = 0
            rowids: list[int] = []
            for row in rows:
                rowids.append(row["rid"])
                freed += int(row["size"] or 0)
                if freed >= overflow:
                    break
            placeholders = ",".join("?" for _ in rowids)
            self.conn.execute(
                f"DELETE FROM group2_messages WHERE rowid IN ({placeholders})", rowids
            )
            self.conn.execute(
                "DELETE FROM group2_deliveries WHERE NOT EXISTS ("
                "SELECT 1 FROM group2_messages gm WHERE "
                "gm.msg_id=group2_deliveries.msg_id AND "
                "gm.group_id=group2_deliveries.group_id)"
            )
            self._group2_message_bytes = max(0, self._group2_message_bytes - freed)
            removed += len(rowids)
        return removed

    # -- 本地表情包库 ----------------------------------------------------

    def count_emojis(self) -> int:
        row = self.conn.execute("SELECT COUNT(*) AS n FROM emojis").fetchone()
        return int(row["n"] or 0) if row else 0

    def list_emojis(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM emojis ORDER BY sort_order ASC, created_ms DESC, emoji_id"
        ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["name"] = self._dec(item.get("name")) or "表情"
            item["data"] = self._dec(item.get("data")) or ""
            result.append(item)
        return result

    def add_emoji(self, name: str, mime: str, data_b64: str, size: int) -> dict:
        if self.count_emojis() >= MAX_EMOJI_LIBRARY:
            raise DchatError(f"表情包库最多保存 {MAX_EMOJI_LIBRARY} 个表情")
        emoji_id = secrets.token_hex(10)
        row = self.conn.execute(
            "SELECT COALESCE(MIN(sort_order), 0) AS m FROM emojis"
        ).fetchone()
        sort_order = int(row["m"] or 0) - 1
        with self.conn:
            self.conn.execute(
                "INSERT INTO emojis("
                "emoji_id, name, mime, data, size, created_ms, sort_order) "
                "VALUES(?,?,?,?,?,?,?)",
                (
                    emoji_id,
                    self._enc(name) or name,
                    mime,
                    self._enc(data_b64) or data_b64,
                    int(size),
                    now_ms(),
                    sort_order,
                ),
            )
        return {
            "id": emoji_id,
            "name": name,
            "mime": mime,
            "data": data_b64,
            "size": int(size),
        }

    def delete_emoji(self, emoji_id: str) -> bool:
        with self.conn:
            cursor = self.conn.execute(
                "DELETE FROM emojis WHERE emoji_id=?", (emoji_id,)
            )
        return cursor.rowcount > 0

    def reorder_emojis(self, ordered_ids: list[str]) -> int:
        """按给定表情 ID 顺序重排；顺序必须与本地表情集合完全一致。"""
        existing = {
            row["emoji_id"]
            for row in self.conn.execute("SELECT emoji_id FROM emojis").fetchall()
        }
        if len(ordered_ids) != len(existing) or set(ordered_ids) != existing:
            raise DchatError("表情顺序与本地表情不一致，请刷新后重试")
        with self.conn:
            for index, emoji_id in enumerate(ordered_ids):
                self.conn.execute(
                    "UPDATE emojis SET sort_order=? WHERE emoji_id=?",
                    (index, emoji_id),
                )
        return len(ordered_ids)

    def reset_pending_out(self) -> None:
        with self.conn:
            self.conn.execute(
                "UPDATE messages SET status='failed' WHERE direction='out' AND status='pending'"
            )
            self.conn.execute(
                "UPDATE group2_messages SET status='failed' "
                "WHERE direction='out' AND status='pending'"
            )

    # -- 文件 -----------------------------------------------------------

    def save_file(
        self,
        file_id: str,
        peer_id: str,
        direction: str,
        name: str,
        size: int,
        sha256: str,
        status: str,
        path: Optional[str],
        msg_id: str,
        ts_ms: int,
        chunks_total: int,
        chunks_done: int = 0,
    ) -> bool:
        with self.conn:
            cursor = self.conn.execute(
                "INSERT OR IGNORE INTO files("
                "file_id, peer_id, direction, name, size, sha256, status, path, "
                "msg_id, ts_ms, chunks_total, chunks_done, updated_ms) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    file_id,
                    peer_id,
                    direction,
                    self._enc(name) or name,
                    size,
                    sha256,
                    status,
                    self._enc(path),
                    msg_id,
                    ts_ms,
                    chunks_total,
                    chunks_done,
                    now_ms(),
                ),
            )
            return cursor.rowcount > 0

    def get_file(
        self,
        file_id: str,
        peer_id: str,
        direction: str,
        msg_id: Optional[str] = None,
        status: Optional[str] = None,
    ) -> Optional[dict]:
        if msg_id is not None:
            row = self.conn.execute(
                "SELECT * FROM files WHERE file_id=? AND peer_id=? AND direction=? "
                "AND msg_id=?",
                (file_id, peer_id, direction, msg_id),
            ).fetchone()
        else:
            sql = (
                "SELECT * FROM files WHERE file_id=? AND peer_id=? AND direction=?"
            )
            params: list[Any] = [file_id, peer_id, direction]
            if status is not None:
                sql += " AND status=?"
                params.append(status)
            row = self.conn.execute(
                sql + " ORDER BY ts_ms DESC, updated_ms DESC LIMIT 1", params
            ).fetchone()
        return self._file_row(row) if row else None

    def get_active_file(
        self, file_id: str, peer_id: str, direction: str
    ) -> Optional[dict]:
        """取同一文件正在传输中的记录（用于分片续传/乱序绑定）。"""
        row = self.conn.execute(
            "SELECT * FROM files WHERE file_id=? AND peer_id=? AND direction=? "
            "AND status='receiving' ORDER BY ts_ms DESC, updated_ms DESC LIMIT 1",
            (file_id, peer_id, direction),
        ).fetchone()
        return self._file_row(row) if row else None

    def list_files(
        self,
        peer_id: Optional[str] = None,
        direction: Optional[str] = None,
        status: Optional[str] = None,
    ) -> list[dict]:
        clauses: list[str] = []
        params: list[Any] = []
        if peer_id is not None:
            clauses.append("peer_id=?")
            params.append(peer_id)
        if direction is not None:
            clauses.append("direction=?")
            params.append(direction)
        if status is not None:
            clauses.append("status=?")
            params.append(status)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.conn.execute(
            f"SELECT * FROM files{where} ORDER BY ts_ms ASC", params
        ).fetchall()
        return [self._file_row(row) for row in rows]

    def update_file(
        self,
        file_id: str,
        peer_id: str,
        direction: str,
        *,
        status: Optional[str] = None,
        path: Optional[str] = None,
        chunks_done: Optional[int] = None,
        msg_id: Optional[str] = None,
        error: Optional[str] = None,
        clear_error: bool = False,
        for_msg_id: Optional[str] = None,
    ) -> None:
        sets = ["updated_ms=?"]
        params: list[Any] = [now_ms()]
        if status is not None:
            sets.append("status=?")
            params.append(status)
        if path is not None:
            sets.append("path=?")
            params.append(self._enc(path))
        if chunks_done is not None:
            sets.append("chunks_done=?")
            params.append(max(0, int(chunks_done)))
        if msg_id is not None:
            sets.append("msg_id=?")
            params.append(msg_id)
        if error is not None:
            sets.append("error=?")
            params.append(self._enc(error))
        elif clear_error:
            sets.append("error=NULL")
        params.extend([file_id, peer_id, direction])
        where = "file_id=? AND peer_id=? AND direction=?"
        if for_msg_id is not None:
            where += " AND msg_id=?"
            params.append(for_msg_id)
        with self.conn:
            self.conn.execute(
                f"UPDATE files SET {', '.join(sets)} "
                f"WHERE {where}",
                params,
            )

    def reset_pending_files(self) -> None:
        """程序重启后，把上次未完成的发送标记为失败。"""
        with self.conn:
            self.conn.execute(
                "UPDATE files SET status='failed', error=?, updated_ms=? "
                "WHERE direction='out' AND status='sending'",
                (self._enc("程序重启，传输中断"), now_ms()),
            )

    # -- 重放防护 -------------------------------------------------------

    def mark_seen(self, msg_id: str, from_id: str) -> bool:
        try:
            with self.conn:
                self.conn.execute(
                    "INSERT INTO seen(msg_id, from_id, seen_ms) VALUES(?,?,?)",
                    (msg_id, from_id, now_ms()),
                )
            return True
        except sqlite3.IntegrityError:
            return False

    def is_seen(self, msg_id: str, from_id: str) -> bool:
        return (
            self.conn.execute(
                "SELECT 1 FROM seen WHERE msg_id=? AND from_id=?",
                (msg_id, from_id),
            ).fetchone()
            is not None
        )

    def cleanup_seen(self, cutoff_ms: int) -> None:
        with contextlib.suppress(Exception), self.conn:
            self.conn.execute("DELETE FROM seen WHERE seen_ms < ?", (cutoff_ms,))


# ---------------------------------------------------------------------------
# WebSocket 传输
# ---------------------------------------------------------------------------


class WebSocketTransport:
    async def serve(self, handler: Callable[[Any], Any], host: str, port: int) -> Any:
        return await ws_serve(
            handler,
            host,
            port,
            max_size=MAX_FRAME_BYTES,
            ping_interval=20,
            ping_timeout=20,
            close_timeout=5,
        )

    async def connect(
        self, endpoint: str, open_timeout: float = 10, sock: Any = None
    ) -> Any:
        extra = {"sock": sock} if sock is not None else {}
        return await ws_connect(
            endpoint,
            max_size=MAX_FRAME_BYTES,
            open_timeout=open_timeout,
            ping_interval=20,
            ping_timeout=20,
            close_timeout=5,
            **extra,
        )


@dataclass
class PeerConn:
    ws: Any
    outbound: bool
    endpoint: str = ""
    node_id: str = ""
    identity: Optional[dict] = None
    advertise: str = ""
    listen_port: int = 0
    remote_ip: str = ""
    send_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    closed: bool = False
    rate_window: float = 0.0
    rate_count: int = 0
    reject_window: float = 0.0
    reject_count: int = 0
    reject_suppressed: int = 0
    bad_window: float = 0.0
    bad_count: int = 0
    verify_window: float = 0.0
    verify_count: int = 0
    probe: bool = False
    priority: bool = False          # 手动/引导/联系人拨号，可占用临时 burst 名额
    peer_multi: bool = False        # 对端握手声明支持同账号多连接（新版节点）
    peer_own_only: bool = False     # 对端声明只接收自己的数据，中继时跳过第三方信封
    peer_watch: set[str] = field(default_factory=set)  # 对端关注的联系人哈希（保留联系人备份投递）
    sub_real_id: str = ""           # 使用传输身份拨号时，经签名绑定的真实账号 ID
    relay_violation: bool = False   # 本连接转发了他人数据（本机开启“不中继数据”时）
    local_shadow: bool = False      # 本连接拨号时使用了传输身份（兼容老节点）
    stabilized_at: float = 0.0      # 转为普通连接的时间；0 表示仍是自动连接
    connected_at: float = field(default_factory=time.monotonic)

    def note_bad_frame(self) -> None:
        """记录一次验证失败；按窗口累计，用于断开持续发送无效帧的邻居。"""
        now = time.monotonic()
        if now - self.bad_window >= BAD_FRAME_WINDOW_SECONDS:
            self.bad_window = now
            self.bad_count = 0
        self.bad_count += 1

    def take_verify_credit(self) -> bool:
        """邻居提交的候选节点探测配额，防止用 gossip 驱动本机大量挖矿。"""
        now = time.monotonic()
        if now - self.verify_window >= PEER_VERIFY_WINDOW_SECONDS:
            self.verify_window = now
            self.verify_count = 0
        if self.verify_count >= PEER_VERIFY_PER_WINDOW:
            return False
        self.verify_count += 1
        return True

    async def send_json(self, obj: dict) -> None:
        payload = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
        async with self.send_lock:
            if self.closed:
                raise DchatError("连接已关闭")
            await self.ws.send(payload)

    async def close(self, code: int = 1000, reason: str = "bye") -> None:
        self.closed = True
        with contextlib.suppress(Exception):
            await self.ws.close(code, reason[:100])


# ---------------------------------------------------------------------------
# 节点
# ---------------------------------------------------------------------------


class DchatNode:
    def __init__(
        self,
        data_dir: Path,
        *,
        listen_host: str = "0.0.0.0",
        listen_port: int = DEFAULT_PORT,
        advertise: str = "",
        bootstrap: Optional[list[str]] = None,
        max_connections: int = DEFAULT_MAX_CONNECTIONS,
        max_passive_connections: int = DEFAULT_MAX_PASSIVE_CONNECTIONS,
        manual_burst: int = DEFAULT_MANUAL_BURST,
        history_limit_bytes: Optional[int] = None,
        transport: Optional[Transport] = None,
        event_cb: Optional[Callable[[dict], None]] = None,
        password: Optional[str] = None,
    ):
        self.data_dir = Path(data_dir)
        self.identity_file = load_identity(self.data_dir, password=password)
        self.identity = self.identity_file["identity"]
        self.node_id = self.identity_file["_node_id"]
        self.fingerprint = fingerprint_from_sign_pub(self.identity["sign_pub"])
        # 兼容老节点：拨号使用这台设备独有的传输身份，消息仍用真实账号
        self.transport_identity_file = load_transport_identity(self.data_dir)
        self.transport_identity = self.transport_identity_file["identity"]
        self.transport_node_id = node_id_from_sign_pub(
            self.transport_identity["sign_pub"]
        )
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.advertise = normalize_endpoint(advertise) if advertise else ""
        self.max_connections = max_connections
        self.max_passive_connections = max_passive_connections
        self.manual_burst = max(0, min(MAX_MANUAL_BURST, int(manual_burst)))
        self._manual_overflow_since = 0.0
        self.transport = transport or WebSocketTransport()
        # 先规范化引导地址：配置有误时在打开数据库之前就失败，避免句柄泄漏
        self._bootstrap = [normalize_endpoint(item) for item in (bootstrap or [])]
        self.storage_key = derive_storage_key(self.identity_file)
        self.store = Store(
            self.data_dir / "dchat.db",
            message_limit_bytes=history_limit_bytes,
            storage_key=self.storage_key,
        )
        try:
            self.store.verify_storage_key()
            stored_avatar = self.store.get_setting("avatar") or ""
        except DchatError as exc:
            self.store.close()
            raise DchatError(f"本地数据无法解密：{exc}") from exc
        try:
            self.avatar = normalize_avatar(stored_avatar)
        except DchatError:
            self.avatar = ""
            log.warning("本地保存的头像数据无效，已忽略")

        self.connections: dict[str, PeerConn] = {}
        # 多端在线：同一 node_id 的额外设备连接（connections 仍保留主连接以兼容旧逻辑）
        self.extra_connections: dict[str, list[PeerConn]] = {}
        # 单会话顶号：每次进程启动/手动重新登录生成一个递增的会话标识。
        self.login_epoch = max(1, now_ms())
        self.session_nonce = secrets.token_hex(16)
        self._preempted = False
        self._user_offline = False
        self._force_guard_until = 0.0
        self._relogin_task: Optional[asyncio.Task] = None
        self._sent_takeover_nodes: dict[str, float] = {}
        self.content_handlers: dict[str, Callable[..., Any]] = {}
        self._event_handlers: dict[str, list[Callable[[dict], None]]] = {}
        if event_cb is not None:
            self.on("*", event_cb)
        self._server: Any = None
        self._servers: list[Any] = []
        self._tasks: set[asyncio.Task] = set()
        self._dialing: set[str] = set()
        self._dropped_until: dict[str, float] = {}
        self._ignored_peers: dict[str, float] = {}
        self._fake_muted_until: dict[str, float] = {}  # 伪造数据包的设备 -> 静默截止单调递增时间
        self._pending: dict[tuple[str, str], dict] = {}
        self._group2_lock = asyncio.Lock()
        self._group2_join_retry: dict[str, dict] = {}
        self._group2_sync_last: dict[str, float] = {}
        self._group2_sync_reply_ts: dict[tuple[str, str], float] = {}
        self._group2_peer_sync_last: dict[str, float] = {}
        self._group2_invite_resend_last: dict[tuple[str, str], float] = {}
        self.on("peer_online", self._on_peer_online_group2)
        self._file_parts: dict[tuple[str, str], dict] = {}
        self._file_pending_bytes = 0
        self._outgoing_files: dict[tuple[str, str], dict] = {}
        self._outgoing_claims: set[tuple[str, str]] = set()
        self._file_progress_ts: dict[tuple[str, str], float] = {}
        self._last_file_cleanup = 0.0
        self._offline_cfg: Optional[dict] = None
        self._offline_inserts = 0
        self._last_offline_trim = 0.0
        self._offline_parts: dict[tuple[str, str, str, str], dict] = {}
        self._offline_parts_bytes = 0
        self._offline_out_rounds: dict[str, dict] = {}
        self._offline_last_offer_at: dict[str, float] = {}
        self._offline_in_offer_at: dict[str, float] = {}
        self._offline_in_offer_round: dict[str, str] = {}
        self._offline_in_have_tasks: dict[str, asyncio.Task] = {}
        self._offline_in_bundle_tasks: dict[str, asyncio.Task] = {}
        self._offline_in_bundle_queue: dict[str, list[tuple[str, list[str], int, int]]] = {}
        self._offline_in_limits: dict[str, dict] = {}
        self._offline_bootstrap_task: Optional[asyncio.Task] = None
        self._offline_retry_tasks: dict[str, asyncio.Task] = {}
        self._offline_retry_count: dict[str, int] = {}
        self._activity: dict[str, int] = {}
        self._activity_dirty: set[str] = set()
        self._activity_heartbeat: dict[str, int] = {}
        self._presence_state: dict[str, bool] = {}
        self._relay_hashes: dict[str, None] = {}
        self._relay_dropped: "OrderedDict[str, dict]" = OrderedDict()
        self._relay_queue: list[tuple[dict, tuple[str, ...], int]] = []
        self._relay_queue_bytes = 0
        self._relay_flush_task: Optional[asyncio.Task] = None
        self._ack_cache: "OrderedDict[tuple[str, str], dict]" = OrderedDict()
        self._verify_queue: list[tuple[str, str, bool]] = []
        self._verify_task: Optional[asyncio.Task] = None
        self._probe_tasks: set[asyncio.Task] = set()
        self._verify_cooldown: "OrderedDict[tuple[str, str], float]" = OrderedDict()
        self._verify_global_window = 0.0
        self._verify_global_count = 0
        self._peer_list_task: Optional[asyncio.Task] = None
        self._last_peer_list_broadcast = 0.0
        self._last_neighbor_rotation_mono = 0.0
        self._preauth_inbound = 0
        self._preauth_by_ip: dict[str, int] = {}
        self._stopping = False
        self._closed = False
        self._started = False

    def migrate_local_storage(self) -> None:
        """把旧版明文数据库字段和已接收文件迁移为加密存储。"""
        if self.store.migrate_sensitive_columns():
            log.info("本地数据库敏感字段已加密")
        migrated_files = 0
        for row in self.store.list_files(direction="in", status="complete"):
            path_text = row.get("path")
            if not path_text:
                continue
            path = Path(path_text)
            peer_id = row["peer_id"]
            file_id = row["file_id"]
            target = self.data_dir / "files" / peer_id / f"{file_id}.foc"
            # 上次迁移在重命名后、更新数据库前中断：优先修复数据库路径
            if target.is_file() and is_encrypted_file(target):
                if target.resolve() != path.resolve():
                    self.store.update_file(
                        file_id, peer_id, "in", path=str(target)
                    )
                    with contextlib.suppress(OSError):
                        path.unlink()
                continue
            if not path.is_file() or is_encrypted_file(path):
                continue
            if target.resolve() == path.resolve():
                continue
            tmp_path = target.with_name(f".{file_id}.migrate.tmp")
            try:
                encrypt_file_from_parts([path], tmp_path, self.storage_key)
                os.replace(tmp_path, target)
                with contextlib.suppress(OSError):
                    path.unlink()
                self.store.update_file(
                    file_id, peer_id, "in", path=str(target)
                )
                migrated_files += 1
            except Exception:
                log.exception("迁移加密历史文件失败：%s", path)
                with contextlib.suppress(OSError):
                    tmp_path.unlink()
        if migrated_files:
            log.info("已将 %s 个历史接收文件迁移为加密存储", migrated_files)

    # -- 事件 -----------------------------------------------------------

    def on(self, event: str, callback: Callable[[dict], None]) -> None:
        self._event_handlers.setdefault(event, []).append(callback)

    def emit(self, kind: str, **data: Any) -> None:
        event = {"kind": kind, "ts_ms": now_ms(), **data}
        callbacks = self._event_handlers.get(kind, []) + self._event_handlers.get("*", [])
        for callback in callbacks:
            try:
                callback(event)
            except Exception:
                log.exception("事件回调异常：%s", kind)

    def _note_unread(self, peer_id: str) -> int:
        """收到新消息时累加未读数；计数持久化，重启/切后台不会丢失。"""
        try:
            return self.store.increase_unread(peer_id)
        except Exception:  # noqa: BLE001
            log.exception("未读计数失败")
            return 0

    def clear_unread(self, peer_id: str) -> dict:
        """打开会话时清零未读。"""
        self.store.clear_unread(peer_id)
        return {"unread": self.store.unread_map()}

    def unread_snapshot(self) -> dict:
        return {"unread": self.store.unread_map()}

    def register_content_handler(
        self, content_type: str, handler: Callable[["DchatNode", PeerConn, dict], Any]
    ) -> None:
        """注册新的内容类型处理器（图片/文件等），处理器负责校验与落库。"""
        self.content_handlers[content_type] = handler

    def set_avatar(self, value: str) -> dict:
        """设置本节点头像（data URL 或裸 base64）；空字符串表示清除。"""
        normalized = normalize_avatar(value)
        self.store.set_setting("avatar", normalized)
        self.avatar = normalized
        self.emit("avatar_changed", avatar=normalized)
        return {"avatar": normalized}

    # -- 生命周期 -------------------------------------------------------

    async def _serve_listen(self) -> Any:
        """绑定监听端口；端口被占用时随机切换端口重试，直到成功。"""
        port = self.listen_port
        retries = 0
        while True:
            try:
                server = await self.transport.serve(
                    self._handle_inbound, self.listen_host, port
                )
            except OSError as exc:
                if port != 0 and is_port_unavailable_error(exc):
                    retries += 1
                    if retries > PORT_FALLBACK_RETRIES:
                        next_port = 0
                        hint = "改由系统分配"
                    else:
                        next_port = random_listen_port(exclude=port)
                        hint = f"随机切换为 {next_port}"
                    log.warning("监听端口 %s 不可用，%s", port, hint)
                    port = next_port
                    continue
                raise DchatError(
                    f"监听 {format_host_for_url(self.listen_host)}:{port} 失败：{exc}"
                ) from exc
            self.listen_port = port
            return server

    async def start(self) -> None:
        if self._started:
            raise DchatError("节点已经启动")
        self._started = True
        self.store.reset_pending_out()
        self.store.reset_pending_files()
        self.store.cleanup_seen(now_ms() - SEEN_RETENTION_MS)
        self._activity = self.store.list_contact_activity()
        self._offline_trim_now()
        self._cleanup_offline_parts()
        self._server = await self._serve_listen()
        self._servers = [self._server]
        sockets = getattr(self._server, "sockets", None) or []
        if self.listen_port == 0 and sockets:
            self.listen_port = sockets[0].getsockname()[1]
        # 监听 :: 时补一个 IPv4 监听：Windows 的 IPv6 socket 默认 v6only，否则 IPv4 邻居连不上
        if self.listen_host == "::":
            try:
                extra = await self.transport.serve(
                    self._handle_inbound, "0.0.0.0", self.listen_port
                )
                self._servers.append(extra)
            except OSError as exc:
                log.info("IPv4 兼容监听失败（仅 IPv6 可用）：%s", exc)
        if not self.advertise:
            self.advertise = normalize_endpoint(
                f"ws://{format_host_for_url(self._advertise_host())}:{self.listen_port}/dchat"
            )
        self._last_peer_list_broadcast = time.monotonic()
        self._spawn(self._maintenance_loop())
        self._spawn(self._group2_maintenance_loop())
        self._spawn(self._presence_loop())
        self._spawn(self._offline_sync_scheduler())
        if self.network_enabled():
            # 先用一次性传输身份把账号签名的顶号通知送进网络，再建立主连接。
            self._spawn(self.send_session_takeover())
            for endpoint in self._bootstrap:
                self._spawn(self._bootstrap_connect(endpoint))
        self.emit(
            "started",
            node_id=self.node_id,
            fingerprint=self.fingerprint,
            listen_host=self.listen_host,
            listen_port=self.listen_port,
            advertise=self.advertise,
        )

    def _advertise_host(self) -> str:
        """决定对外公布的主机：显式地址直接用，通配地址按协议自动探测。"""
        if self.listen_host not in ("0.0.0.0", "::", ""):
            return self.listen_host
        if self.listen_host == "::":
            # 已同时监听 IPv4，优先公布 IPv4 地址（兼容性最好）
            v4 = detect_lan_ip(socket.AF_INET)
            if v4 not in ("", "127.0.0.1"):
                return v4
            return detect_lan_ip(socket.AF_INET6)
        return detect_lan_ip(socket.AF_INET)

    def _neighbor_limit(self, outbound: bool) -> Optional[int]:
        """邻居数量上限：outbound=True 为主动邻居，False 为被动邻居。"""
        value = self.max_connections if outbound else self.max_passive_connections
        return None if value <= 0 else value

    def network_enabled(self) -> bool:
        return not (self._preempted or self._user_offline)

    def _offline_reason(self) -> str:
        if self._preempted:
            return "账号已在其他设备登录，请先在本机重新登录"
        return "已断开联网，请先打开联网开关"

    def _iter_connections(self) -> Iterator[PeerConn]:
        """遍历主连接与多端额外设备连接（快照遍历，避免边遍历边修改）。"""
        for conn in list(self.connections.values()):
            yield conn
        for conns in list(self.extra_connections.values()):
            for conn in list(conns):
                yield conn

    def _active_connection_count(self) -> int:
        return sum(1 for conn in self._iter_connections() if not conn.closed)

    def _promote_extra_connection(self, node_id: str) -> None:
        """主连接断开后，把仍存活的额外设备连接提升为主连接。"""
        conns = [c for c in self.extra_connections.get(node_id, []) if not c.closed]
        if not conns:
            self.extra_connections.pop(node_id, None)
            return
        promoted = conns.pop(0)
        self.connections[node_id] = promoted
        if conns:
            self.extra_connections[node_id] = conns
        else:
            self.extra_connections.pop(node_id, None)

    def _remove_connection(self, conn: PeerConn) -> bool:
        """从主/额外连接表移除，返回该节点是否仍有其他存活连接。"""
        node_id = conn.node_id
        if self.connections.get(node_id) is conn:
            del self.connections[node_id]
            self._promote_extra_connection(node_id)
        extras = self.extra_connections.get(node_id)
        if extras and conn in extras:
            extras.remove(conn)
            if extras:
                self.extra_connections[node_id] = extras
            else:
                self.extra_connections.pop(node_id, None)
        return self.connections.get(node_id) is not None or bool(
            self.extra_connections.get(node_id)
        )

    def _count_neighbors(self, outbound: bool) -> int:
        return sum(
            1 for conn in self._iter_connections() if conn.outbound is outbound
        )

    def _count_inbound_from(self, remote_ip: str) -> int:
        if not remote_ip:
            return 0
        return sum(
            1
            for conn in self._iter_connections()
            if not conn.outbound and conn.remote_ip == remote_ip
        )

    def _attach_capacity_ok(
        self, conn: PeerConn, existing: Optional[PeerConn]
    ) -> bool:
        """连接是否还有名额；手动连接可使用 manual_burst 临时名额。"""
        if not conn.outbound:
            limit = self._neighbor_limit(outbound=False)
            if limit is None:
                return True
            projected = self._count_neighbors(False) + 1
            if existing is not None and not existing.outbound:
                projected -= 1
            return projected <= limit
        base = self.max_connections
        if base <= 0:
            return True
        limit = base + self.manual_burst if conn.priority else base
        projected = self._count_neighbors(True) + 1
        if existing is not None and existing.outbound:
            projected -= 1
        return projected <= limit

    def _preauth_limit(self) -> int:
        """未完成握手的并发上限；被动邻居上限较小时按 2 倍收紧。"""
        if self.max_passive_connections > 0:
            return min(MAX_PREAUTH_INBOUND, self.max_passive_connections * 2)
        return MAX_PREAUTH_INBOUND

    async def stop(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._stopping = True
        # 关闭前把本窗口内尚未发出的中继信封补发一次
        with contextlib.suppress(Exception):
            await self._flush_relay_queue()
        for conn in list(self._iter_connections()):
            await conn.close(1001, "shutdown")
        self.connections.clear()
        self.extra_connections.clear()
        for server in self._servers or ([self._server] if self._server else []):
            server.close()
            with contextlib.suppress(Exception):
                await server.wait_closed()
        self._servers = []
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        with contextlib.suppress(Exception):
            self._flush_contact_activity()
        self.store.close()
        self.emit("stopped", node_id=self.node_id)

    def _spawn(self, coro: Any) -> asyncio.Task:
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._on_task_done)
        return task

    def _on_task_done(self, task: asyncio.Task) -> None:
        self._tasks.discard(task)
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None:
            log.warning("后台任务异常：%r", exc)

    # -- 握手 -----------------------------------------------------------

    async def _make_hello(
        self,
        *,
        outbound: bool,
        target_id: str = "",
        challenge: str = "",
        probe: bool = False,
        shadow: bool = False,
    ) -> dict:
        """构造 hello。

        拨号方（outbound）必须挖矿，且 PoW 数据覆盖目标节点 ID（target_id）、
        自身节点 ID（from_id/node_id）、时间戳（ts_ms）和对端下发的随机挑战（challenge）。
        服务端 hello 不需要 PoW。
        shadow=True 时用本机传输身份代替真实账号（老节点不支持同账号多连接）。
        """
        if shadow:
            hello_node_id = self.transport_node_id
            hello_identity = self.transport_identity
            hello_advertise = ""
            hello_listen_port = 0
            sign_key = self.transport_identity_file["sign_priv"]
        else:
            hello_node_id = self.node_id
            hello_identity = self.identity
            hello_advertise = self.advertise
            hello_listen_port = self.listen_port
            sign_key = self.identity_file["sign_priv"]
        caps = [MULTIDEV_CAP]
        watch: list[str] = []
        if self.own_data_only():
            caps.append(SUB_OWN_CAP)
            seen_ids: set[str] = set()
            for row in self.store.list_contacts():
                contact_id = str(row.get("node_id") or "")
                if not NODE_ID_RE.match(contact_id) or contact_id in seen_ids:
                    continue
                seen_ids.add(contact_id)
                watch.append(sub_own_watch_hash(contact_id))
                if len(watch) >= SUB_OWN_WATCH_MAX:
                    break
        hello = {
            "v": PROTOCOL_VERSION,
            "kind": "hello",
            "node_id": hello_node_id,
            "from_id": hello_node_id,
            "identity": hello_identity,
            "advertise": hello_advertise,
            "listen_port": hello_listen_port,
            "probe": probe,
            "nonce": b64e(secrets.token_bytes(16)),
            "ts_ms": now_ms(),
            "caps": caps,
        }
        if watch:
            # 声明本机代为备份的联系人：邻居据此继续投递“发给这些联系人”的第三方信封，
            # 用于联系人数据暂存；本机仍不转发这些数据。只公布哈希，不泄露联系人列表。
            hello["watch"] = sorted(watch)
        if shadow and self.own_data_only():
            # 传输身份拨号时附带真实账号的签名绑定，让老中继仍能把“我自己的数据”发给本连接
            ts = now_ms()
            binding = {"shadow": hello_node_id, "real": self.node_id, "ts_ms": ts}
            hello["sub_real"] = {
                "id": self.node_id,
                "identity": self.identity,
                "ts_ms": ts,
                "sig": sign_blob(self.identity_file["sign_priv"], canonical(binding)),
            }
        if outbound:
            if not target_id or not challenge:
                raise DchatError("握手缺少目标节点或挑战")
            hello["target_id"] = target_id
            hello["challenge"] = challenge
            pow_nonce = await mine_pow_async(hello, HANDSHAKE_POW_BITS)
            hello["pow"] = {
                "alg": POW_ALG,
                "bits": HANDSHAKE_POW_BITS,
                "nonce": pow_nonce,
            }
        hello["sig"] = sign_blob(sign_key, canonical(hello))
        return hello

    def _apply_hello(
        self, conn: PeerConn, message: dict, my_nonce: Optional[str] = None
    ) -> str:
        """校验对端 hello，返回其随机挑战；不完成身份绑定。

        入站连接（本机是服务端）先校验拨号方的 PoW，再验身份卡与 hello 签名：
        PoW 数据中必须包含目标节点 ID、自身节点 ID、时间戳与本次握手挑战。
        """
        if message.get("v") != PROTOCOL_VERSION:
            raise ProtocolError("握手协议版本不支持，请升级对端")
        ts_ms = message.get("ts_ms")
        if not isinstance(ts_ms, int) or abs(now_ms() - ts_ms) > HELLO_TS_WINDOW_MS:
            raise ProtocolError("握手时间戳无效或超出允许窗口")
        if not conn.outbound:
            if message.get("target_id") != self.node_id:
                raise ProtocolError("握手目标节点与本节点不一致")
            if not my_nonce or message.get("challenge") != my_nonce:
                raise ProtocolError("握手挑战响应不匹配")
            # 先花一次哈希验 PoW，再进入昂贵的身份卡 / 签名校验
            verify_envelope_pow(message, HANDSHAKE_POW_MIN_BITS)
        identity = message.get("identity")
        node_id = check_identity_record(identity)
        if message.get("node_id") != node_id:
            raise ProtocolError("握手节点 ID 与身份卡不一致")
        if not conn.outbound and message.get("from_id") != node_id:
            raise ProtocolError("握手自身节点 ID 与身份卡不一致")
        unsigned = {k: v for k, v in message.items() if k != "sig"}
        if not verify_blob(identity["sign_pub"], canonical(unsigned), str(message.get("sig", ""))):
            raise ProtocolError("握手签名无效")
        caps = message.get("caps")
        conn.peer_multi = isinstance(caps, list) and MULTIDEV_CAP in caps
        conn.peer_own_only = isinstance(caps, list) and SUB_OWN_CAP in caps
        conn.peer_watch = set()
        conn.sub_real_id = ""
        if conn.peer_own_only:
            raw_watch = message.get("watch")
            if isinstance(raw_watch, list):
                for item in raw_watch[:SUB_OWN_WATCH_MAX]:
                    if isinstance(item, str) and SUB_OWN_WATCH_RE.match(item):
                        conn.peer_watch.add(item)
            sub_real = message.get("sub_real")
            if isinstance(sub_real, dict):
                try:
                    real_id = str(sub_real.get("id") or "")
                    real_identity = sub_real.get("identity")
                    if (
                        NODE_ID_RE.match(real_id)
                        and check_identity_record(real_identity) == real_id
                    ):
                        ts = sub_real.get("ts_ms")
                        binding = {"shadow": node_id, "real": real_id, "ts_ms": ts}
                        if (
                            isinstance(ts, int)
                            and abs(now_ms() - ts) <= HELLO_TS_WINDOW_MS
                            and verify_blob(
                                real_identity["sign_pub"],
                                canonical(binding),
                                str(sub_real.get("sig", "")),
                            )
                        ):
                            conn.sub_real_id = real_id
                except ProtocolError:
                    conn.sub_real_id = ""
        if node_id == self.node_id:
            raise ProtocolError("不能连接自身")
        nonce = message.get("nonce")
        if not isinstance(nonce, str):
            raise ProtocolError("握手缺少随机数")
        try:
            nonce_bytes = b64d(nonce)
        except Exception as exc:
            raise ProtocolError("握手随机数编码错误") from exc
        if len(nonce_bytes) != 16:
            raise ProtocolError("握手随机数长度错误")
        listen_port = message.get("listen_port", 0)
        if listen_port is None:
            listen_port = 0
        if (
            isinstance(listen_port, bool)
            or not isinstance(listen_port, int)
            or not (0 <= listen_port <= 65535)
        ):
            raise ProtocolError("握手监听端口无效")
        conn.node_id = node_id
        conn.identity = identity
        conn.probe = message.get("probe") is True
        conn.listen_port = listen_port
        advertise = message.get("advertise") or ""
        if advertise:
            try:
                conn.advertise = normalize_endpoint(advertise)
            except DchatError:
                conn.advertise = ""
        # 出站连接使用本端实际拨号地址；入站连接只信任观测到的远端 IP + 对端监听端口。
        # advertise 仅作为“候选地址”进入验证队列，绝不直接入库或扩散。
        if not conn.endpoint and conn.remote_ip and 0 < conn.listen_port <= 65535:
            with contextlib.suppress(DchatError):
                conn.endpoint = normalize_endpoint(
                    f"ws://{format_host_for_url(conn.remote_ip)}:{conn.listen_port}/dchat"
                )
        return nonce

    async def _recv_handshake_json(self, conn: PeerConn, expected_kind: str) -> dict:
        raw = await asyncio.wait_for(
            conn.ws.recv(), timeout=HANDSHAKE_TIMEOUT_SECONDS
        )
        if isinstance(raw, bytes):
            raise ProtocolError("握手必须使用文本帧")
        try:
            message = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ProtocolError("握手消息不是有效 JSON") from exc
        if not isinstance(message, dict) or message.get("kind") != expected_kind:
            raise ProtocolError(f"握手消息类型错误（期望 {expected_kind}）")
        return message

    async def _handshake(self, conn: PeerConn, probe: bool = False) -> None:
        """v3 握手：服务端先发 hello；拨号方再发带 PoW 的 hello；双方对随机数签名。"""
        if conn.outbound:
            # 拨号方先拿到服务端节点 ID 与随机挑战，PoW 才能绑定目标节点
            hello = await self._recv_handshake_json(conn, "hello")
            peer_nonce = self._apply_hello(conn, hello)
            if conn.identity is None or not conn.node_id:
                raise ProtocolError("握手缺少身份卡")
            # 老节点不支持同账号多连接：拨号改用本机传输身份，消息仍用真实账号
            use_shadow = not conn.peer_multi
            conn.local_shadow = use_shadow
            my_hello = await self._make_hello(
                outbound=True,
                target_id=conn.node_id,
                challenge=peer_nonce,
                probe=probe,
                shadow=use_shadow,
            )
            await conn.send_json(my_hello)
        else:
            my_hello = await self._make_hello(outbound=False, probe=probe)
            await conn.send_json(my_hello)
            hello = await self._recv_handshake_json(conn, "hello")
            peer_nonce = self._apply_hello(
                conn, hello, my_nonce=my_hello["nonce"]
            )
        if conn.identity is None:
            raise ProtocolError("握手缺少身份卡")

        if conn.outbound and conn.local_shadow:
            auth_node_id = self.transport_node_id
            auth_sign_key = self.transport_identity_file["sign_priv"]
        else:
            auth_node_id = self.node_id
            auth_sign_key = self.identity_file["sign_priv"]
        auth = {
            "v": PROTOCOL_VERSION,
            "kind": "auth",
            "node_id": auth_node_id,
            "challenge": peer_nonce,
            "ts_ms": now_ms(),
        }
        auth["sig"] = sign_blob(auth_sign_key, canonical(auth))
        await conn.send_json(auth)

        response = await self._recv_handshake_json(conn, "auth")
        if response.get("v") != PROTOCOL_VERSION:
            raise ProtocolError("握手认证协议版本不支持")
        if response.get("node_id") != conn.node_id:
            raise ProtocolError("握手认证节点身份不一致")
        if response.get("challenge") != my_hello["nonce"]:
            raise ProtocolError("握手挑战响应不匹配")
        auth_ts = response.get("ts_ms")
        if not isinstance(auth_ts, int) or abs(now_ms() - auth_ts) > HELLO_TS_WINDOW_MS:
            raise ProtocolError("握手认证时间无效")
        unsigned = {k: v for k, v in response.items() if k != "sig"}
        if not verify_blob(
            conn.identity["sign_pub"], canonical(unsigned), str(response.get("sig", ""))
        ):
            raise ProtocolError("握手认证签名无效")
        # 节点列表改到 _attach 成功后发送：身份不符或名额已满的连接不会拿到本机节点表

    # -- 连接与去重 -----------------------------------------------------

    async def _attach(self, conn: PeerConn) -> bool:
        node_id = conn.node_id
        if not node_id or conn.identity is None:
            raise ProtocolError("连接缺少已认证身份")
        if not self.network_enabled():
            await conn.close(4001, "offline")
            return False
        if self._is_peer_ignored(node_id) and not conn.priority:
            await conn.close(4004, "removed by user")
            return False
        existing = self.connections.get(node_id)
        if existing is not None and existing.closed:
            # 已关闭但尚未从表中移除的连接不占名额
            if self.connections.get(node_id) is existing:
                del self.connections[node_id]
            self._promote_extra_connection(node_id)
            existing = self.connections.get(node_id)
        replaced = False
        is_extra = False
        if existing is not None and existing is not conn:
            if MULTI_DEVICE_MODE:
                # 多端在线：同一账号的其它设备连接保留为额外连接，不再互相顶掉
                if not self._attach_capacity_ok(conn, None):
                    await conn.close(1013, "connection limit")
                    return False
                extras = [
                    c for c in self.extra_connections.get(node_id, [])
                    if not c.closed
                ]
                if len(extras) >= MAX_EXTRA_CONNECTIONS_PER_NODE:
                    await conn.close(1013, "too many device connections")
                    return False
                extras.append(conn)
                self.extra_connections[node_id] = extras
                is_extra = True
            else:
                if existing.outbound == conn.outbound:
                    keep_new = False
                else:
                    prefer_outbound = self.node_id < node_id
                    keep_new = conn.outbound == prefer_outbound
                if not keep_new:
                    await conn.close(4000, "duplicate connection")
                    return False
                if not self._attach_capacity_ok(conn, existing):
                    await conn.close(1013, "connection limit")
                    return False
                self.connections[node_id] = conn
                await existing.close(4000, "connection replaced")
                replaced = True
        else:
            if not self._attach_capacity_ok(conn, None):
                await conn.close(1013, "connection limit")
                return False
            self.connections[node_id] = conn

        conn.connected_at = time.monotonic()
        if not conn.outbound:
            self._spawn(self._expire_passive_neighbor(conn))

        self._remember_peer_identity(node_id, conn.identity)
        endpoint = conn.endpoint or None
        if not is_extra:
            # 入站端点由对端自报的 listen_port 拼出，未经真实拨号验证，不能直接写入可信节点表，
            # 否则对端可驱动本机向任意端口发起连接（SSRF/端口探测）。
            self.store.mark_peer_seen(
                node_id,
                endpoint if conn.outbound else None,
                self._ip_limit_key(conn.remote_ip)
                if conn.outbound and conn.remote_ip
                else None,
            )
            # advertise 只作为候选：经过独立探测且身份匹配后才写入节点表。
            # 私网/回环候选只在对方本身来自私网时允许，避免公网邻居把我们当内网探测器。
            allow_private = self._is_private_host(conn.remote_ip)
            if (
                conn.advertise
                and conn.advertise != (endpoint or "")
                and self._is_probeable_endpoint(
                    conn.advertise, allow_private=allow_private
                )
            ):
                self._queue_peer_verification(
                    conn, node_id, conn.advertise, allow_private=allow_private
                )
            contact = self.store.get_contact(node_id)
            alias = contact["alias"] if contact else None
            self.emit(
                "peer_online",
                node_id=node_id,
                alias=alias,
                endpoint=endpoint or "",
                fingerprint=fingerprint_from_sign_pub(conn.identity["sign_pub"]),
                replaced=replaced,
            )
            self._schedule_peer_list_broadcast()
        # 节点列表只在完成身份校验并成功挂载后发送，避免泄露给被拒/身份不符的连接
        self._spawn(self._send_peer_list(conn))
        return True

    async def _handle_inbound(self, ws: Any) -> None:
        if self._stopping:
            with contextlib.suppress(Exception):
                await ws.close(1001, "shutting down")
            return
        if not self.network_enabled():
            with contextlib.suppress(Exception):
                await ws.close(4001, "offline")
            return
        limit = self._neighbor_limit(outbound=False)
        if limit is not None and self._count_neighbors(outbound=False) >= limit:
            with contextlib.suppress(Exception):
                await ws.close(1013, "connection limit")
            return
        if self._preauth_inbound >= self._preauth_limit():
            with contextlib.suppress(Exception):
                await ws.close(1013, "too many pending handshakes")
            return
        conn = PeerConn(ws=ws, outbound=False)
        remote = getattr(ws, "remote_address", None)
        if isinstance(remote, (tuple, list)) and remote:
            conn.remote_ip = str(remote[0])
        remote_ip = conn.remote_ip
        # 单个 IP 不能占满握手/被动连接名额，避免一条公网地址把入站服务堵死
        if remote_ip:
            pending = self._preauth_by_ip.get(remote_ip, 0)
            if pending >= MAX_PREAUTH_PER_IP:
                with contextlib.suppress(Exception):
                    await ws.close(1013, "too many pending handshakes from ip")
                return
            if self._count_inbound_from(remote_ip) + pending >= MAX_INBOUND_PER_IP:
                with contextlib.suppress(Exception):
                    await ws.close(1013, "too many connections from ip")
                return
        self._preauth_inbound += 1
        if remote_ip:
            self._preauth_by_ip[remote_ip] = self._preauth_by_ip.get(remote_ip, 0) + 1
        try:
            try:
                await self._handshake(conn)
            finally:
                self._preauth_inbound = max(0, self._preauth_inbound - 1)
                if remote_ip:
                    remaining = self._preauth_by_ip.get(remote_ip, 0) - 1
                    if remaining > 0:
                        self._preauth_by_ip[remote_ip] = remaining
                    else:
                        self._preauth_by_ip.pop(remote_ip, None)
            if conn.probe:
                # 探测连接只用于校验候选地址/身份，不进入节点表
                await conn.close(1000, "probe done")
                return
            if not await self._attach(conn):
                return
            await self._read_loop(conn)
        except ProtocolError as exc:
            log.info("入站握手失败：%s", exc)
            await conn.close(1008, "handshake failed")
        except ConnectionClosed:
            pass
        except Exception as exc:
            log.warning("入站连接异常：%r", exc)
            await conn.close(1011, "internal error")

    async def connect_endpoint(
        self,
        endpoint: str,
        *,
        expected_node_id: Optional[str] = None,
        timeout: float = 10,
        priority: bool = False,
        sock: Any = None,
    ) -> str:
        endpoint = normalize_endpoint(endpoint)
        if not self.network_enabled():
            raise DchatError(self._offline_reason())
        try:
            ws = await self.transport.connect(
                endpoint, open_timeout=timeout, sock=sock
            )
        except BaseException:
            if sock is not None:
                with contextlib.suppress(OSError):
                    sock.close()
            raise
        conn = PeerConn(
            ws=ws, outbound=True, endpoint=endpoint, priority=priority
        )
        remote = getattr(ws, "remote_address", None)
        if isinstance(remote, (tuple, list)) and remote:
            conn.remote_ip = str(remote[0])
        try:
            await asyncio.wait_for(
                self._handshake(conn), timeout=HANDSHAKE_TIMEOUT_SECONDS * 2 + 2
            )
            if expected_node_id and conn.node_id != expected_node_id:
                raise ProtocolError(
                    f"节点身份不匹配：期望 {short_node(expected_node_id)}，实际 {short_node(conn.node_id)}"
                )
            if await self._attach(conn):
                self._spawn(self._read_loop(conn))
            return conn.node_id
        except BaseException:
            # 包含 asyncio 取消（CancelledError 是 BaseException），确保套接字不会泄漏
            await conn.close(1011, "connect failed")
            raise

    async def add_peer(self, raw_endpoint: str) -> str:
        endpoint = normalize_endpoint(raw_endpoint)
        for conn in self.connections.values():
            if endpoint == conn.endpoint:
                return conn.node_id
        try:
            node_id = await self.connect_endpoint(endpoint, timeout=15, priority=True)
        except Exception as exc:
            raise DchatError(f"连接失败：{exc}") from exc
        if node_id not in self.connections:
            raise DchatError(f"连接未建立：{short_node(node_id)}")
        self._ignored_peers.pop(node_id, None)
        self.store.upsert_peer(node_id, endpoint, source="manual", trusted=True)
        self.emit("peers_changed")
        return node_id

    async def add_contact_by_id(
        self,
        node_id: str,
        endpoint: Optional[str] = None,
        alias: Optional[str] = None,
    ) -> dict:
        """按节点 ID 添加联系人：先建占位，若给了端点则连接以补全身份。"""
        node_id = (node_id or "").strip()
        if not NODE_ID_RE.match(node_id):
            raise DchatError("节点 ID 格式不正确")
        if node_id == self.node_id:
            raise DchatError("不能添加自己为联系人")
        self._ignored_peers.pop(node_id, None)
        alias = (alias or "").strip() or None
        endpoint = (endpoint or "").strip()
        normalized_ep = normalize_endpoint(endpoint) if endpoint else None
        created = self.store.ensure_contact_placeholder(node_id, alias)
        # 已经连接时直接复用握手身份，避免重复拨号被对端按“重复连接”关闭
        self._fill_contact_identity_from_connection(node_id)
        if normalized_ep:
            if node_id not in self.connections:
                try:
                    await self.connect_endpoint(
                        normalized_ep,
                        expected_node_id=node_id,
                        timeout=15,
                        priority=True,
                    )
                except Exception as exc:
                    # 拨号期间对方可能已连上本机，此时视为成功
                    if not self._fill_contact_identity_from_connection(node_id):
                        # 本次新建的占位联系人不因一次连接失败而残留
                        if created:
                            self.store.delete_contact(node_id)
                        raise DchatError(f"连接失败：{exc}") from exc
            # 只有当前连接确实建立在该地址上时，才把用户填写的端点标记为可信并入库；
            # 已连接但端点不一致的情况不能把它当成“已验证”地址扩散出去
            conn = self.connections.get(node_id)
            if conn is not None and conn.endpoint == normalized_ep:
                self.store.upsert_peer(
                    node_id, normalized_ep, source="manual", trusted=True
                )
                self.emit("peers_changed")
        else:
            # 用已知端点尝试直连，连接成功会自动补全身份
            await self._try_direct_connect(node_id)
            self._fill_contact_identity_from_connection(node_id)
        row = self.store.get_contact(node_id)
        has_identity = bool(row and row["identity_json"])
        fingerprint = ""
        identity = contact_identity(row)
        if identity is not None:
            fingerprint = fingerprint_from_sign_pub(identity["sign_pub"])
        self.emit("new_contact", node_id=node_id, fingerprint=fingerprint)
        return {"node_id": node_id, "created": created, "has_identity": has_identity}

    def add_contact_with_keys(
        self,
        identity_json_str: str,
        node_id: Optional[str] = None,
        alias: Optional[str] = None,
    ) -> dict:
        """粘贴对方身份卡（公钥）离线添加联系人，校验签名与节点 ID 一致性。"""
        try:
            record = json.loads(identity_json_str)
        except Exception as exc:
            raise DchatError("身份卡不是有效 JSON") from exc
        try:
            real_id = check_identity_record(record)
        except ProtocolError as exc:
            raise DchatError(f"身份卡无效：{exc}") from exc
        if real_id == self.node_id:
            raise DchatError("不能添加自己为联系人")
        if node_id and node_id.strip() and node_id.strip() != real_id:
            raise DchatError(f"节点 ID 与身份卡不匹配（身份卡对应 {real_id}）")
        alias = (alias or "").strip() or None
        self._ignored_peers.pop(real_id, None)
        self.store.upsert_contact(real_id, record, alias)
        self.emit(
            "new_contact",
            node_id=real_id,
            fingerprint=fingerprint_from_sign_pub(record["sign_pub"]),
        )
        return {"node_id": real_id, "has_identity": True}

    def remove_contact(self, node_id: str) -> dict:
        """删除联系人及其全部聊天记录。"""
        node_id = (node_id or "").strip()
        if self.store.get_contact(node_id) is None:
            raise DchatError("联系人不存在")
        for key in [k for k in self._pending if k[0] == node_id]:
            self._pending.pop(key, None)
        for peer_id, file_id in list(self._outgoing_files):
            if peer_id == node_id:
                self._fail_outgoing_file(peer_id, file_id, "联系人已删除")
        for key in list(self._file_parts):
            if key[0] != node_id:
                continue
            assembly = self._file_parts.pop(key, None)
            self._file_progress_ts.pop(key, None)
            if assembly is not None:
                self._file_pending_bytes = max(
                    0, self._file_pending_bytes - assembly["size"]
                )
                shutil.rmtree(assembly["dir"], ignore_errors=True)
        # 先取出该联系人的文件路径：删除 files 行后就再也查不到这些密文文件了
        file_paths = [
            str(row.get("path"))
            for row in self.store.list_files(peer_id=node_id)
            if row.get("path")
        ]
        messages = self.store.delete_peer_messages(node_id)
        self.store.delete_contact(node_id)
        self.store.clear_unread(node_id)
        self.store.delete_contact_activity(node_id)
        self.store.clear_offline_sync_state(node_id)
        self._activity.pop(node_id, None)
        self._activity_heartbeat.pop(node_id, None)
        self._presence_state.pop(node_id, None)
        self._cancel_offline_round(node_id)
        files_root = (self.data_dir / "files").resolve()
        for path_text in file_paths:
            try:
                target = Path(path_text).resolve()
                if str(target).startswith(str(files_root) + os.sep):
                    target.unlink(missing_ok=True)
            except OSError:
                continue
        with contextlib.suppress(OSError):
            (files_root / node_id).rmdir()
        self.emit("contact_deleted", node_id=node_id, messages=messages)
        return {"node_id": node_id, "messages": messages}

    def notification_muted(self) -> bool:
        """全局消息免打扰状态（持久化在本地设置中）。"""
        return self.store.get_setting("notify_muted") == "1"

    def set_notification_muted(self, muted: bool) -> dict:
        self.store.set_setting("notify_muted", "1" if muted else "0")
        self.emit("notify_settings", muted=bool(muted))
        return {"muted": bool(muted)}

    def theme_mode(self) -> str:
        """界面主题模式（light/dark/system），持久化在本地设置中。"""
        value = self.store.get_setting("theme") or "system"
        return value if value in ("light", "dark", "system") else "system"

    def set_theme_mode(self, mode: str) -> dict:
        mode = (mode or "").strip().lower()
        if mode not in ("light", "dark", "system"):
            raise DchatError("无效的主题模式")
        self.store.set_setting("theme", mode)
        return {"theme": mode}

    def own_data_only(self) -> bool:
        """是否只接收发件/收件为自己的数据（不中继他人数据）。"""
        return self.store.get_setting("own_data_only") == "1"

    def set_own_data_only(self, enabled: bool) -> dict:
        enabled = bool(enabled)
        self.store.set_setting("own_data_only", "1" if enabled else "0")
        return {"own_data_only": enabled}

    def set_contact_muted(self, node_id: str, muted: bool) -> dict:
        node_id = (node_id or "").strip()
        if not self.store.set_contact_muted(node_id, muted):
            raise DchatError("联系人不存在")
        self.emit("contact_updated", node_id=node_id)
        return {"node_id": node_id, "muted": bool(muted)}

    # -- 离线数据设置与状态 ---------------------------------------------

    def _offline_int_setting(
        self, key: str, default: int, minimum: int, maximum: int
    ) -> int:
        raw = self.store.get_setting(key)
        try:
            value = int(raw) if raw is not None else int(default)
        except (TypeError, ValueError):
            value = int(default)
        return max(minimum, min(maximum, value))

    def offline_settings(self) -> dict:
        if self._offline_cfg is None:
            self._offline_cfg = {
                # 离线数据同步与在线心跳为强制开启，不提供关闭入口
                "enabled": True,
                "limit_mb": self._offline_int_setting(
                    "offline_limit_mb", OFFLINE_DEFAULT_LIMIT_MB,
                    OFFLINE_MIN_LIMIT_MB, OFFLINE_MAX_LIMIT_MB,
                ),
                "retention_hours": self._offline_int_setting(
                    "offline_retention_hours", OFFLINE_DEFAULT_RETENTION_HOURS,
                    1, OFFLINE_MAX_RETENTION_HOURS,
                ),
                "interval_hours": self._offline_int_setting(
                    "offline_sync_interval_hours", OFFLINE_DEFAULT_INTERVAL_HOURS,
                    1, 24,
                ),
                "round_max_mb": self._offline_int_setting(
                    "offline_round_max_mb", OFFLINE_DEFAULT_ROUND_MAX_MB,
                    8, 64,
                ),
                "heartbeat": True,
            }
        return dict(self._offline_cfg)

    def set_offline_settings(self, payload: dict) -> dict:
        current = self.offline_settings()
        current["enabled"] = True
        current["heartbeat"] = True
        for key, minimum, maximum, label in (
            ("limit_mb", OFFLINE_MIN_LIMIT_MB, OFFLINE_MAX_LIMIT_MB, "归档容量"),
            ("retention_hours", 1, OFFLINE_MAX_RETENTION_HOURS, "保留时长"),
            ("interval_hours", 1, 24, "同步间隔"),
            ("round_max_mb", 8, 64, "单轮同步上限"),
        ):
            if key not in payload:
                continue
            try:
                value = int(payload.get(key))
            except (TypeError, ValueError) as exc:
                raise DchatError(f"{label}必须是整数") from exc
            if value < minimum or value > maximum:
                raise DchatError(f"{label}必须在 {minimum}–{maximum} 之间")
            current[key] = value
        self.store.set_setting("offline_enabled", "1" if current["enabled"] else "0")
        self.store.set_setting("offline_limit_mb", str(current["limit_mb"]))
        self.store.set_setting(
            "offline_retention_hours", str(current["retention_hours"])
        )
        self.store.set_setting(
            "offline_sync_interval_hours", str(current["interval_hours"])
        )
        self.store.set_setting("offline_round_max_mb", str(current["round_max_mb"]))
        self.store.set_setting(
            "presence_heartbeat", "1" if current["heartbeat"] else "0"
        )
        self._offline_cfg = dict(current)
        self._offline_trim_now()
        self.emit("offline_settings", **current)
        old_task = self._offline_bootstrap_task
        if old_task is not None and not old_task.done():
            old_task.cancel()
        self._offline_bootstrap_task = self._spawn(self._offline_bootstrap_rounds())
        return self.offline_status()

    async def _offline_bootstrap_rounds(self) -> None:
        """刚启用离线数据时，尽快向在线联系人发起第一轮同步。"""
        for delay in (1.5, 15.0, 45.0):
            await asyncio.sleep(delay)
            if not self.offline_settings()["enabled"] or self._stopping:
                return
            for contact in self.store.list_contacts():
                self._clear_offline_retry(contact["node_id"])
                self._start_offline_round(contact["node_id"], force=True)

    def offline_status(self) -> dict:
        settings = self.offline_settings()
        usage = self.store.offline_usage()
        states = {
            row["peer_id"]: row for row in self.store.list_offline_sync_states()
        }
        contacts = []
        for row in self.store.list_contacts():
            identity = contact_identity(row)
            state = states.get(row["node_id"]) or {}
            contacts.append(
                {
                    "node_id": row["node_id"],
                    "alias": row.get("alias") or "",
                    "capable": bool(
                        identity and identity_has_cap(identity, CAP_OFFLINE_DATA)
                    ),
                    "last_ok_ms": int(state.get("last_ok_ms") or 0),
                    "phase": state.get("phase") or "",
                    "last_error": state.get("last_error") or "",
                    "bytes_in": int(state.get("bytes_in") or 0),
                    "bytes_out": int(state.get("bytes_out") or 0),
                    "packets": self.store.count_offline_manifest_for_peer(
                        row["node_id"], 0
                    ),
                }
            )
        return {
            "settings": settings,
            "usage": usage,
            "contacts": contacts,
            "active": self._offline_active_snapshot(),
        }

    def clear_offline_data(self, peer_id: Optional[str] = None) -> dict:
        peer_id = (peer_id or "").strip() or None
        if peer_id:
            removed = self.store.delete_offline_packets_for_peer(peer_id)
            targets = {peer_id}
        else:
            removed = self.store.clear_offline_packets()
            targets = (
                set(self._offline_out_rounds)
                | set(self._offline_in_have_tasks)
                | set(self._offline_in_bundle_tasks)
                | set(self._offline_in_bundle_queue)
                | set(self._offline_in_limits)
                | set(self._offline_in_offer_round)
                | set(self._offline_in_offer_at)
                | set(self._offline_last_offer_at)
                | set(self._offline_retry_tasks)
                | set(self._offline_retry_count)
            )
        self.store.clear_offline_sync_state(peer_id)
        for target in targets:
            self._cancel_offline_round(target)
        self._drop_offline_parts(peer_id)
        usage = self.store.offline_usage()
        self.emit("offline_usage", **usage)
        self._emit_offline_progress()
        return {"removed": removed, "usage": usage}

    def trigger_offline_sync(self, peer_query: Optional[str] = None) -> dict:
        if not self.offline_settings()["enabled"]:
            raise DchatError("离线数据同步未启用")
        if peer_query:
            contact = self.resolve_contact(peer_query)
            peers = [contact]
        else:
            peers = self.store.list_contacts()
        started = 0
        for contact in peers:
            self._clear_offline_retry(contact["node_id"])
            if self._start_offline_round(contact["node_id"], force=True):
                started += 1
        return {"started": started, "total": len(peers)}

    def _offline_trim_now(self) -> int:
        settings = self.offline_settings()
        removed = self.store.trim_offline_packets(
            settings["retention_hours"] * 60 * 60 * 1000,
            settings["limit_mb"] * 1024 * 1024,
        )
        self._offline_inserts = 0
        self._last_offline_trim = time.monotonic()
        if removed:
            self.emit("offline_usage", **self.store.offline_usage())
        return removed

    def _offline_contact(self, node_id: str) -> bool:
        return bool(node_id) and self.store.get_contact(node_id) is not None

    def _offline_qualifies(self, from_id: str, to_id: str) -> bool:
        if from_id == self.node_id:
            return self._offline_contact(to_id)
        if to_id == self.node_id:
            return self._offline_contact(from_id)
        return self._offline_contact(from_id) or self._offline_contact(to_id)

    def _archive_offline_envelope(
        self,
        envelope: dict,
        from_id: str,
        to_id: str,
        kind: str = "text",
        self_role: Optional[str] = None,
    ) -> bool:
        if not self.offline_settings()["enabled"]:
            return False
        content_type = str(envelope.get("content_type") or "")
        if content_type in (
            CONTENT_JSON,
            CONTENT_GROUP2,
            CONTENT_GROUP2_CTRL,
            CONTENT_GROUP2_STATE,
            CONTENT_OFFLINE_SYNC,
            CONTENT_PRESENCE,
        ) or content_type in LEGACY_GROUP_CONTENT_TYPES:
            return False
        if not self._offline_qualifies(from_id, to_id):
            return False
        size = len(canonical(envelope))
        if size <= 0 or size > MAX_ENVELOPE_BYTES:
            return False
        role = self_role or (
            "out" if from_id == self.node_id
            else ("in" if to_id == self.node_id else "relay_opaque")
        )
        archived = self.store.archive_offline_packet(
            envelope_hash(envelope),
            str(envelope.get("msg_id") or ""),
            from_id,
            to_id,
            int(envelope.get("ts_ms") or 0),
            content_type,
            kind,
            size,
            role,
            json.dumps(envelope, ensure_ascii=False),
        )
        if archived:
            self._offline_inserts += 1
            if self._offline_inserts >= 32:
                self._offline_trim_now()
        return archived

    def _note_offline_archive(self) -> None:
        self._offline_inserts += 1
        if self._offline_inserts >= 32:
            self._offline_trim_now()

    def _archive_offline_file_index(
        self,
        direction: str,
        peer_id: str,
        file_id: str,
        msg_id: str,
        name: str,
        size: int,
        ts_ms: int,
        chunks_total: int,
        proof_envelope: Optional[dict] = None,
    ) -> bool:
        if not self.offline_settings()["enabled"]:
            return False
        from_id = self.node_id if direction == "out" else peer_id
        to_id = peer_id if direction == "out" else self.node_id
        if not self._offline_qualifies(from_id, to_id):
            return False
        index = {
            "v": 1,
            "kind": "file_index",
            "file_id": file_id,
            "msg_id": msg_id,
            "name": name,
            "size": int(size),
            "sha256": file_id,
            "chunks_total": int(chunks_total),
            "from": from_id,
            "to": to_id,
            "ts_ms": int(ts_ms),
        }
        if proof_envelope is not None:
            # 恢复时用首片签名信封校验索引，防止联系人伪造文件消息
            index["proof"] = proof_envelope
        packet_hash = "fi1_" + hashlib.sha256(
            f"{peer_id}|{direction}|{file_id}".encode("utf-8")
        ).hexdigest()
        archived = self.store.archive_offline_packet(
            packet_hash,
            msg_id,
            from_id,
            to_id,
            int(ts_ms),
            CONTENT_TEXT,
            "file_index",
            len(canonical(index)),
            direction,
            json.dumps(index, ensure_ascii=False, sort_keys=True),
        )
        if archived:
            self._offline_inserts += 1
            if self._offline_inserts >= 32:
                self._offline_trim_now()
        return archived

    # -- 离线数据同步 ---------------------------------------------------

    def _offline_identity(self, peer_id: str) -> Optional[dict]:
        return contact_identity(self.store.get_contact(peer_id))

    def _offline_capable_contact(self, peer_id: str) -> bool:
        identity = self._offline_identity(peer_id)
        return bool(identity and identity_has_cap(identity, CAP_OFFLINE_DATA))

    def _sync_state_add(self, peer_id: str, **deltas: int) -> None:
        state = self.store.get_offline_sync_state(peer_id) or {}
        updates = {}
        for key in ("bytes_in", "bytes_out", "packets_in", "packets_out"):
            if key in deltas:
                updates[key] = int(state.get(key) or 0) + int(deltas[key])
        if updates:
            self.store.update_offline_sync_state(peer_id, **updates)

    def _drop_offline_part(self, key: tuple[str, str, str, str]) -> None:
        part = self._offline_parts.pop(key, None)
        if part is not None:
            self._offline_parts_bytes = max(
                0, self._offline_parts_bytes - int(part.get("size") or 0)
            )

    def _drop_offline_parts(
        self, peer_id: Optional[str] = None, round_id: Optional[str] = None
    ) -> None:
        for key in list(self._offline_parts):
            if peer_id is not None and key[0] != peer_id:
                continue
            if round_id is not None and key[1] != round_id:
                continue
            self._drop_offline_part(key)

    def _cancel_offline_inbound(self, peer_id: str) -> None:
        """取消某个联系人的入站同步任务与预算，用于新 OFFER 或删除联系人。"""
        task = self._offline_in_have_tasks.pop(peer_id, None)
        if task is not None and not task.done():
            task.cancel()
        task = self._offline_in_bundle_tasks.pop(peer_id, None)
        if task is not None and not task.done():
            task.cancel()
        self._offline_in_bundle_queue.pop(peer_id, None)
        self._offline_in_limits.pop(peer_id, None)

    def _clear_offline_retry(self, peer_id: str) -> None:
        task = self._offline_retry_tasks.pop(peer_id, None)
        if task is not None and not task.done():
            task.cancel()
        self._offline_retry_count.pop(peer_id, None)

    def _schedule_offline_retry(self, peer_id: str) -> None:
        """同步超时后短延迟重试，避免丢一页要等下一次定时同步（1–24 小时）。"""
        if self._stopping or not self._offline_capable_contact(peer_id):
            return
        existing = self._offline_retry_tasks.get(peer_id)
        if existing is not None and not existing.done():
            return
        attempt = int(self._offline_retry_count.get(peer_id) or 0)
        if attempt >= len(OFFLINE_SYNC_RETRY_DELAYS):
            return
        delay = OFFLINE_SYNC_RETRY_DELAYS[attempt]
        self._offline_retry_count[peer_id] = attempt + 1
        token = attempt + 1

        async def _retry() -> None:
            try:
                await asyncio.sleep(delay)
                if self._stopping:
                    return
                if self._offline_retry_count.get(peer_id) != token:
                    # 期间已成功/手动同步/清理，取消这次重试
                    return
                if peer_id in self._offline_out_rounds:
                    return
                if not self._offline_capable_contact(peer_id):
                    return
                self._start_offline_round(peer_id, force=True)
            finally:
                current = asyncio.current_task()
                if self._offline_retry_tasks.get(peer_id) is current:
                    self._offline_retry_tasks.pop(peer_id, None)

        self._offline_retry_tasks[peer_id] = self._spawn(_retry())

    def _cancel_offline_round(self, peer_id: str) -> None:
        """彻底清理与某个联系人的离线同步状态（删除联系人/清空归档时使用）。"""
        self._offline_out_rounds.pop(peer_id, None)
        self._cancel_offline_inbound(peer_id)
        self._offline_in_offer_at.pop(peer_id, None)
        self._offline_in_offer_round.pop(peer_id, None)
        self._offline_last_offer_at.pop(peer_id, None)
        self._clear_offline_retry(peer_id)
        self._drop_offline_parts(peer_id)

    def _offline_active_snapshot(self) -> list[dict]:
        """返回当前本机主动拉取的同步任务进度，供联系人列表顶部展示。"""
        tasks: list[dict] = []
        for peer_id, ctx in self._offline_out_rounds.items():
            contact = self.store.get_contact(peer_id)
            phase = str(ctx.get("phase") or "offer")
            if phase == "have":
                done = len(ctx.get("have_pages") or ())
                total = int(ctx.get("have_pages_total") or 0)
            elif phase == "want":
                done = int(ctx.get("want_pages_done") or 0)
                total = int(ctx.get("want_pages_total") or 0)
            elif phase == "bundle":
                done = len(ctx.get("bundle_pages") or ())
                total = int(ctx.get("bundle_pages_total") or 0)
            else:
                done = 0
                total = 0
            tasks.append(
                {
                    "node_id": peer_id,
                    "alias": (contact or {}).get("alias") or "",
                    "phase": phase,
                    "done": done,
                    "total": total,
                    "chunk_page": int(ctx.get("bundle_chunk_page") or 0),
                    "chunk_done": int(ctx.get("bundle_chunk_done") or 0),
                    "chunk_total": int(ctx.get("bundle_chunk_total") or 0),
                    "restored_messages": int(ctx.get("restored_messages") or 0),
                    "restored_files": int(ctx.get("restored_files") or 0),
                    "started_ms": int(ctx.get("started_wall_ms") or 0),
                }
            )
        return tasks

    def _emit_offline_progress(self) -> None:
        try:
            self.emit("offline_sync_progress", tasks=self._offline_active_snapshot())
        except Exception:
            log.debug("发送同步进度事件失败", exc_info=True)

    def _start_offline_round(self, peer_id: str, force: bool = False) -> bool:
        if not self.offline_settings()["enabled"]:
            return False
        peer_id = (peer_id or "").strip()
        if not peer_id or peer_id in self._offline_out_rounds:
            return False
        if not self._offline_capable_contact(peer_id):
            return False
        now_mono = time.monotonic()
        if (
            not force
            and now_mono - self._offline_last_offer_at.get(peer_id, 0.0)
            < OFFLINE_SYNC_MIN_OFFER_INTERVAL_SECONDS
        ):
            return False
        settings = self.offline_settings()
        retention_ms = settings["retention_hours"] * 60 * 60 * 1000
        round_id = random_msg_id()
        ctx = {
            "round": round_id,
            "started": now_mono,
            "started_wall_ms": now_ms(),
            "updated": now_mono,
            "phase": "offer",
            "since_ms": now_ms() - retention_ms,
            "have_items": [],
            "have_hashes": set(),
            "have_bytes": 0,
            "have_truncated": False,
            "have_pages": set(),
            "have_pages_total": 0,
            "want_sent": False,
            "want_hashes": set(),
            "want_pages_total": 0,
            "want_pages_done": 0,
            "want_done_pages": set(),
            "bundle_pages": set(),
            "bundle_pages_total": 0,
            "restored_messages": 0,
            "restored_files": 0,
            "restore_errors": 0,
        }
        self._offline_out_rounds[peer_id] = ctx
        self._offline_last_offer_at[peer_id] = now_mono
        self.store.update_offline_sync_state(
            peer_id,
            round_id=round_id,
            role="outbound",
            phase="offer",
            started_ms=now_ms(),
            last_error="",
            bytes_in=0,
            bytes_out=0,
            packets_in=0,
            packets_out=0,
        )
        self._spawn(self._run_offline_offer(peer_id, ctx))
        self._emit_offline_progress()
        return True

    async def _run_offline_offer(self, peer_id: str, ctx: dict) -> None:
        try:
            if not self._offline_capable_contact(peer_id):
                raise DchatError("对方不支持离线数据同步")
            settings = self.offline_settings()
            offer = {
                "v": OFFLINE_PROTOCOL_VERSION,
                "op": "offer",
                "round": ctx["round"],
                "since_ms": int(ctx["since_ms"]),
                "max_items": OFFLINE_SYNC_MAX_HAVE_ITEMS,
                "round_max_bytes": settings["round_max_mb"] * 1024 * 1024,
            }
            await self._send_offline_file(peer_id, "offer", ctx["round"], offer)
            if self._offline_out_rounds.get(peer_id) is not ctx:
                # 回合可能在发送期间因超时/清理被移除，不能再覆盖状态
                return
            self.store.update_offline_sync_state(
                peer_id, phase="wait_have", last_error=""
            )
            ctx["phase"] = "wait_have"
            self._emit_offline_progress()
            self.emit(
                "offline_sync",
                node_id=peer_id,
                phase="wait_have",
                bytes_in=0,
                bytes_out=0,
                packets=0,
                error="",
            )
        except Exception as exc:
            self._fail_offline_round(peer_id, str(exc), ctx=ctx, retry=True)

    def _fail_offline_round(
        self,
        peer_id: str,
        error: str,
        notify: bool = False,
        ctx: Optional[dict] = None,
        retry: bool = False,
    ) -> None:
        if ctx is not None and self._offline_out_rounds.get(peer_id) is not ctx:
            # 旧任务失败不能影响已经重新开始的回合
            return
        current = ctx or self._offline_out_rounds.get(peer_id)
        self._offline_out_rounds.pop(peer_id, None)
        if current is not None:
            self._drop_offline_parts(peer_id, str(current.get("round") or ""))
        self.store.update_offline_sync_state(
            peer_id, phase="error", last_error=error[:300]
        )
        self.emit(
            "offline_sync",
            node_id=peer_id,
            phase="error",
            bytes_in=0,
            bytes_out=0,
            packets=0,
            error=error[:300],
            notify=notify,
        )
        self._emit_offline_progress()
        if retry:
            self._schedule_offline_retry(peer_id)

    def _finish_offline_round(self, peer_id: str, ok: bool) -> None:
        ctx = self._offline_out_rounds.pop(peer_id, None)
        if ctx is None:
            return
        if ok:
            self._clear_offline_retry(peer_id)
        self._drop_offline_parts(peer_id, str(ctx.get("round") or ""))
        state = self.store.get_offline_sync_state(peer_id) or {}
        self.store.update_offline_sync_state(
            peer_id,
            phase="done" if ok else "error",
            last_ok_ms=now_ms() if ok else int(state.get("last_ok_ms") or 0),
            last_error="" if ok else (state.get("last_error") or "同步失败"),
        )
        if ctx.get("restored_messages") or ctx.get("restored_files"):
            self.emit(
                "offline_restored",
                node_id=peer_id,
                messages=int(ctx.get("restored_messages") or 0),
                file_indexes=int(ctx.get("restored_files") or 0),
            )
        self.emit(
            "offline_sync",
            node_id=peer_id,
            phase="done" if ok else "error",
            bytes_in=int(state.get("bytes_in") or 0),
            bytes_out=int(state.get("bytes_out") or 0),
            packets=int(ctx.get("restored_messages") or 0)
            + int(ctx.get("restored_files") or 0),
            error="" if ok else (state.get("last_error") or ""),
        )
        self._emit_offline_progress()

    async def _send_offline_file(
        self,
        peer_id: str,
        op: str,
        round_id: str,
        obj: dict,
        page: int = 1,
        pages: int = 1,
    ) -> None:
        identity = self._offline_identity(peer_id)
        if identity is None:
            raise DchatError("联系人身份缺失")
        data = encode_offline_sync_file(obj)
        digest = hashlib.sha256(data).hexdigest()
        total = max(
            1,
            (len(data) + OFFLINE_SYNC_CHUNK_BYTES - 1) // OFFLINE_SYNC_CHUNK_BYTES,
        )
        if total > 4096:
            raise DchatError("同步文件分片过多")
        for index in range(total):
            chunk = data[
                index * OFFLINE_SYNC_CHUNK_BYTES : (index + 1) * OFFLINE_SYNC_CHUNK_BYTES
            ]
            meta = {
                "v": OFFLINE_PROTOCOL_VERSION,
                "op": op,
                "round": round_id,
                "page": int(page),
                "pages": int(pages),
                "chunk": index,
                "total": total,
                "file_hash": digest,
                "file_size": len(data),
            }
            envelope = await build_envelope_async(
                self.identity_file,
                self.node_id,
                peer_id,
                identity["dh_pub"],
                CONTENT_OFFLINE_SYNC,
                chunk,
                meta,
            )
            if not await self._route_own_envelope(envelope, peer_id):
                raise DchatError("没有可用连接，离线同步中断")
            await asyncio.sleep(0)
        self._sync_state_add(peer_id, bytes_out=len(data), packets_out=1)
        self.emit(
            "offline_sync",
            node_id=peer_id,
            phase=f"{op}_sent",
            bytes_in=0,
            bytes_out=len(data),
            packets=1,
            error="",
        )

    async def _handle_offline_sync_chunk(self, result: dict) -> None:
        peer_id = result["from_id"]
        if not self._offline_capable_contact(peer_id):
            return
        meta = result.get("meta")
        if not isinstance(meta, dict):
            raise ProtocolError("同步消息缺少元数据")
        if len(canonical(meta)) > OFFLINE_SYNC_MAX_META_BYTES:
            raise ProtocolError("同步消息元数据过大")
        op = meta.get("op")
        round_id = meta.get("round")
        if op not in ("offer", "have", "want", "bundle", "done", "error"):
            raise ProtocolError("同步操作类型无效")
        if not isinstance(round_id, str) or not round_id or len(round_id) > 64:
            raise ProtocolError("同步回合 ID 无效")
        try:
            page = int(meta.get("page") or 0)
            pages = int(meta.get("pages") or 0)
            chunk_index = int(meta.get("chunk") or 0)
            total = int(meta.get("total") or 0)
            file_size = int(meta.get("file_size") or 0)
        except (TypeError, ValueError) as exc:
            raise ProtocolError("同步分片元数据无效") from exc
        if not (1 <= page <= pages <= 1000):
            raise ProtocolError("同步页码无效")
        if not (0 <= chunk_index < total <= 4096):
            raise ProtocolError("同步分片序号无效")
        if op in ("offer", "done", "error"):
            op_limit = 64 * 1024
        elif op in ("have", "want"):
            op_limit = 8 * 1024 * 1024
        else:
            op_limit = 16 * 1024 * 1024
        if file_size <= 0 or file_size > op_limit:
            raise ProtocolError("同步文件大小无效")
        file_hash = meta.get("file_hash")
        if not isinstance(file_hash, str) or len(file_hash) != 64:
            raise ProtocolError("同步文件哈希无效")
        payload = result.get("payload")
        if not isinstance(payload, (bytes, bytearray)) or not payload:
            raise ProtocolError("同步分片内容为空")
        if len(payload) > OFFLINE_SYNC_CHUNK_BYTES:
            raise ProtocolError("同步分片过大")
        expected_total = max(
            1,
            (file_size + OFFLINE_SYNC_CHUNK_BYTES - 1) // OFFLINE_SYNC_CHUNK_BYTES,
        )
        if total != expected_total:
            raise ProtocolError("同步分片数量与文件大小不一致")
        # 入站分片必须属于一个真实的回合：HAVE/BUNDLE/DONE/ERROR 对应我方
        # 主动拉取，WANT 对应对方对我方 OFFER 的请求；否则直接丢弃，
        # 避免陌生人或已结束的回合通过分片缓存消耗内存。
        if op in ("have", "bundle", "done", "error"):
            ctx = self._offline_out_rounds.get(peer_id)
            if ctx is None or ctx.get("round") != round_id:
                return
            if op == "bundle" and not ctx.get("want_sent"):
                return
        elif op == "want":
            limits = self._offline_in_limits.get(peer_id)
            if not limits or limits.get("round") != round_id:
                return
        self._sync_state_add(peer_id, bytes_in=len(payload), packets_in=1)
        key = (peer_id, round_id, str(op), file_hash)
        assembly = self._offline_parts.get(key)
        if assembly is None:
            peer_parts = sum(
                1 for item in self._offline_parts if item[0] == peer_id
            )
            if (
                len(self._offline_parts) >= OFFLINE_SYNC_MAX_ASSEMBLIES
                or peer_parts >= OFFLINE_SYNC_MAX_ASSEMBLIES_PER_PEER
            ):
                raise ProtocolError("同时接收的同步文件过多")
            if self._offline_parts_bytes + file_size > OFFLINE_SYNC_MAX_ASSEMBLY_BYTES:
                raise ProtocolError("同步分片缓存超过上限")
            now_mono = time.monotonic()
            assembly = {
                "parts": {},
                "total": total,
                "size": file_size,
                "received": 0,
                "page": page,
                "pages": pages,
                "op": op,
                "round": round_id,
                "created": now_mono,
                "updated": now_mono,
            }
            self._offline_parts[key] = assembly
            self._offline_parts_bytes += file_size
        else:
            if (
                assembly["total"] != total
                or assembly["size"] != file_size
                or assembly["page"] != page
                or assembly["pages"] != pages
            ):
                self._drop_offline_part(key)
                raise ProtocolError("同步分片元数据不一致")
            if (
                time.monotonic() - float(assembly.get("created") or 0)
                > OFFLINE_SYNC_PART_MAX_AGE_SECONDS
            ):
                self._drop_offline_part(key)
                raise ProtocolError("同步分片已过期")
            assembly["updated"] = time.monotonic()
        if chunk_index not in assembly["parts"]:
            assembly["received"] = int(assembly.get("received") or 0) + len(payload)
            if assembly["received"] > file_size:
                self._drop_offline_part(key)
                raise ProtocolError("同步分片总大小超过文件大小")
        assembly["parts"][chunk_index] = bytes(payload)
        if op == "bundle":
            ctx = self._offline_out_rounds.get(peer_id)
            if ctx is not None and ctx.get("round") == round_id:
                ctx["phase"] = "bundle"
                ctx["updated"] = time.monotonic()
                ctx["bundle_pages_total"] = max(
                    int(ctx.get("bundle_pages_total") or 0), pages
                )
                if page not in (ctx.get("bundle_pages") or set()):
                    ctx["bundle_chunk_page"] = page
                    ctx["bundle_chunk_total"] = total
                    ctx["bundle_chunk_done"] = len(assembly["parts"])
                self._emit_offline_progress()
        if len(assembly["parts"]) < total:
            return
        data = b"".join(assembly["parts"][index] for index in range(total))
        self._drop_offline_part(key)
        if len(data) != file_size or hashlib.sha256(data).hexdigest() != file_hash:
            raise ProtocolError("同步文件校验失败")
        if op in ("offer", "done", "error"):
            max_plain = 64 * 1024
        elif op in ("have", "want"):
            max_plain = 8 * 1024 * 1024
        else:
            max_plain = 16 * 1024 * 1024
        obj = decode_offline_sync_file(data, max_plain)
        await self._handle_offline_sync_object(
            peer_id, op, round_id, page, pages, obj, file_size
        )

    async def _handle_offline_sync_object(
        self,
        peer_id: str,
        op: str,
        round_id: str,
        page: int,
        pages: int,
        obj: dict,
        file_size: int,
    ) -> None:
        if op == "offer":
            now_mono = time.monotonic()
            if self._offline_in_offer_round.get(peer_id) == round_id:
                # 同一回合的重复 OFFER（重传/多路径），避免重复回 HAVE
                return
            active = (
                peer_id in self._offline_in_have_tasks
                or peer_id in self._offline_in_bundle_tasks
                or bool(self._offline_in_bundle_queue.get(peer_id))
            )
            offer_interval = (
                OFFLINE_SYNC_IN_OFFER_INTERVAL_SECONDS
                if active
                else OFFLINE_SYNC_IN_OFFER_COOLDOWN_SECONDS
            )
            if (
                now_mono - self._offline_in_offer_at.get(peer_id, 0.0)
                < offer_interval
            ):
                return
            self._offline_in_offer_round[peer_id] = round_id
            self._offline_in_offer_at[peer_id] = now_mono
            settings = self.offline_settings()
            retention_ms = settings["retention_hours"] * 60 * 60 * 1000
            try:
                since_ms = int(obj.get("since_ms") or 0)
            except (TypeError, ValueError):
                since_ms = now_ms() - retention_ms
            since_ms = max(now_ms() - retention_ms, min(now_ms(), since_ms))
            try:
                max_items = int(obj.get("max_items") or 0)
            except (TypeError, ValueError):
                max_items = OFFLINE_SYNC_HAVE_PAGE_ITEMS
            try:
                max_bytes = int(obj.get("round_max_bytes") or 0)
            except (TypeError, ValueError):
                max_bytes = settings["round_max_mb"] * 1024 * 1024
            max_items = max(
                1,
                min(
                    OFFLINE_SYNC_MAX_HAVE_ITEMS,
                    max_items or OFFLINE_SYNC_HAVE_PAGE_ITEMS,
                ),
            )
            # 服务端也必须遵守本机的单轮上限，不能只按请求方的预算上传
            local_bytes = settings["round_max_mb"] * 1024 * 1024
            max_bytes = max(
                1,
                min(
                    64 * 1024 * 1024,
                    max_bytes or local_bytes,
                    local_bytes,
                ),
            )
            # 新 OFFER 意味着旧回合作废：取消旧 HAVE/BUNDLE 任务与队列
            self._cancel_offline_inbound(peer_id)
            self._offline_in_limits[peer_id] = {
                "round": round_id,
                "max_items": max_items,
                "max_bytes": max_bytes,
                "items": 0,
                "bytes": 0,
            }
            task = self._spawn(self._run_offline_have(peer_id, round_id, since_ms))
            self._offline_in_have_tasks[peer_id] = task

            def _have_done(_task: asyncio.Task, _peer: str = peer_id) -> None:
                if self._offline_in_have_tasks.get(_peer) is _task:
                    self._offline_in_have_tasks.pop(_peer, None)

            task.add_done_callback(_have_done)
            return
        if op == "want":
            limits = self._offline_in_limits.get(peer_id)
            if not limits or limits.get("round") != round_id:
                return
            items = obj.get("items")
            if not isinstance(items, list) or len(items) > OFFLINE_SYNC_HAVE_PAGE_ITEMS:
                raise ProtocolError("同步 WANT 列表无效")
            hashes: list[str] = []
            for item in items:
                if isinstance(item, str) and len(item) <= 80 and item not in hashes:
                    hashes.append(item)
            queue = self._offline_in_bundle_queue.setdefault(peer_id, [])
            if len(queue) >= OFFLINE_SYNC_MAX_WANT_PAGES:
                return
            queued = sum(len(entry[1]) for entry in queue)
            if queued + len(hashes) > OFFLINE_SYNC_MAX_QUEUED_WANT_HASHES:
                return
            queue.append((round_id, hashes, page, pages))
            self._start_offline_bundle_task(peer_id)
            return
        if op == "have":
            ctx = self._offline_out_rounds.get(peer_id)
            if ctx is None or ctx["round"] != round_id:
                return
            if pages > OFFLINE_SYNC_MAX_HAVE_PAGES:
                return
            ctx["updated"] = time.monotonic()
            ctx["phase"] = "have"
            ctx["have_pages_total"] = pages
            ctx["have_pages"].add(page)
            items = obj.get("items")
            seen = ctx.setdefault("have_hashes", set())
            have_bytes = int(ctx.get("have_bytes") or 0)
            if isinstance(items, list):
                for item in items[: OFFLINE_SYNC_HAVE_PAGE_ITEMS]:
                    if len(ctx["have_items"]) >= OFFLINE_SYNC_MAX_HAVE_ITEMS:
                        break
                    if not isinstance(item, dict):
                        continue
                    packet_hash = item.get("h")
                    msg_id = item.get("m")
                    from_id = item.get("f")
                    to_id = item.get("t")
                    ts_ms = item.get("ts")
                    kind_text = item.get("k")
                    size = item.get("sz")
                    if (
                        not isinstance(packet_hash, str)
                        or not (1 <= len(packet_hash) <= 80)
                        or not isinstance(msg_id, str)
                        or not (1 <= len(msg_id) <= 64)
                        or not isinstance(from_id, str)
                        or not (1 <= len(from_id) <= 64)
                        or not isinstance(to_id, str)
                        or not (1 <= len(to_id) <= 64)
                        or not isinstance(ts_ms, int)
                        or not isinstance(size, int)
                        or size < 0
                        or size > MAX_ENVELOPE_BYTES
                        or (
                            kind_text is not None
                            and (
                                not isinstance(kind_text, str)
                                or len(kind_text) > 32
                            )
                        )
                    ):
                        continue
                    if packet_hash in seen:
                        continue
                    # 限制清单字段的总字节数，避免超大 msg_id/from/to 占满内存
                    item_bytes = (
                        len(packet_hash)
                        + len(msg_id)
                        + len(from_id)
                        + len(to_id)
                        + (len(kind_text) if isinstance(kind_text, str) else 0)
                        + 32
                    )
                    if have_bytes + item_bytes > OFFLINE_SYNC_MAX_HAVE_BYTES:
                        ctx["have_truncated"] = True
                        break
                    seen.add(packet_hash)
                    have_bytes += item_bytes
                    ctx["have_items"].append(
                        {
                            "h": packet_hash,
                            "m": msg_id,
                            "f": from_id,
                            "t": to_id,
                            "ts": ts_ms,
                            "k": kind_text or "",
                            "sz": size,
                        }
                    )
            ctx["have_bytes"] = have_bytes
            self._emit_offline_progress()
            if ctx["want_sent"] or len(ctx["have_pages"]) < pages:
                return
            ctx["want_sent"] = True
            local = self.store.list_offline_logical_for_peer(
                self.node_id, int(ctx["since_ms"])
            )
            # 本地 messages 里已有的消息不再重复下载（清空归档后不会又拉回来）
            known_messages = self.store.list_message_logical_for_peer(
                self.node_id, peer_id, int(ctx["since_ms"])
            )
            tombstones = self.store.list_offline_tombstones()
            settings = self.offline_settings()
            budget = settings["round_max_mb"] * 1024 * 1024
            try:
                peer_max = int(obj.get("max_bytes") or 0)
            except (TypeError, ValueError):
                peer_max = 0
            if 0 < peer_max <= 64 * 1024 * 1024:
                # 服务端也会执行本机的单轮上限，这里按对方能提供的量请求，
                # 避免请求量超过对方预算导致本回合必然缺包。
                ctx["peer_round_max"] = peer_max
                budget = min(budget, peer_max)
            used = 0
            missing: list[str] = []
            missing_set: set[str] = set()
            for item in ctx["have_items"]:
                packet_hash = item["h"]
                msg_id = item["m"]
                from_id = item["f"]
                to_id = item["t"]
                size = item["sz"]
                if self.node_id not in (from_id, to_id):
                    # HAVE 只应包含本机参与的数据包；第三方密文也必须本机是收发方
                    continue
                if (from_id, msg_id) in local or (from_id, msg_id) in known_messages:
                    continue
                tomb_peer = (
                    from_id if to_id == self.node_id
                    else (to_id if from_id == self.node_id else "")
                )
                if tomb_peer and (msg_id, tomb_peer) in tombstones:
                    continue
                if packet_hash in missing_set:
                    continue
                # 与服务端打包后的 item 大小对齐，避免边界处静默少发
                cost = size + len(packet_hash) + 32
                if missing and used + cost > budget:
                    ctx["have_truncated"] = True
                    break
                missing.append(packet_hash)
                missing_set.add(packet_hash)
                used += cost
            if not missing:
                self.store.update_offline_sync_state(peer_id, phase="done")
                self._finish_offline_round(peer_id, True)
                return
            self._spawn(self._run_offline_want(peer_id, ctx, missing))
            self.store.update_offline_sync_state(peer_id, phase="wait_bundle")
            return
        if op == "bundle":
            ctx = self._offline_out_rounds.get(peer_id)
            if ctx is None or ctx["round"] != round_id:
                return
            if not ctx.get("want_sent"):
                return
            wanted = ctx.setdefault("want_hashes", set())
            ctx["updated"] = time.monotonic()
            ctx["phase"] = "bundle"
            items = obj.get("items")
            if isinstance(items, list):
                for item in items[:OFFLINE_SYNC_BUNDLE_PAGE_PACKETS]:
                    if not isinstance(item, dict):
                        continue
                    packet_hash = item.get("h")
                    data = item.get("envelope")
                    if (
                        not isinstance(packet_hash, str)
                        or packet_hash not in wanted
                        or not isinstance(data, dict)
                    ):
                        # 只接受自己 WANT 过的包，避免对端塞入未请求的伪造数据
                        continue
                    wanted.discard(packet_hash)
                    try:
                        kind = self._receive_offline_packet(peer_id, packet_hash, data)
                    except Exception:
                        ctx["restore_errors"] = int(ctx.get("restore_errors") or 0) + 1
                        log.warning("离线包恢复失败：%s", short_node(peer_id))
                        continue
                    if kind == "message":
                        ctx["restored_messages"] = int(ctx.get("restored_messages", 0)) + 1
                    elif kind == "file":
                        ctx["restored_files"] = int(ctx.get("restored_files", 0)) + 1
            ctx["bundle_pages_total"] = max(
                int(ctx.get("bundle_pages_total") or 0), pages
            )
            ctx["bundle_pages"].add(page)
            ctx["bundle_chunk_page"] = 0
            ctx["bundle_chunk_done"] = 0
            ctx["bundle_chunk_total"] = 0
            ctx["updated"] = time.monotonic()
            self._emit_offline_progress()
            if not wanted:
                self._complete_offline_round(peer_id, ctx, round_id)
            return
        if op == "done":
            ctx = self._offline_out_rounds.get(peer_id)
            if ctx is None or ctx["round"] != round_id:
                return
            wpage = obj.get("wpage")
            if isinstance(wpage, int) and 1 <= wpage <= 1000:
                done_pages = ctx.setdefault("want_done_pages", set())
                done_pages.add(wpage)
                total_pages = int(ctx.get("want_pages_total") or 0)
                if total_pages > 0 and len(done_pages) >= total_pages:
                    missing_hashes = ctx.get("want_hashes") or set()
                    if missing_hashes:
                        # 对端确认所有页已处理，但仍有请求包没收到：不能静默算成功
                        self._fail_offline_round(
                            peer_id,
                            f"本轮仍有 {len(missing_hashes)} 个数据包未恢复，请稍后重试",
                            notify=True,
                            ctx=ctx,
                            retry=True,
                        )
                    else:
                        self._complete_offline_round(peer_id, ctx, round_id)
                return
            # 兼容旧对端：只有请求集合确实为空才结束，不能因 received=0 提前结束
            if not (ctx.get("want_hashes") or set()):
                self._complete_offline_round(peer_id, ctx, round_id)
            return
        if op == "error":
            ctx = self._offline_out_rounds.get(peer_id)
            if ctx is None or ctx["round"] != round_id:
                return
            self._fail_offline_round(
                peer_id,
                str(obj.get("message") or "对方同步失败"),
                ctx=ctx,
            )

    def _complete_offline_round(
        self, peer_id: str, ctx: dict, round_id: str
    ) -> None:
        """请求集合已收齐或对端确认所有 WANT 页已处理，结束回合。"""
        if int(ctx.get("restore_errors") or 0) > 0:
            self._fail_offline_round(
                peer_id,
                "部分数据包校验失败，请稍后重试",
                notify=True,
                ctx=ctx,
                retry=True,
            )
            return
        truncated = bool(ctx.get("have_truncated"))
        self._spawn(
            self._send_offline_done(
                peer_id,
                round_id,
                int(ctx.get("restored_messages") or 0),
                int(ctx.get("restored_files") or 0),
            )
        )
        self._finish_offline_round(peer_id, True)
        if truncated:
            # 单轮预算/清单上限截断：本轮算成功，但稍后继续拉取剩余数据
            self._schedule_offline_retry(peer_id)

    async def _send_offline_done(
        self, peer_id: str, round_id: str, messages: int, files: int
    ) -> None:
        try:
            await self._send_offline_file(
                peer_id,
                "done",
                round_id,
                {
                    "v": OFFLINE_PROTOCOL_VERSION,
                    "op": "done",
                    "round": round_id,
                    "received": messages + files,
                    "stored": messages + files,
                },
            )
        except Exception:
            log.debug("发送同步 DONE 失败：%s", short_node(peer_id))

    async def _run_offline_have(
        self, peer_id: str, round_id: str, since_ms: int
    ) -> None:
        try:
            total = self.store.count_offline_manifest_for_peer(peer_id, since_ms)
            limits = self._offline_in_limits.get(peer_id) or {}
            if limits.get("round") == round_id:
                total = min(total, int(limits.get("max_items") or total))
            items_per_page = OFFLINE_SYNC_HAVE_PAGE_ITEMS
            pages = max(1, (total + items_per_page - 1) // items_per_page)
            pages = min(pages, OFFLINE_SYNC_MAX_HAVE_PAGES)
            for page in range(1, pages + 1):
                rows = self.store.list_offline_manifest_for_peer(
                    peer_id,
                    since_ms,
                    items_per_page,
                    (page - 1) * items_per_page,
                )
                items = [
                    {
                        "h": row["packet_hash"],
                        "m": row["msg_id"],
                        "f": row["from_id"],
                        "t": row["to_id"],
                        "ts": int(row["ts_ms"]),
                        "k": row["kind"],
                        "sz": int(row["size"]),
                    }
                    for row in rows
                ]
                await self._send_offline_file(
                    peer_id,
                    "have",
                    round_id,
                    {
                        "v": OFFLINE_PROTOCOL_VERSION,
                        "op": "have",
                        "round": round_id,
                        "page": page,
                        "pages": pages,
                        "total": total,
                        "max_bytes": int(limits.get("max_bytes") or 0),
                        "items": items,
                    },
                    page,
                    pages,
                )
            self._sync_state_add(peer_id, packets_out=total)
        except Exception as exc:
            log.info("响应离线数据列表失败：%s", exc)

    async def _run_offline_want(
        self, peer_id: str, ctx: dict, missing: list[str]
    ) -> None:
        try:
            per_page = 500
            pages = max(1, (len(missing) + per_page - 1) // per_page)
            ctx.setdefault("want_hashes", set()).update(missing)
            ctx["phase"] = "want"
            ctx["want_pages_total"] = pages
            ctx["want_pages_done"] = 0
            self._emit_offline_progress()
            for page in range(1, pages + 1):
                if self._offline_out_rounds.get(peer_id) is not ctx:
                    return
                chunk = missing[(page - 1) * per_page : page * per_page]
                await self._send_offline_file(
                    peer_id,
                    "want",
                    ctx["round"],
                    {
                        "v": OFFLINE_PROTOCOL_VERSION,
                        "op": "want",
                        "round": ctx["round"],
                        "page": page,
                        "pages": pages,
                        "items": chunk,
                    },
                    page,
                    pages,
                )
                ctx["want_pages_done"] = page
                self._emit_offline_progress()
        except Exception as exc:
            self._fail_offline_round(peer_id, str(exc), ctx=ctx, retry=True)
            return
        if self._offline_out_rounds.get(peer_id) is not ctx:
            return
        ctx["phase"] = "bundle"
        ctx["updated"] = time.monotonic()
        self._emit_offline_progress()
        self.emit(
            "offline_sync",
            node_id=peer_id,
            phase="want_sent",
            bytes_in=0,
            bytes_out=0,
            packets=len(missing),
            error="",
        )

    def _on_offline_bundle_done(
        self, peer_id: str, task: asyncio.Task
    ) -> None:
        if self._offline_in_bundle_tasks.get(peer_id) is task:
            self._offline_in_bundle_tasks.pop(peer_id, None)
            self._start_offline_bundle_task(peer_id)

    def _start_offline_bundle_task(self, peer_id: str) -> None:
        """按顺序处理该联系人的 WANT 页；任务运行期间新页进入队列而不是丢弃。"""
        current = self._offline_in_bundle_tasks.get(peer_id)
        if current is not None and not current.done():
            return
        queue = self._offline_in_bundle_queue.get(peer_id)
        while queue:
            round_id, hashes, wpage, wpages = queue.pop(0)
            limits = self._offline_in_limits.get(peer_id)
            if not limits or limits.get("round") != round_id:
                continue
            task = self._spawn(
                self._run_offline_bundle(
                    peer_id, round_id, hashes, wpage, wpages
                )
            )
            self._offline_in_bundle_tasks[peer_id] = task
            task.add_done_callback(
                lambda _task, _peer=peer_id: self._on_offline_bundle_done(
                    _peer, _task
                )
            )
            return
        self._offline_in_bundle_queue.pop(peer_id, None)

    async def _run_offline_bundle(
        self,
        peer_id: str,
        round_id: str,
        hashes: list[str],
        want_page: int = 1,
        want_pages: int = 1,
    ) -> None:
        try:
            limits = self._offline_in_limits.get(peer_id)
            if limits and limits.get("round") != round_id:
                limits = None
            items: list[dict] = []
            for packet_hash in hashes:
                row = self.store.get_offline_packet(packet_hash)
                if row is None:
                    continue
                if peer_id not in (row["from_id"], row["to_id"]):
                    continue
                item = {"h": packet_hash, "envelope": row["data"]}
                item_size = len(canonical(item))
                if limits is not None:
                    if int(limits.get("items") or 0) >= int(limits.get("max_items") or 0):
                        break
                    if (
                        int(limits.get("bytes") or 0) + item_size
                        > int(limits.get("max_bytes") or 0)
                    ):
                        break
                    limits["items"] = int(limits.get("items") or 0) + 1
                    limits["bytes"] = int(limits.get("bytes") or 0) + item_size
                items.append(item)
            pages_items: list[list[dict]] = []
            current: list[dict] = []
            current_bytes = 0
            for item in items:
                item_size = len(canonical(item))
                if current and (
                    len(current) >= OFFLINE_SYNC_BUNDLE_PAGE_PACKETS
                    or current_bytes + item_size > OFFLINE_SYNC_BUNDLE_PAGE_BYTES
                ):
                    pages_items.append(current)
                    current = []
                    current_bytes = 0
                current.append(item)
                current_bytes += item_size
            if current or not pages_items:
                pages_items.append(current)
            pages = len(pages_items)
            for page, page_items in enumerate(pages_items, start=1):
                await self._send_offline_file(
                    peer_id,
                    "bundle",
                    round_id,
                    {
                        "v": OFFLINE_PROTOCOL_VERSION,
                        "op": "bundle",
                        "round": round_id,
                        "page": page,
                        "pages": pages,
                        "wpage": int(want_page),
                        "wpages": int(want_pages),
                        "items": page_items,
                    },
                    page,
                    pages,
                )
            await self._send_offline_file(
                peer_id,
                "done",
                round_id,
                {
                    "v": OFFLINE_PROTOCOL_VERSION,
                    "op": "done",
                    "round": round_id,
                    "wpage": int(want_page),
                    "wpages": int(want_pages),
                    "received": len(items),
                    "stored": len(items),
                    "reason": "served",
                },
            )
        except Exception as exc:
            log.info("发送离线数据包失败：%s", exc)

    def _decrypt_offline_dm(
        self, envelope: dict, from_id: str, to_id: str
    ) -> Optional[bytes]:
        try:
            if to_id == self.node_id:
                peer_dh_pub = envelope["from"]["dh_pub"]
            elif from_id == self.node_id:
                identity = self._offline_identity(to_id)
                if identity is None:
                    return None
                peer_dh_pub = identity["dh_pub"]
            else:
                return None
            key = derive_message_key(
                self.identity_file["dh_priv"], peer_dh_pub, from_id, to_id
            )
            nonce = b64d(envelope["nonce"])
            ciphertext = b64d(envelope["ciphertext"])
            return AESGCM(key).decrypt(
                nonce, ciphertext, envelope_aad(envelope, from_id)
            )
        except Exception:
            return None

    def _receive_offline_packet(
        self, peer_id: str, packet_hash: str, data: dict
    ) -> Optional[str]:
        if data.get("kind") == "file_index":
            return self._import_offline_file_index(peer_id, packet_hash, data)
        envelope = data
        info = verify_envelope_public(envelope, ts_window_ms=None)
        if envelope_hash(envelope) != packet_hash:
            raise ProtocolError("离线包哈希不匹配")
        if (
            info["from_id"] != self.node_id
            and info["to"] != self.node_id
            and not self._offline_qualifies(info["from_id"], info["to"])
        ):
            raise ProtocolError("离线包与本机无关")
        ts_ms = int(envelope.get("ts_ms") or 0)
        if ts_ms > now_ms() + TS_WINDOW_MS:
            raise ProtocolError("离线包时间戳在未来")
        settings = self.offline_settings()
        max_age = settings["retention_hours"] * 60 * 60 * 1000 + 60 * 60 * 1000
        if ts_ms < now_ms() - max_age:
            raise ProtocolError("离线包已超过保留窗口")
        msg_id = str(envelope.get("msg_id") or "")
        from_id = info["from_id"]
        to_id = info["to"]
        content_type = str(envelope.get("content_type") or "")
        if from_id == self.node_id:
            direction = "out"
            direction_peer = to_id
        elif to_id == self.node_id:
            direction = "in"
            direction_peer = from_id
        else:
            direction = "opaque"
            direction_peer = ""
        # 双向联系人规则同样适用于恢复路径：本机参与的消息，另一方必须是联系人
        if direction == "in" and not self._offline_contact(from_id):
            return None
        if direction == "out" and not self._offline_contact(to_id):
            return None
        kind = "opaque"
        if direction in ("in", "out"):
            if self.store.is_offline_tombstoned(msg_id, direction_peer):
                return None
            plaintext = self._decrypt_offline_dm(envelope, from_id, to_id)
            if plaintext is not None and content_type == CONTENT_TEXT:
                if self._import_offline_text(
                    msg_id, direction_peer, direction, ts_ms, plaintext, envelope
                ):
                    kind = "message"
        try:
            archived = self.store.archive_offline_packet(
                packet_hash,
                msg_id,
                from_id,
                to_id,
                ts_ms,
                content_type,
                kind,
                len(canonical(envelope)),
                "in" if direction == "in" else ("out" if direction == "out" else "relay_opaque"),
                json.dumps(envelope, ensure_ascii=False),
                recovered=True,
            )
            if archived:
                self._note_offline_archive()
        except Exception:
            log.debug("恢复包归档失败：%s", packet_hash)
        return kind

    def _import_offline_text(
        self,
        msg_id: str,
        peer_id: str,
        direction: str,
        ts_ms: int,
        payload: bytes,
        envelope: dict,
    ) -> bool:
        if len(payload) > MAX_TEXT_BYTES:
            return False
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError:
            return False
        text, _avatar = split_avatar_prefix(text)
        text = normalize_emoji_text(text, strict=False)
        if not text:
            return False
        if parse_file_tag(text) is not None:
            return False
        if direction == "in":
            if self.store.is_seen(msg_id, peer_id):
                return False
            stored = self.store.save_message(
                msg_id,
                peer_id,
                "in",
                ts_ms,
                CONTENT_TEXT,
                text,
                "received",
                recv_ms=now_ms(),
                raw=json.dumps(envelope, ensure_ascii=False),
                recovered=True,
            )
            if stored:
                self.store.mark_seen(msg_id, peer_id)
            return stored
        return self.store.save_message(
            msg_id,
            peer_id,
            "out",
            ts_ms,
            CONTENT_TEXT,
            text,
            "delivered",
            raw=json.dumps(envelope, ensure_ascii=False),
            recovered=True,
        )

    def _import_offline_file_index(
        self, peer_id: str, packet_hash: str, data: dict
    ) -> Optional[str]:
        file_id = data.get("file_id")
        msg_id = data.get("msg_id")
        name = data.get("name")
        size = data.get("size")
        chunks_total = data.get("chunks_total")
        ts_ms = data.get("ts_ms")
        from_id = data.get("from")
        to_id = data.get("to")
        if (
            not isinstance(file_id, str)
            or re.fullmatch(r"[0-9a-f]{64}", file_id) is None
            or not isinstance(msg_id, str)
            or not (1 <= len(msg_id) <= 64)
            or not isinstance(name, str)
            or not isinstance(size, int)
            or not (0 < size <= MAX_FILE_BYTES)
            or not isinstance(chunks_total, int)
            or not (1 <= chunks_total <= MAX_FILE_CHUNKS)
            or not isinstance(ts_ms, int)
            or not isinstance(from_id, str)
            or not isinstance(to_id, str)
        ):
            raise ProtocolError("文件索引字段无效")
        if peer_id not in (from_id, to_id):
            # 第三方密文的提供方可以不是收发双方；但文件索引只恢复本机参与的文件
            raise ProtocolError("文件索引提供方不是收发方")
        if from_id == self.node_id:
            direction = "out"
            other_id = to_id
        elif to_id == self.node_id:
            direction = "in"
            other_id = from_id
        else:
            raise ProtocolError("文件索引与本机无关")
        if direction == "in":
            if not self._offline_contact(from_id):
                return None
        elif not self._offline_contact(to_id):
            return None
        settings = self.offline_settings()
        max_age = settings["retention_hours"] * 60 * 60 * 1000 + 60 * 60 * 1000
        now = now_ms()
        if ts_ms > now + TS_WINDOW_MS or ts_ms < now - max_age:
            raise ProtocolError("文件索引时间戳无效")
        if self.store.is_offline_tombstoned(msg_id, other_id):
            return None
        # 文件索引本身没有签名，必须用首片文件消息的签名信封作为证明，
        # 并核对索引字段与信封内 [files=...] 的内容完全一致。
        proof = data.get("proof")
        if not isinstance(proof, dict):
            # 旧版本生成的索引没有证明：跳过而不是导入不可验证的数据
            return None
        try:
            info = verify_envelope_public(proof, ts_window_ms=None)
        except ProtocolError as exc:
            raise ProtocolError("文件索引签名无效") from exc
        if (
            info["from_id"] != from_id
            or info["to"] != to_id
            or str(proof.get("msg_id") or "") != msg_id
            or int(proof.get("ts_ms") or 0) != ts_ms
            or proof.get("content_type") != CONTENT_TEXT
        ):
            raise ProtocolError("文件索引与签名内容不一致")
        plaintext = self._decrypt_offline_dm(proof, from_id, to_id)
        if plaintext is None:
            raise ProtocolError("文件索引证明无法解密")
        try:
            text = plaintext.decode("utf-8")
            chunk = parse_file_tag(text)
        except (UnicodeDecodeError, ProtocolError) as exc:
            raise ProtocolError("文件索引证明内容无效") from exc
        if (
            chunk is None
            or chunk["index"] != 0
            or chunk["file_id"] != file_id
            or chunk["name"] != sanitize_filename(name)
            or chunk["size"] != size
            or chunk["total"] != chunks_total
        ):
            raise ProtocolError("文件索引与文件消息不一致")
        clean_name = sanitize_filename(name)
        body = f"[文件] {clean_name}"
        status = "received" if direction == "in" else "delivered"
        stored = self.store.save_message(
            msg_id,
            other_id,
            direction,
            ts_ms,
            CONTENT_TEXT,
            body,
            status,
            recv_ms=now_ms() if direction == "in" else None,
            recovered=True,
        )
        if not stored:
            return None
        self.store.save_file(
            file_id,
            other_id,
            direction,
            clean_name,
            size,
            file_id,
            "index_only",
            None,
            msg_id,
            ts_ms,
            chunks_total,
            0,
        )
        if self.store.get_file(
            file_id, other_id, direction, msg_id=msg_id
        ) is None:
            return None
        archived = self.store.archive_offline_packet(
            packet_hash,
            msg_id,
            from_id,
            to_id,
            ts_ms,
            CONTENT_TEXT,
            "file_index",
            len(canonical(data)),
            direction,
            json.dumps(data, ensure_ascii=False, sort_keys=True),
            recovered=True,
        )
        if archived:
            self._note_offline_archive()
        return "file"

    # -- 联系人活动时间 -------------------------------------------------

    def online_status(self, node_id: str) -> bool:
        last = self._activity.get(node_id, 0)
        return bool(last) and (now_ms() - last) <= PRESENCE_ACTIVE_WINDOW_MS

    def _note_contact_activity(self, node_id: str, heartbeat: bool = False) -> None:
        if not node_id or node_id == self.node_id:
            return
        if not self._offline_contact(node_id):
            return
        now = now_ms()
        if heartbeat:
            last_heartbeat = self._activity_heartbeat.get(node_id, 0)
            if (
                last_heartbeat
                and now - last_heartbeat < PRESENCE_MIN_ACCEPT_INTERVAL_MS
            ):
                return
            self._activity_heartbeat[node_id] = now
        previous = self._activity.get(node_id, 0)
        self._activity[node_id] = now
        self._activity_dirty.add(node_id)
        if heartbeat:
            with contextlib.suppress(Exception):
                self.store.touch_contact_activity(node_id, now, heartbeat=True)
            self._activity_dirty.discard(node_id)
        was_online = bool(previous) and (now - previous) <= PRESENCE_ACTIVE_WINDOW_MS
        if not was_online:
            self._presence_state[node_id] = True
            self.emit(
                "contact_presence",
                node_id=node_id,
                online=True,
                last_active_ms=now,
            )

    def _flush_contact_activity(self) -> None:
        if not self._activity_dirty:
            return
        dirty = list(self._activity_dirty)
        self._activity_dirty.clear()
        for node_id in dirty:
            ts = self._activity.get(node_id, 0)
            if ts:
                with contextlib.suppress(Exception):
                    self.store.touch_contact_activity(node_id, ts)

    def _presence_tick(self) -> None:
        self._flush_contact_activity()
        now = now_ms()
        contacts = self.store.list_contacts()
        for contact in contacts:
            node_id = contact["node_id"]
            last = self._activity.get(node_id, 0)
            online = bool(last) and (now - last) <= PRESENCE_ACTIVE_WINDOW_MS
            previous = self._presence_state.get(node_id)
            if previous is None:
                self._presence_state[node_id] = online
                continue
            if previous != online:
                self._presence_state[node_id] = online
                self.emit(
                    "contact_presence",
                    node_id=node_id,
                    online=online,
                    last_active_ms=last,
                )

    def remove_peer(self, node_id: str) -> dict:
        """从节点表删除一个非联系人节点；已连接时同时断开。"""
        node_id = (node_id or "").strip()
        if self.store.get_peer(node_id) is None:
            raise DchatError("节点不存在")
        if self.store.get_contact(node_id) is not None:
            raise DchatError("该节点是联系人，请先删除联系人")
        conns = [c for c in self._iter_connections() if c.node_id == node_id]
        for conn in conns:
            self._evict_neighbor(conn, 4004, "removed by user")
        self.store.delete_peer(node_id)
        # 短时间内忽略该节点的自动重连与邻居推荐，避免刚删就被加回来
        self._ignored_peers[node_id] = time.monotonic() + PEER_REMOVE_IGNORE_SECONDS
        self.emit("peers_changed")
        return {"node_id": node_id, "disconnected": bool(conns)}

    def _is_peer_ignored(self, node_id: str) -> bool:
        until = self._ignored_peers.get(node_id)
        if until is None:
            return False
        if until <= time.monotonic():
            self._ignored_peers.pop(node_id, None)
            return False
        return True

    def _remember_peer_identity(self, node_id: str, identity: dict) -> None:
        """仅刷新用户手动添加的联系人身份，不自动创建联系人。"""
        existing = self.store.get_contact(node_id)
        if existing is None:
            return
        old_identity = contact_identity(existing)
        if (
            old_identity is not None
            and old_identity.get("dh_pub") != identity.get("dh_pub")
        ):
            self.emit(
                "warning",
                message=f"{short_node(node_id)} 的加密公钥发生变化，已更新联系人身份",
            )
        self.store.upsert_contact(node_id, identity)

    def _fill_contact_identity_from_connection(self, node_id: str) -> bool:
        """已连接时用握手身份补全联系人；返回是否已拿到身份。"""
        conn = self.connections.get(node_id)
        if conn is None or conn.identity is None:
            return False
        self.store.upsert_contact(node_id, conn.identity)
        return True

    # -- 读取循环 -------------------------------------------------------

    async def _read_loop(self, conn: PeerConn) -> None:
        try:
            async for raw in conn.ws:
                if self._stopping or conn.closed:
                    break
                try:
                    await self._on_frame(conn, raw)
                except FakePacketError as exc:
                    # 伪造签名：只静默丢弃该设备后续数据，不累计 bad_count、不断开连接
                    log.info("来自 %s 的伪造数据包：%s", short_node(conn.node_id), exc)
                    self._mute_fake_sender(conn)
                except ProtocolError as exc:
                    log.debug("拒绝来自 %s 的帧：%s", conn.node_id, exc)
                    conn.note_bad_frame()
                    if self._allow_reject_log(conn):
                        self.emit(
                            "warning",
                            message=f"来自 {short_node(conn.node_id)} 的消息被拒绝：{exc}",
                        )
                    if conn.bad_count > BAD_FRAME_LIMIT:
                        log.info(
                            "来自 %s 的无效帧过多，断开连接", short_node(conn.node_id)
                        )
                        await conn.close(1008, "too many invalid frames")
                        break
                except Exception as exc:
                    log.debug("处理帧异常：%r", exc)
                    if self._allow_reject_log(conn):
                        self.emit(
                            "warning",
                            message=f"处理来自 {short_node(conn.node_id)} 的消息失败：{exc}",
                        )
        except ConnectionClosed:
            pass
        except Exception as exc:
            log.info("连接异常结束：%r", exc)
        finally:
            conn.closed = True
            node_id = conn.node_id
            had = self.connections.get(node_id) is conn or (
                conn in (self.extra_connections.get(node_id) or [])
            )
            remaining = self._remove_connection(conn)
            if had and not remaining:
                if conn.outbound and not self._stopping:
                    self._mark_peer_dropped(node_id)
                contact = self.store.get_contact(node_id)
                self.emit(
                    "peer_offline",
                    node_id=node_id,
                    alias=contact["alias"] if contact else None,
                )

    def _is_fake_muted(self, conn: PeerConn) -> bool:
        """该设备是否处于伪造数据包的静默期；到期自动解除并从表中移除。"""
        node_id = conn.node_id
        if not node_id:
            return False
        until = self._fake_muted_until.get(node_id)
        if until is None:
            return False
        if until <= time.monotonic():
            self._fake_muted_until.pop(node_id, None)
            return False
        return True

    def _mute_fake_sender(self, conn: PeerConn) -> None:
        """记录伪造数据包的发送设备：静默期内丢弃它发来的所有帧，但不关闭连接。

        按握手认证过的 conn.node_id 记录（伪造信封里的 from 不可信，且中继时
        转发者未必是签发者）；同一节点的多条连接一起生效，重连后仍在剩余
        时间内继续生效。
        """
        node_id = conn.node_id
        if not node_id:
            return
        mono = time.monotonic()
        self._fake_muted_until[node_id] = mono + FAKE_PACKET_MUTE_SECONDS
        if len(self._fake_muted_until) > 2048:
            for key in [
                k for k, expire in self._fake_muted_until.items() if expire <= mono
            ]:
                self._fake_muted_until.pop(key, None)
        if self._allow_reject_log(conn):
            self.emit(
                "warning",
                message=(
                    f"检测到伪造数据包，已临时屏蔽 {short_node(node_id)} "
                    f"{int(FAKE_PACKET_MUTE_SECONDS)} 秒（保持连接，仅丢弃其数据）"
                ),
            )

    @staticmethod
    def _allow_reject_log(conn: PeerConn) -> bool:
        """限制单个连接触发 warning 事件的频率，避免远端刷屏/刷日志。"""
        now = time.monotonic()
        if now - conn.reject_window >= 10.0:
            conn.reject_window = now
            conn.reject_count = 0
            conn.reject_suppressed = 0
        conn.reject_count += 1
        if conn.reject_count <= 5:
            return True
        conn.reject_suppressed += 1
        return False

    async def _on_frame(self, conn: PeerConn, raw: Any) -> None:
        if self._is_fake_muted(conn):
            # 静默期内原样读取、直接丢弃：不计无效帧、不抛错、不触发断开
            return
        if isinstance(raw, (bytes, bytearray)):
            raise ProtocolError("不支持二进制帧")
        if len(raw) > MAX_FRAME_BYTES:
            raise ProtocolError("帧过大")
        now = time.monotonic()
        if now - conn.rate_window >= 1.0:
            conn.rate_window = now
            conn.rate_count = 0
        conn.rate_count += 1
        if conn.rate_count > RATE_LIMIT_PER_SECOND:
            raise ProtocolError("消息速率过高")
        try:
            message = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ProtocolError("帧不是有效 JSON") from exc
        if not isinstance(message, dict):
            raise ProtocolError("帧格式错误")
        kind = message.get("kind")
        if kind == "msg":
            await self._handle_message_frame(conn, message)
        elif kind == "relay":
            await self._handle_relay_frame(conn, message)
        elif kind == "relay_batch":
            await self._handle_relay_batch_frame(conn, message)
        elif kind == "peer_list":
            self._handle_peer_list(conn, message)
        elif kind == "hello":
            if message.get("node_id") != conn.node_id:
                raise ProtocolError("连接中出现其他节点身份")
        else:
            raise ProtocolError(f"未知帧类型：{kind}")

    # -- 消息处理 -------------------------------------------------------

    async def _handle_message_frame(
        self, conn: PeerConn, message: dict, relayed: bool = False
    ) -> None:
        if conn.identity is None:
            raise ProtocolError("连接尚未完成认证")
        digest = envelope_hash(message)
        # 完全相同的信封重放直接丢弃。不再重发 ACK：否则 1 条重放帧会被放大成
        # 发往所有邻居的 ACK 泛洪（发送方重试时会用新信封，走下面的“已见”分支）。
        if digest in self._relay_hashes or digest in self._relay_dropped:
            return
        if message.get("content_type") in (CONTENT_GROUP2, CONTENT_GROUP2_CTRL):
            await self._handle_group2_frame(conn, message, relayed, digest)
            return
        if message.get("content_type") in LEGACY_GROUP_CONTENT_TYPES:
            # 新版本不处理旧群，但仍允许中继路径原样转发旧群密文
            self._remember_relay_hash(digest)
            return
        try:
            result = open_envelope(message, self.identity_file, self.node_id)
        except FakePacketError:
            # 伪造签名不写负缓存：让其他连接发来同一假包时也能被识别并各自屏蔽
            raise
        except ProtocolError:
            # 负缓存：同一份无效信封（过期、错收件人）不再重复支付验签成本
            self._remember_relay_hash(digest)
            raise
        from_id = result["from_id"]
        if not relayed and from_id != conn.node_id:
            self._remember_relay_hash(digest)
            raise ProtocolError("消息发送者与当前连接身份不一致")
        self._remember_relay_hash(digest)
        # 双向联系人：只接收已添加为联系人的节点消息；JSON（ACK/群控制）
        # 与群名册补发需要允许非联系人成员，由各自处理函数做成员校验。
        content_type = result["content_type"]
        if self.store.get_contact(from_id) is None:
            if content_type not in (CONTENT_JSON, CONTENT_GROUP2_STATE):
                log.debug("拒收陌生节点 %s 的消息", short_node(from_id))
                return
        else:
            self._remember_peer_identity(from_id, result["identity"])
            self._note_contact_activity(from_id)

        if content_type == CONTENT_JSON:
            await self._handle_json_payload(result)
            return

        if content_type == CONTENT_GROUP2_STATE:
            await self._handle_group2_state_dm(result)
            return

        if content_type == CONTENT_OFFLINE_SYNC:
            # 同步分片不逐片回 ACK；丢失的页由回合超时后的短延迟重试兜底
            await self._handle_offline_sync_chunk(result)
            self.store.mark_seen(result["msg_id"], from_id)
            return

        if content_type == CONTENT_TEXT:
            # 先完成内容校验，再写入 seen：避免一次超长/坏编码的消息被记为已处理后，
            # 发送方用同一 msg_id 重发时被当作重复而只回 ACK、实际从未落库。
            if len(result["payload"]) > MAX_TEXT_BYTES:
                raise ProtocolError("文本内容过大")
            try:
                text = result["payload"].decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ProtocolError("文本内容不是有效 UTF-8") from exc
            # 正文开头的头像标记由发送方附在消息里；老节点会把它当作普通文本忽略
            text, avatar_data = split_avatar_prefix(text)
            text = normalize_emoji_text(text, strict=False)
            if avatar_data is not None and self.store.set_contact_avatar(
                from_id, avatar_data
            ):
                self.emit("contact_updated", node_id=from_id, avatar=avatar_data)
            # 文件分片先落盘再写 seen：重复发送时落盘操作是幂等的，
            # 避免“已记录 seen 但分片写入失败”导致该分片永久丢失。
            file_chunk = parse_file_tag(text)
            if file_chunk is not None:
                self._handle_file_chunk(from_id, result, file_chunk, message)
                if not self.store.mark_seen(result["msg_id"], from_id):
                    await self._send_ack(result["identity"], result["msg_id"], from_id)
                    return
                await self._send_ack(result["identity"], result["msg_id"], from_id)
                return
            if self.store.is_seen(result["msg_id"], from_id):
                await self._send_ack(result["identity"], result["msg_id"], from_id)
                return
            self._archive_offline_envelope(
                message, from_id, self.node_id, kind="text", self_role="in"
            )
            stored = self.store.save_message(
                result["msg_id"],
                from_id,
                "in",
                result["ts_ms"],
                content_type,
                text,
                "received",
                recv_ms=now_ms(),
                raw=json.dumps(message, ensure_ascii=False),
            )
            if not stored:
                # 落库失败时不能记 seen：否则发送方用同一 msg_id 重试会被误 ACK 成已送达
                log.warning("消息 %s 落库失败（ID 冲突），不发送回执", result["msg_id"])
                return
            self.store.mark_seen(result["msg_id"], from_id)
            contact = self.store.get_contact(from_id)
            self.emit(
                "message",
                node_id=from_id,
                unread=self._note_unread(from_id),
                alias=contact["alias"] if contact else None,
                avatar=(contact.get("avatar") or "") if contact else "",
                muted=bool(contact.get("muted")) if contact else False,
                msg_id=result["msg_id"],
                ts_ms=result["ts_ms"],
                text=text,
                content_type=content_type,
            )
            await self._send_ack(result["identity"], result["msg_id"], from_id)
            return

        handler = self.content_handlers.get(content_type)
        if handler is None:
            # 不支持的内容类型不回执：避免发送方误以为已经送达
            self._archive_offline_envelope(
                message, from_id, self.node_id, kind="opaque", self_role="in"
            )
            self.emit(
                "unsupported",
                node_id=from_id,
                msg_id=result["msg_id"],
                content_type=content_type,
                meta=result["meta"],
            )
            return
        if self.store.is_seen(result["msg_id"], from_id):
            await self._send_ack(result["identity"], result["msg_id"], from_id)
            return
        await handler(self, conn, result)
        self.store.mark_seen(result["msg_id"], from_id)
        await self._send_ack(result["identity"], result["msg_id"], from_id)

    async def _handle_group2_frame(
        self, conn: PeerConn, message: dict, relayed: bool, digest: str
    ) -> None:
        info = open_group2_envelope(message, self.identity_file, self.node_id)
        from_id = info["from_id"]
        if not relayed and from_id != conn.node_id:
            self._remember_relay_hash(digest)
            raise ProtocolError("群消息发送者与当前连接身份不一致")
        self._remember_relay_hash(digest)
        self._note_contact_activity(from_id)
        group_id = info["meta"]["group_id"]
        group = self.store.get_group2(group_id)
        if group is None:
            return
        if info["content_type"] == CONTENT_GROUP2_CTRL:
            if from_id != group["owner_id"]:
                return
            body = self._group2_decrypt_payload(info)
            if body is None:
                return
            try:
                state = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ProtocolError("群名册内容不是有效 JSON") from exc
            await self._apply_group2_state(state, from_id, "broadcast")
            return
        if group["status"] != "active":
            return
        if self.store.get_group2_member(group_id, self.node_id) is None:
            return
        version = int(info["version"])
        local_version = int(group["version"])
        if version > local_version:
            # 名册落后只影响成员列表，不能因此丢消息：先异步补名册，
            # 本条消息仍按“发送者是本机名册成员且可解密”正常接收。
            self._start_group2_sync(group_id)
        member = self.store.get_group2_member(group_id, from_id)
        if member is None:
            return
        identity = info["identity"]
        if member.get("sign_pub") and member["sign_pub"] != identity.get("sign_pub"):
            return
        if member.get("dh_pub") and member["dh_pub"] != identity.get("dh_pub"):
            return
        body = self._group2_decrypt_payload(info)
        if body is None:
            return
        if len(body) > GROUP2_MAX_TEXT_BYTES:
            raise ProtocolError("群文本内容过大")
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ProtocolError("群文本内容不是有效 UTF-8") from exc
        text = normalize_emoji_text(text, strict=False)
        if self.store.is_seen(info["msg_id"], from_id):
            await self._send_ack(info["identity"], info["msg_id"], from_id)
            return
        if not self.store.save_group2_message(
            info["msg_id"],
            group_id,
            from_id,
            "in",
            version,
            info["ts_ms"],
            text,
            "received",
        ):
            # 落库失败不记 seen，允许发送方重试后再落库
            return
        self.store.mark_seen(info["msg_id"], from_id)
        contact = self.store.get_contact(from_id)
        sender_alias = (contact or {}).get("alias") or short_node(from_id)
        self.emit(
            "message",
            node_id=group2_conv_id(group_id),
            unread=self._note_unread(group2_conv_id(group_id)),
            group_id=group_id,
            sender_id=from_id,
            sender_alias=sender_alias,
            direction="in",
            status="received",
            alias=f"{group['name']} · {sender_alias}",
            muted=bool(group.get("muted")),
            msg_id=info["msg_id"],
            ts_ms=info["ts_ms"],
            text=text,
            version=version,
            content_type=CONTENT_TEXT,
        )
        await self._send_ack(info["identity"], info["msg_id"], from_id)

    async def _handle_group2_state_dm(self, result: dict) -> None:
        try:
            state = json.loads(result["payload"].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProtocolError("群名册补发内容无效") from exc
        try:
            verified = verify_group2_state(state)
        except Exception as exc:
            raise ProtocolError("群名册补发验证失败") from exc
        member_ids = {item["id"] for item in verified["members"]}
        if result["from_id"] not in member_ids and result["from_id"] != verified["owner_id"]:
            return
        if (
            self.node_id not in member_ids
            and result["from_id"] != verified["owner_id"]
        ):
            # 只有群主可以通知“你已被移出”；普通成员不能转发一份不含收件人的旧名册
            return
        await self._apply_group2_state(state, result["from_id"], "dm")

    async def _handle_group2_json(
        self, result: dict, payload: dict
    ) -> None:
        action = payload.get("action")
        if action == "invite":
            await self._handle_group2_invite_json(result, payload)
            return
        if action == "sync":
            await self._handle_group2_sync_json(result, payload)
            return
        if action == "state":
            state = payload.get("state")
            await self._handle_group2_state_dm(
                {
                    "payload": json.dumps(
                        state, ensure_ascii=False, sort_keys=True
                    ).encode("utf-8"),
                    "from_id": result["from_id"],
                    "identity": result["identity"],
                }
            )
            return
        if action == "removed":
            await self._handle_group2_removed_json(result, payload)
            return
        if action == "decline":
            group_id = payload.get("group_id")
            group = self.store.get_group2(group_id) if isinstance(group_id, str) else None
            if group is not None and group["owner_id"] == self.node_id:
                self.store.delete_group2_invite(group_id, result["from_id"])
                if self.store.get_group2_member(group_id, result["from_id"]):
                    await self.remove_group2_member(
                        group_id, result["from_id"]
                    )
            return
        if action == "leave":
            group_id = payload.get("group_id")
            group = self.store.get_group2(group_id) if isinstance(group_id, str) else None
            if group is None or group["owner_id"] != self.node_id:
                return
            if self.store.get_group2_member(group_id, result["from_id"]) is None:
                return
            await self.remove_group2_member(group_id, result["from_id"])
            return
        raise ProtocolError("群 v2 控制动作无效")

    async def _handle_group2_invite_json(
        self, result: dict, payload: dict
    ) -> None:
        owner_id = payload.get("owner_id")
        group_id = payload.get("group_id")
        name = payload.get("name")
        nonce = payload.get("nonce")
        version = payload.get("version")
        member_count = payload.get("member_count")
        if owner_id != result["from_id"]:
            raise ProtocolError("群邀请必须由群主发送")
        if not isinstance(group_id, str) or NODE_ID_RE.match(group_id) is None:
            raise ProtocolError("群邀请群 ID 无效")
        owner_identity = result["identity"]
        if not identity_has_cap(owner_identity, CAP_GROUP2):
            return
        if (
            not isinstance(name, str)
            or not name
            or len(name) > MAX_GROUP2_NAME_CHARS
            or not isinstance(nonce, str)
            or not group2_binding_valid(owner_identity["sign_pub"], nonce, group_id)
        ):
            return
        if not isinstance(version, int) or version < 1:
            return
        if not isinstance(member_count, int) or member_count < 1:
            member_count = 1
        # 邀请必须来自联系人；删除联系人后，原群主也不能再持续发邀请
        if self.store.get_contact(owner_id) is None:
            return
        existing = self.store.get_group2(group_id)
        if existing is None:
            if (
                self.store.count_group2_used() >= MAX_GROUP2_GROUPS
                or self.store.count_group2_pending() >= MAX_GROUP2_PENDING
            ):
                # 名额已满时不静默丢弃：淘汰最旧的“待处理未加入”邀请，给新邀请腾位置
                invited = sorted(
                    self.store.list_group2(("invited",)),
                    key=lambda item: int(item.get("updated_ms") or 0),
                )
                if not invited:
                    self.emit(
                        "warning",
                        message="待处理群邀请已满，已忽略新的群邀请",
                    )
                    return
                oldest = invited[0]
                self.store.delete_group2(oldest["group_id"])
                self.emit(
                    "group2_removed",
                    group_id=oldest["group_id"],
                    name=oldest["name"],
                )
            expires_ms = now_ms() + GROUP2_INVITE_TTL_MS
            self.store.save_group2_invited(
                group_id,
                name,
                owner_id,
                version,
                nonce,
                json.dumps(owner_identity, ensure_ascii=False, sort_keys=True),
                member_count,
                expires_ms,
            )
        else:
            if existing["owner_id"] != owner_id:
                return
            if existing["status"] == "active" or existing["status"] == "joining":
                return
            # 退群/被移出后本地版本已等于群主当前版本，再次邀请的版本可能相同：
            # 只拒绝更旧的邀请，否则重新邀请会被误当成过期邀请丢弃。
            if existing["status"] == "dissolved":
                if version <= int(existing["version"]):
                    return
            elif existing["status"] in ("invited", "left", "removed"):
                if version < int(existing["version"]):
                    return
            expires_ms = now_ms() + GROUP2_INVITE_TTL_MS
            self.store.save_group2_invited(
                group_id,
                name,
                owner_id,
                version,
                nonce,
                json.dumps(owner_identity, ensure_ascii=False, sort_keys=True),
                member_count,
                expires_ms,
            )
        owner_contact = self.store.get_contact(owner_id)
        self.emit(
            "group2_invite",
            group_id=group_id,
            name=name,
            owner_id=owner_id,
            owner_alias=(owner_contact or {}).get("alias") or short_node(owner_id),
            owner_fingerprint=fingerprint_from_sign_pub(
                owner_identity["sign_pub"]
            ),
            member_count=member_count,
            version=version,
        )

    async def _handle_group2_sync_json(
        self, result: dict, payload: dict
    ) -> None:
        items = payload.get("items")
        if not isinstance(items, list) or not items or len(items) > MAX_GROUP2_GROUPS:
            raise ProtocolError("群同步请求格式错误")
        for item in items:
            if not isinstance(item, dict):
                continue
            group_id = item.get("group_id")
            version = item.get("version")
            join = bool(item.get("join"))
            if not isinstance(group_id, str) or NODE_ID_RE.match(group_id) is None:
                continue
            if not isinstance(version, int) or version < 0:
                continue
            await self._handle_group2_sync_item(
                result, group_id, version, join
            )

    async def _handle_group2_sync_item(
        self, result: dict, group_id: str, version: int, join: bool
    ) -> None:
        group = self.store.get_group2(group_id)
        if group is None:
            return
        requester = result["from_id"]
        requester_dh = (result.get("identity") or {}).get("dh_pub") or ""
        if group["status"] == "left" and group["owner_id"] == requester:
            # 群主来同步名册时补发退群通知，修复退群 DM 丢失后群主一直保留自己的问题
            if requester_dh:
                await self._group2_send_json_to_identity(
                    requester,
                    requester_dh,
                    {
                        "v": GROUP2_PROTOCOL_VERSION,
                        "type": "group2",
                        "action": "leave",
                        "group_id": group_id,
                    },
                )
            return
        if (
            join
            and group["owner_id"] == self.node_id
            and group["status"] == "active"
        ):
            invite = self.store.get_group2_invite(group_id, requester)
            if (
                invite is not None
                and int(invite.get("expires_ms") or 0) > now_ms()
                and identity_has_cap(result["identity"], CAP_GROUP2)
                and self.store.get_group2_member(group_id, requester) is None
            ):
                await self._group2_add_joining_member(
                    group, requester, result["identity"], requester_dh
                )
                return
        if group["status"] == "active":
            if self.store.get_group2_member(group_id, requester) is not None:
                if int(group["version"]) > version:
                    await self._group2_reply_state(group, requester, requester_dh)
                return
            removed = self.store.get_group2_tombstone(
                group_id, requester, "removed"
            )
            if removed is not None:
                await self._group2_send_removed_notice(
                    requester,
                    requester_dh,
                    group_id,
                    group["name"],
                    int(removed["version"]),
                )
            return
        if group["status"] == "dissolved":
            if self.store.get_group2_member(group_id, requester) is not None:
                await self._group2_reply_state(group, requester, requester_dh)
                return
            removed = self.store.get_group2_tombstone(
                group_id, requester, "removed"
            )
            if removed is not None:
                await self._group2_send_removed_notice(
                    requester,
                    requester_dh,
                    group_id,
                    group["name"],
                    int(removed["version"]),
                )

    async def _group2_reply_state(
        self, group: dict, peer_id: str, dh_pub: str
    ) -> None:
        now = time.monotonic()
        key = (group["group_id"], peer_id)
        if now - self._group2_sync_reply_ts.get(key, 0.0) < GROUP2_SYNC_REPLY_MIN_SECONDS:
            return
        verified = self._group2_verified_state(group)
        if verified is None:
            return
        if await self._group2_send_state_dm(peer_id, dh_pub, verified["raw"]):
            self._group2_sync_reply_ts[key] = now

    async def _group2_send_removed_notice(
        self, peer_id: str, dh_pub: str, group_id: str, name: str, version: int
    ) -> None:
        await self._group2_send_json_to_identity(
            peer_id,
            dh_pub,
            {
                "v": GROUP2_PROTOCOL_VERSION,
                "type": "group2",
                "action": "removed",
                "group_id": group_id,
                "name": name,
                "version": int(version),
            },
        )

    async def _group2_add_joining_member(
        self, group: dict, member_id: str, identity: dict, dh_pub: str
    ) -> None:
        if not group2_member_card_fits(identity):
            # 加入请求里的身份卡可能比邀请时保存的更大：拒绝入群并明确通知对方，
            # 否则对方会一直停留在“等待群主确认”并按退避无限重试。
            current = self.store.get_group2(group["group_id"])
            if current is None or current["owner_id"] != self.node_id:
                return
            self.store.delete_group2_invite(group["group_id"], member_id)
            self.emit(
                "warning",
                message="成员身份信息过大，已拒绝加入群聊",
            )
            await self._group2_send_json_to_identity(
                member_id,
                dh_pub,
                {
                    "v": GROUP2_PROTOCOL_VERSION,
                    "type": "group2",
                    "action": "removed",
                    "group_id": group["group_id"],
                    "name": current["name"],
                    "version": int(current["version"]),
                },
            )
            return
        async with self._group2_lock:
            current = self.store.get_group2(group["group_id"])
            if (
                current is None
                or current["status"] != "active"
                or current["owner_id"] != self.node_id
            ):
                return
            invite = self.store.get_group2_invite(
                group["group_id"], member_id
            )
            if (
                invite is None
                or int(invite.get("expires_ms") or 0) <= now_ms()
            ):
                return
            if self.store.get_group2_member(group["group_id"], member_id):
                return
            verified = self._group2_verified_state(current)
            if verified is None:
                return
            if len(verified["members"]) >= MAX_GROUP2_MEMBERS:
                return
            cards = [item["identity"] for item in verified["members"]]
            cards.append(identity)
            version = int(current["version"]) + 1
            state = build_group2_state(
                self.identity_file,
                group["group_id"],
                current["name"],
                version,
                "active",
                cards,
                current.get("nonce") or verified["nonce"],
            )
            verified_new = verify_group2_state(state)
            state_json = json.dumps(state, ensure_ascii=False, sort_keys=True)
            self.store.set_group2_state(
                group["group_id"],
                current["name"],
                self.node_id,
                version,
                "active",
                state_json,
                verified_new["members"],
                json.dumps(
                    verified_new["owner_identity"],
                    ensure_ascii=False,
                    sort_keys=True,
                ),
                len(verified_new["members"]),
                nonce=current.get("nonce") or verified["nonce"],
            )
            self.store.delete_group2_invite(group["group_id"], member_id)
        await self._group2_broadcast_state(
            group["group_id"], state, verified_new
        )
        await self._group2_send_state_dm(member_id, dh_pub, state)
        self.emit("group2_updated", group_id=group["group_id"])

    async def _handle_group2_removed_json(
        self, result: dict, payload: dict
    ) -> None:
        group_id = payload.get("group_id")
        if not isinstance(group_id, str):
            return
        group = self.store.get_group2(group_id)
        if group is None or group["owner_id"] != result["from_id"]:
            return
        version = payload.get("version")
        if not isinstance(version, int) or version < int(group["version"]):
            return
        self.store.set_group2_status(group_id, "removed", version)
        self._group2_join_retry.pop(group_id, None)
        self.emit(
            "group2_removed",
            group_id=group_id,
            name=str(payload.get("name") or group["name"]),
        )

    # -- 文件接收 -------------------------------------------------------

    @staticmethod
    def _file_view(row: dict) -> dict:
        return {
            "file_id": row["file_id"],
            "name": row["name"],
            "size": row["size"],
            "sha256": row["sha256"],
            "status": row["status"],
            "direction": row["direction"],
            "path": row.get("path"),
            "msg_id": row["msg_id"],
            "ts_ms": row["ts_ms"],
            "chunks_done": row["chunks_done"],
            "chunks_total": row["chunks_total"],
            "error": row.get("error"),
        }

    def _handle_file_chunk(
        self,
        from_id: str,
        result: dict,
        chunk: dict,
        envelope: Optional[dict] = None,
    ) -> None:
        """处理单个文件分片：落盘、更新进度，收齐后重组并校验。"""
        file_id = chunk["file_id"]
        key = (from_id, file_id)
        assembly = self._file_parts.get(key)
        row = None
        if assembly is not None:
            # 同一传输的后续分片：按首片记录的 msg_id 绑定
            row = self.store.get_file(
                file_id, from_id, "in", msg_id=assembly["msg_id"]
            )
            if row is None:
                raise ProtocolError("文件接收状态异常")
        else:
            row = self.store.get_file(
                file_id, from_id, "in", msg_id=result["msg_id"]
            )
            if row is None and chunk["index"] > 0:
                # 续传或乱序：绑定到同一文件正在接收的记录
                row = self.store.get_active_file(file_id, from_id, "in")
                if row is None and self.store.is_seen(result["msg_id"], from_id):
                    # 已处理过的旧传输重复分片，直接丢弃
                    return
        if row is not None and row["status"] == "complete":
            return
        if row is None:
            peer_active = sum(1 for pid, _fid in self._file_parts if pid == from_id)
            if (
                len(self._file_parts) >= MAX_FILE_ASSEMBLIES
                or peer_active >= MAX_FILE_ASSEMBLIES_PER_PEER
            ):
                raise ProtocolError("同时接收的文件过多")
            if self._file_pending_bytes + chunk["size"] > MAX_FILE_PENDING_BYTES:
                raise ProtocolError("待接收文件总量超过限制")
            self.store.save_file(
                file_id,
                from_id,
                "in",
                chunk["name"],
                chunk["size"],
                file_id,
                "receiving",
                None,
                result["msg_id"],
                result["ts_ms"],
                chunk["total"],
                0,
            )
            row = self.store.get_file(
                file_id, from_id, "in", msg_id=result["msg_id"]
            )
            if row is None:
                raise ProtocolError("文件记录写入失败")
            if envelope is not None and chunk["index"] == 0:
                # 只有首片才带文件索引的签名证明
                self._archive_offline_file_index(
                    "in",
                    from_id,
                    file_id,
                    result["msg_id"],
                    chunk["name"],
                    chunk["size"],
                    int(envelope.get("ts_ms") or result["ts_ms"]),
                    chunk["total"],
                    proof_envelope=envelope,
                )
            body = f"[文件] {chunk['name']}"
            stored = self.store.save_message(
                result["msg_id"],
                from_id,
                "in",
                result["ts_ms"],
                CONTENT_TEXT,
                body,
                "received",
                recv_ms=now_ms(),
            )
            if not stored and self.store.get_message_status(
                result["msg_id"], peer_id=from_id
            ) is None:
                raise ProtocolError("文件消息写入失败")
            contact = self.store.get_contact(from_id)
            self.emit(
                "message",
                node_id=from_id,
                unread=self._note_unread(from_id),
                alias=contact["alias"] if contact else None,
                avatar=(contact.get("avatar") or "") if contact else "",
                muted=bool(contact.get("muted")) if contact else False,
                msg_id=row["msg_id"],
                ts_ms=row["ts_ms"],
                text=body,
                content_type=CONTENT_TEXT,
                file=self._file_view(row),
            )
        else:
            if (
                row["size"] != chunk["size"]
                or row["chunks_total"] != chunk["total"]
                or row["sha256"] != file_id
            ):
                raise ProtocolError("文件分片元数据不一致")
            if row["status"] == "failed":
                self.store.update_file(
                    file_id,
                    from_id,
                    "in",
                    status="receiving",
                    clear_error=True,
                    for_msg_id=row["msg_id"],
                )
                row = self.store.get_file(
                    file_id, from_id, "in", msg_id=row["msg_id"]
                ) or row

        if assembly is None:
            # 进程重启后装配状态会丢失，这里重新按已有分片重建并补记账
            peer_active = sum(1 for pid, _fid in self._file_parts if pid == from_id)
            if (
                len(self._file_parts) >= MAX_FILE_ASSEMBLIES
                or peer_active >= MAX_FILE_ASSEMBLIES_PER_PEER
            ):
                raise ProtocolError("同时接收的文件过多")
            if self._file_pending_bytes + chunk["size"] > MAX_FILE_PENDING_BYTES:
                raise ProtocolError("待接收文件总量超过限制")
            part_dir = self.data_dir / "files" / ".parts" / from_id / file_id
            try:
                part_dir.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                raise ProtocolError("无法创建文件分片目录") from exc
            received: set[int] = set()
            with contextlib.suppress(OSError):
                for item in part_dir.glob("*.part"):
                    with contextlib.suppress(ValueError):
                        received.add(int(item.stem))
            assembly = {
                "peer_id": from_id,
                "file_id": file_id,
                "name": row["name"],
                "size": row["size"],
                "total": row["chunks_total"],
                "dir": part_dir,
                "received": received,
                "msg_id": row["msg_id"],
                "started_ms": now_ms(),
            }
            self._file_parts[key] = assembly
            self._file_pending_bytes += chunk["size"]

        index = chunk["index"]
        if index not in assembly["received"]:
            part_path = assembly["dir"] / f"{index:06d}.part"
            tmp_path = assembly["dir"] / f"{index:06d}.tmp"
            try:
                tmp_path.write_bytes(
                    encrypt_local_bytes(chunk["data"], self.storage_key)
                )
                os.replace(tmp_path, part_path)
            except OSError as exc:
                with contextlib.suppress(OSError):
                    tmp_path.unlink()
                raise ProtocolError("文件分片写入失败") from exc
            assembly["received"].add(index)
            done = len(assembly["received"])
            self.store.update_file(
                file_id, from_id, "in", chunks_done=done,
                for_msg_id=assembly["msg_id"],
            )
            self._emit_file_progress(assembly, done, "receiving")

        if len(assembly["received"]) >= assembly["total"]:
            self._complete_incoming_file(assembly)

    def _emit_file_progress(
        self, assembly: dict, done: int, status: str
    ) -> None:
        """进度事件限频，避免大文件产生过多 SSE 消息。"""
        key = (assembly["peer_id"], assembly["file_id"])
        now = time.monotonic()
        last = self._file_progress_ts.get(key, 0.0)
        if done < assembly["total"] and now - last < 0.3:
            return
        self._file_progress_ts[key] = now
        self.emit(
            "file_progress",
            node_id=assembly["peer_id"],
            file_id=assembly["file_id"],
            msg_id=assembly["msg_id"],
            name=assembly["name"],
            size=assembly["size"],
            direction="in",
            status=status,
            chunks_done=done,
            chunks_total=assembly["total"],
        )

    def _complete_incoming_file(self, assembly: dict) -> None:
        """收齐全部分片：解密分片、校验 SHA-256，并以加密形式保存到 files/。"""
        peer_id = assembly["peer_id"]
        file_id = assembly["file_id"]
        key = (peer_id, file_id)
        part_dir: Path = assembly["dir"]
        final_dir = self.data_dir / "files" / peer_id
        tmp_path = final_dir / f".{file_id}.tmp"
        target: Optional[Path] = None
        error: Optional[str] = None
        try:
            final_dir.mkdir(parents=True, exist_ok=True)
            digest = hashlib.sha256()
            total_size = 0
            if self.storage_key is None:
                raise DchatError("缺少本地存储密钥，无法加密保存文件")
            nonce = os.urandom(LOCAL_FILE_NONCE_BYTES)
            encryptor = Cipher(
                algorithms.AES(self.storage_key), modes.GCM(nonce)
            ).encryptor()
            encryptor.authenticate_additional_data(LOCAL_FILE_AAD)
            with tmp_path.open("wb") as out:
                out.write(LOCAL_FILE_MAGIC)
                out.write(nonce)
                for index in range(assembly["total"]):
                    part = part_dir / f"{index:06d}.part"
                    plain = decrypt_local_bytes(
                        part.read_bytes(), self.storage_key
                    )
                    digest.update(plain)
                    total_size += len(plain)
                    out.write(encryptor.update(plain))
                out.write(encryptor.finalize())
                out.write(encryptor.tag)
            if total_size != assembly["size"] or digest.hexdigest() != file_id:
                raise DchatError("文件校验失败（大小或 SHA-256 不匹配）")
            target = final_dir / f"{file_id}.foc"
            os.replace(tmp_path, target)
        except Exception as exc:
            error = str(exc)
            with contextlib.suppress(OSError):
                tmp_path.unlink()
        finally:
            shutil.rmtree(part_dir, ignore_errors=True)
            self._file_parts.pop(key, None)
            self._file_progress_ts.pop(key, None)
            self._file_pending_bytes = max(
                0, self._file_pending_bytes - assembly["size"]
            )
        if error is not None or target is None:
            log.warning("接收文件 %s 失败：%s", file_id, error)
            self.store.update_file(
                file_id, peer_id, "in", status="failed",
                error=error or "保存失败",
                for_msg_id=assembly["msg_id"],
            )
            self.emit(
                "file",
                node_id=peer_id,
                file_id=file_id,
                msg_id=assembly["msg_id"],
                name=assembly["name"],
                size=assembly["size"],
                direction="in",
                status="failed",
                chunks_done=assembly["total"],
                chunks_total=assembly["total"],
                error=error,
            )
            return
        self.store.update_file(
            file_id,
            peer_id,
            "in",
            status="complete",
            path=str(target),
            chunks_done=assembly["total"],
            for_msg_id=assembly["msg_id"],
        )
        row = self.store.get_file(
            file_id, peer_id, "in", msg_id=assembly["msg_id"]
        )
        event = {
            "node_id": peer_id,
            "file_id": file_id,
            "msg_id": assembly["msg_id"],
            "name": assembly["name"],
            "size": assembly["size"],
            "direction": "in",
            "status": "complete",
            "chunks_done": assembly["total"],
            "chunks_total": assembly["total"],
            "path": str(target),
        }
        if row is not None:
            event["file"] = self._file_view(row)
        self.emit("file", **event)

    async def _handle_json_payload(self, result: dict) -> None:
        try:
            payload = json.loads(result["payload"].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProtocolError("JSON 内容无效") from exc
        if not isinstance(payload, dict):
            raise ProtocolError("JSON 内容格式错误")
        if payload.get("type") == "session_takeover":
            if result.get("from_id") in self._sent_takeover_nodes:
                # 自己发出的顶号信封绕一圈回到本机，忽略，避免自顶。
                return
            await self._handle_session_takeover(payload)
            return
        if payload.get("type") == "group2":
            await self._handle_group2_json(result, payload)
            return
        if payload.get("type") == "group":
            # 旧群协议兼容：静默忽略，不回执、不创建旧群状态
            return
        if payload.get("type") == "ack":
            ack_for = payload.get("ack_for")
            if not isinstance(ack_for, str):
                raise ProtocolError("ACK 缺少消息 ID")
            key = (result["from_id"], ack_for)
            pending = self._pending.get(key)
            if pending is None:
                delivery = self.store.acknowledge_group2_delivery(
                    ack_for, result["from_id"]
                )
                if delivery:
                    group_id = delivery.pop("group_id")
                    self.emit(
                        "ack",
                        node_id=group2_conv_id(group_id),
                        msg_id=ack_for,
                        delivery=delivery,
                    )
                    return
                if self.store.has_group2_deliveries(ack_for):
                    return
                # 迟到的 ACK（重试循环刚把消息标为 failed）：只要本地确实有一条
                # 发给该联系人的出站消息，就补记送达，避免“已送达却显示失败”。
                status = self.store.get_message_status(
                    ack_for, peer_id=result["from_id"]
                )
                if status in ("pending", "failed"):
                    self.store.update_message_status(
                        ack_for, "delivered", peer_id=result["from_id"]
                    )
                    self.emit("ack", node_id=result["from_id"], msg_id=ack_for)
                else:
                    log.debug(
                        "忽略来源不匹配的 ACK：%s", short_node(result["from_id"])
                    )
                return
            # ACK 必须来自该消息的目标联系人，否则任意节点都能伪造“已送达”。
            if pending.get("peer_id") != result["from_id"]:
                log.debug("忽略来源不匹配的 ACK：%s", short_node(result["from_id"]))
                return
            self._pending.pop(key, None)
            pending["done"] = True
            self.store.update_message_status(
                ack_for, "delivered", peer_id=result["from_id"]
            )
            self.emit("ack", node_id=result["from_id"], msg_id=ack_for)
            file_id = pending.get("file_id")
            if file_id:
                self._file_chunk_acked(result["from_id"], file_id)
        else:
            self.emit(
                "warning",
                message=f"收到未知 JSON 消息类型：{payload.get('type')}",
            )

    # -- 单会话顶号 -----------------------------------------------------

    async def _handle_session_takeover(self, payload: dict) -> None:
        """处理其他设备的顶号通知；多端模式下暂时忽略。"""
        if MULTI_DEVICE_MODE:
            return
        if not self.network_enabled():
            return
        if payload.get("node_id") != self.node_id:
            return
        sig = payload.get("sig")
        if not isinstance(sig, str) or not sig:
            return
        unsigned = {k: v for k, v in payload.items() if k != "sig"}
        if not verify_blob(self.identity["sign_pub"], canonical(unsigned), sig):
            return
        epoch = payload.get("epoch")
        nonce = payload.get("nonce")
        ts_ms = payload.get("ts_ms")
        force = payload.get("force") is True
        if (
            isinstance(epoch, bool)
            or not isinstance(epoch, int)
            or not isinstance(nonce, str)
            or not nonce
            or len(nonce) > 128
            or isinstance(ts_ms, bool)
            or not isinstance(ts_ms, int)
        ):
            return
        if abs(now_ms() - ts_ms) > TS_WINDOW_MS:
            return
        if force:
            # 手动“联网”发出的强制顶号：不受本机时钟/旧 epoch 影响，
            # 但刚手动联网的几秒内忽略对端强制顶号，避免双方同时操作互相踢下线。
            if time.monotonic() < self._force_guard_until:
                return
        else:
            # 拒绝未来过远的 epoch，避免克隆端写一个极大值永久锁死其他设备。
            if epoch > now_ms() + TS_WINDOW_MS:
                return
            if (epoch, nonce) <= (self.login_epoch, self.session_nonce):
                return
        self._preempted = True
        self._user_offline = False
        self._dialing.clear()
        log.info(
            "账号已在其他设备登录，本机断开全部连接%s",
            "（强制顶号）" if force else "",
        )
        self.emit("session_preempted", node_id=self.node_id, epoch=epoch)
        await self._close_all_connections(4009, "session preempted")

    async def _close_all_connections(
        self, code: int = 4009, reason: str = "session preempted"
    ) -> None:
        conns = list(self._iter_connections())
        self.connections.clear()
        self.extra_connections.clear()
        for conn in conns:
            conn.closed = True
            with contextlib.suppress(Exception):
                await conn.close(code, reason)

    async def send_session_takeover(self, force: bool = False) -> bool:
        """用一次性传输身份把账号签名的顶号通知送入网络。

        外层信封必须由临时身份签名：如果外层也用账号身份，中继按 from_id
        防环会把通知排除在账号自己的连接之外，旧设备收不到。
        """
        if not self.network_enabled():
            return False
        if MULTI_DEVICE_MODE:
            # 多端在线模式下不发送顶号通知
            return False
        endpoints: dict[str, bool] = {}
        for endpoint in self._bootstrap:
            endpoints.setdefault(endpoint, True)
        for row in self.store.list_peers():
            if row.get("node_id") == self.node_id or not row.get("endpoint_trusted"):
                continue
            allow_loopback = row.get("source") == "manual"
            for endpoint in row.get("endpoints_list") or []:
                endpoints.setdefault(endpoint, allow_loopback)
        if not endpoints:
            return False
        inner = {
            "type": "session_takeover",
            "node_id": self.node_id,
            "epoch": int(self.login_epoch),
            "nonce": self.session_nonce,
            "ts_ms": now_ms(),
        }
        if force:
            inner["force"] = True
        inner["sig"] = sign_blob(
            self.identity_file["sign_priv"], canonical(inner)
        )
        payload = json.dumps(inner, ensure_ascii=False).encode("utf-8")
        tmp_dir = Path(tempfile.mkdtemp(prefix="dchat-takeover-"))
        password = secrets.token_hex(16)
        temp_node: Optional[DchatNode] = None
        try:
            init_identity(tmp_dir, password=password)
            temp_node = DchatNode(
                tmp_dir,
                password=password,
                listen_host="127.0.0.1",
                listen_port=0,
                bootstrap=[],
                max_connections=5,
                max_passive_connections=1,
                manual_burst=5,
            )
            self._sent_takeover_nodes[temp_node.node_id] = time.monotonic()
            while len(self._sent_takeover_nodes) > 32:
                self._sent_takeover_nodes.pop(
                    next(iter(self._sent_takeover_nodes)), None
                )
            connected = 0
            limit = 5 if force else 3
            for endpoint in list(endpoints)[:limit]:
                if not self.network_enabled():
                    return False
                try:
                    sock = await self._open_pinned_socket(
                        endpoint,
                        True,
                        5,
                        allow_loopback_literal=endpoints.get(endpoint, False),
                    )
                    await temp_node.connect_endpoint(
                        endpoint, timeout=5, priority=True, sock=sock
                    )
                except Exception:
                    continue
                if any(
                    not item.closed
                    for item in temp_node.connections.values()
                ):
                    connected += 1
            if connected <= 0:
                return False
            if not self.network_enabled():
                return False
            envelope = await build_envelope_async(
                temp_node.identity_file,
                temp_node.node_id,
                self.node_id,
                self.identity["dh_pub"],
                CONTENT_JSON,
                payload,
            )
            if await temp_node._route_own_envelope(envelope, self.node_id):
                await temp_node._flush_relay_queue()
                await asyncio.sleep(0.8)
                return True
            return False
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log.info("顶号通知发送失败：%r", exc)
            return False
        finally:
            if temp_node is not None:
                with contextlib.suppress(Exception):
                    await temp_node.stop()
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def _relogin_connected(self) -> bool:
        """重新联网成功的判定：没有配置 bootstrap 时任意连接即可；
        有 bootstrap 时必须至少连上其中一个，避免被诱饵/旧联系人连接误判为成功。
        """
        alive = [conn for conn in self.connections.values() if not conn.closed]
        if not alive:
            return False
        if not self._bootstrap:
            return True
        return any(conn.endpoint in self._bootstrap for conn in alive)

    async def _relogin_network(self) -> None:
        """先发强制顶号，再建立主连接；补发结束后重新拉起 bootstrap。"""
        try:
            bootstrap_tasks: list[asyncio.Task] = []
            bootstrap_started = False
            for _attempt in range(3):
                if not self.network_enabled():
                    return
                await self.send_session_takeover(force=True)
                if not self.network_enabled():
                    return
                if not bootstrap_started:
                    bootstrap_started = True
                    for endpoint in self._bootstrap:
                        bootstrap_tasks.append(
                            self._spawn(self._bootstrap_connect(endpoint))
                        )
                    self._spawn(self._dial_due_peers())
                await asyncio.sleep(2.0)
                if not self.network_enabled():
                    return
                if self._relogin_connected():
                    return
            # 三次补发都结束后，之前的 bootstrap 重试可能已经耗尽；
            # 取消残留任务后再拉起一轮，确保对端刚被顶掉时还有连接任务。
            for task in bootstrap_tasks:
                if not task.done():
                    task.cancel()
            if bootstrap_tasks:
                await asyncio.gather(*bootstrap_tasks, return_exceptions=True)
            if not self.network_enabled():
                return
            for endpoint in self._bootstrap:
                self._spawn(self._bootstrap_connect(endpoint))
            self._spawn(self._dial_due_peers())
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log.info("重新联网失败：%r", exc)

    async def set_online(self, online: bool) -> dict:
        """顶部“联网”开关：关掉时主动断开全部连接，打开时强制顶号并重连。"""
        if not online:
            self._user_offline = True
            self._dialing.clear()
            task = self._relogin_task
            self._relogin_task = None
            if task is not None and not task.done():
                task.cancel()
            await self._close_all_connections(4001, "user offline")
            self.emit("network_changed", online=False)
            return {"online": False}
        self._preempted = False
        self._user_offline = False
        self.login_epoch = max(now_ms(), self.login_epoch + 1)
        self.session_nonce = secrets.token_hex(16)
        self._force_guard_until = time.monotonic() + 3.0
        self._dropped_until.clear()
        task = self._relogin_task
        if task is not None and not task.done():
            task.cancel()
        self._relogin_task = self._spawn(self._relogin_network())
        self.emit("network_changed", online=True)
        return {"online": True}

    async def relogin_session(self) -> dict:
        """在本机重新登录，并顶掉其他设备。"""
        return await self.set_online(True)

    async def _handle_relay_frame(self, conn: PeerConn, message: dict) -> None:
        """单信封中继帧（旧式批量外格式）。"""
        if message.get("v") != PROTOCOL_VERSION:
            raise ProtocolError("中继协议版本不支持")
        await self._consume_relay_items(conn, [message])

    async def _handle_relay_batch_frame(self, conn: PeerConn, message: dict) -> None:
        """批量中继帧：一帧携带同一秒窗口内的多个信封。"""
        if message.get("v") != PROTOCOL_VERSION:
            raise ProtocolError("中继协议版本不支持")
        items = message.get("items")
        if not isinstance(items, list) or not items:
            raise ProtocolError("中继批次格式错误")
        if len(items) > RELAY_BATCH_MAX_ITEMS:
            raise ProtocolError("中继批次过大")
        await self._consume_relay_items(conn, items)

    async def _consume_relay_items(self, conn: PeerConn, items: list) -> None:
        """处理一批中继条目：单条失败只丢弃该条，不影响同批其他条目。"""
        if conn.identity is None:
            raise ProtocolError("连接尚未完成认证")
        for message in items:
            if conn.closed:
                break
            try:
                await self._consume_relay_item(conn, message)
            except FakePacketError as exc:
                # 中继条目里出现伪造签名：屏蔽该转发设备，本批次剩余条目不再处理
                log.debug("丢弃中继条目（伪造签名）：%s", exc)
                self._mute_fake_sender(conn)
                break
            except ProtocolError as exc:
                log.debug("丢弃中继条目：%s", exc)
                conn.note_bad_frame()
                if conn.bad_count > BAD_FRAME_LIMIT:
                    raise ProtocolError("验证失败次数过多") from exc
            except Exception as exc:
                log.debug("处理中继条目异常：%r", exc)
        if conn.relay_violation:
            await self._drop_relay_violator(conn)

    async def _consume_relay_item(self, conn: PeerConn, message: Any) -> None:
        if not isinstance(message, dict):
            return
        ttl = message.get("ttl")
        hops = message.get("hops")
        if not isinstance(ttl, int) or ttl <= 0 or ttl > RELAY_TTL_MAX:
            log.debug("丢弃 TTL 无效的中继条目")
            return
        if not isinstance(hops, int) or hops < 0 or hops > RELAY_TTL_MAX * 4:
            log.debug("丢弃跳数无效的中继条目")
            return
        envelope = message.get("envelope")
        if not isinstance(envelope, dict):
            return
        # 先用廉价哈希去重：重复条目不再支付 Ed25519 验签成本
        digest = envelope_hash(envelope)
        if digest in self._relay_hashes:
            # 重复信封直接丢弃，不再触发 ACK 重发（避免 ACK 泛洪放大）
            return
        dropped = self._relay_dropped.get(digest)
        if dropped is not None:
            # 之前已验签通过，只是 TTL 不足/投递失败；高 TTL 副本可直接转发，无需再次验签
            if (
                ttl > 1
                and dropped["to"] != self.node_id
                and not self.own_data_only()
            ):
                self._relay_dropped.pop(digest, None)
                self._remember_relay_hash(digest)
                self._enqueue_relay(
                    {"ttl": ttl - 1, "hops": hops + 1, "envelope": envelope},
                    exclude_ids=(conn.node_id, dropped["from_id"]),
                )
            return
        try:
            info = verify_envelope_public(envelope)
        except FakePacketError:
            raise
        except ProtocolError:
            # 负缓存：同一份未通过 PoW/格式校验的信封不再重复支付验签成本
            self._remember_relay_hash(digest)
            raise
        if envelope.get("content_type") == CONTENT_PRESENCE:
            # 只接受 2 分钟内的心跳；旧心跳被重放时不再延长在线状态
            ts_ms = info.get("ts_ms")
            if (
                isinstance(ts_ms, int)
                and abs(now_ms() - ts_ms) <= PRESENCE_ACTIVE_WINDOW_MS
            ):
                self._note_contact_activity(info["from_id"], heartbeat=True)
            if self.own_data_only():
                # 保留在线状态，但不把别人之间的心跳继续转发出去
                self._remember_relay_hash(digest)
                return
        elif info["to"] != self.node_id:
            self._note_contact_activity(info["from_id"])
            if self.own_data_only():
                content_type = envelope.get("content_type")
                if content_type in (CONTENT_GROUP2, CONTENT_GROUP2_CTRL):
                    # 保留自己所在群的消息：本地尝试解密，但不再转发
                    try:
                        await self._handle_message_frame(conn, envelope, relayed=True)
                    except FakePacketError:
                        raise
                    except ProtocolError:
                        log.debug("群 v2 信封本地处理失败（不中继模式）")
                elif content_type not in SUBSCRIBER_RELAY_TYPES:
                    if self.store.get_contact(info["to"]) is not None:
                        # 保留“联系人备份”：别人发给联系人的包仍归档，
                        # 供对方通过离线同步恢复；但不转发、不断开这类发送方。
                        self._archive_offline_envelope(
                            envelope,
                            info["from_id"],
                            info["to"],
                            kind="opaque",
                            self_role="relay_opaque",
                        )
                    elif info["from_id"] != self.node_id:
                        # 与联系人无关的第三方数据：丢弃；旧节点继续发就断开
                        conn.relay_violation = True
                self._remember_relay_hash(digest)
                return
            self._archive_offline_envelope(
                envelope,
                info["from_id"],
                info["to"],
                kind="opaque",
                self_role="relay_opaque",
            )
        if info["to"] == self.node_id:
            try:
                await self._handle_message_frame(conn, envelope, relayed=True)
            except FakePacketError:
                raise
            except ProtocolError:
                self._remember_dropped(digest, info)
                raise
            return
        if envelope.get("content_type") in (CONTENT_GROUP2, CONTENT_GROUP2_CTRL):
            # 群 v2 信封的 to 是群 ID：先尝试本地成员解密，再按 TTL 继续转发
            try:
                await self._handle_message_frame(conn, envelope, relayed=True)
            except FakePacketError:
                raise
            except ProtocolError:
                log.debug("群 v2 信封本地处理失败，继续转发")
        if ttl <= 1:
            # 不进入 _relay_hashes：允许之后沿其他路径到达的高 TTL 副本继续转发
            self._remember_dropped(digest, info)
            return
        self._remember_relay_hash(digest)
        self._enqueue_relay(
            {"ttl": ttl - 1, "hops": hops + 1, "envelope": envelope},
            exclude_ids=(conn.node_id, info["from_id"]),
        )

    async def _drop_relay_violator(self, conn: PeerConn) -> None:
        """开启“不中继数据”后，断开仍在转发他人数据的旧节点并冷却重连。"""
        node_id = conn.node_id
        if node_id:
            self._dropped_until[node_id] = time.monotonic() + max(
                PEER_RECONNECT_COOLDOWN_SECONDS, 300
            )
        log.info("已断开继续转发他人数据的节点：%s", short_node(node_id))
        self.emit(
            "notice",
            message=f"已断开继续转发他人数据的节点 {short_node(node_id)}",
            silent=True,  # 仅日志/CLI 可见，不弹软件内气泡
        )
        await conn.close(4005, "relay not allowed")

    def _remember_relay_hash(self, digest: str) -> None:
        if digest in self._relay_hashes:
            self._relay_hashes.pop(digest)
        self._relay_hashes[digest] = None
        while len(self._relay_hashes) > MAX_RELAY_HASHES:
            self._relay_hashes.pop(next(iter(self._relay_hashes)))

    def _remember_dropped(self, digest: str, info: dict) -> None:
        """记录“已验签但未转发”的摘要，重复副本可跳过验签且不压制高 TTL 副本。"""
        self._relay_dropped[digest] = {
            "from_id": info["from_id"],
            "to": info["to"],
        }
        self._relay_dropped.move_to_end(digest)
        while len(self._relay_dropped) > MAX_RELAY_DROPPED:
            self._relay_dropped.popitem(last=False)

    # -- 批量中继：按 1 秒窗口聚合后一次性发出 --------------------------

    def _enqueue_relay(self, item: dict, exclude_ids: tuple[str, ...] = ()) -> None:
        item_size = len(canonical(item))
        while self._relay_queue and (
            len(self._relay_queue) >= MAX_RELAY_QUEUE_ITEMS
            or self._relay_queue_bytes + item_size > MAX_RELAY_QUEUE_BYTES
        ):
            _, _, old_size = self._relay_queue.pop(0)
            self._relay_queue_bytes = max(0, self._relay_queue_bytes - old_size)
            log.warning("中继队列已满，丢弃最早的一条待转发信封")
        self._relay_queue.append((item, exclude_ids, item_size))
        self._relay_queue_bytes += item_size
        if self._relay_flush_task is None or self._relay_flush_task.done():
            self._relay_flush_task = self._spawn(self._relay_flush_loop())

    async def _relay_flush_loop(self) -> None:
        try:
            while not self._stopping:
                await asyncio.sleep(RELAY_BATCH_INTERVAL_SECONDS)
                await self._flush_relay_queue()
        finally:
            self._relay_flush_task = None

    async def _flush_relay_queue(self) -> int:
        """把当前窗口内的所有信封合并成批次帧，每个邻居只发一帧（过大时自动拆分）。"""
        if not self._relay_queue:
            return 0
        queued, self._relay_queue = self._relay_queue, []
        self._relay_queue_bytes = 0
        targets = [c for c in self._iter_connections() if not c.closed]
        if not targets:
            log.debug("没有可用邻居，丢弃 %d 条待中继信封", len(queued))
            return 0
        jobs = []
        for conn in targets:
            items = [
                item for item, exclude, _ in queued if conn.node_id not in exclude
            ]
            if conn.peer_own_only:
                # 对端声明只收自己的数据：私聊/文件等第三方信封不再推送，
                # 仅保留发给它的信封、群聊广播与在线心跳（保留群聊与在线状态）。
                items = [
                    item
                    for item in items
                    if self._subscriber_accepts_relay(item, conn)
                ]
            if not items:
                continue
            jobs.append(self._send_relay_job(conn, items))
        if not jobs:
            return 0
        results = await asyncio.gather(*jobs, return_exceptions=True)
        return sum(result for result in results if isinstance(result, int))

    @staticmethod
    def _subscriber_accepts_relay(item: dict, conn: PeerConn) -> bool:
        """订阅了“只收自己数据”的连接是否应收到该中继条目。"""
        envelope = item.get("envelope")
        if not isinstance(envelope, dict):
            return False
        target = envelope.get("to")
        if target == conn.node_id:
            return True
        if conn.sub_real_id and target == conn.sub_real_id:
            return True
        if isinstance(target, str) and conn.peer_watch:
            # 对端声明了它代为备份的联系人：继续投递“发给这些联系人”的第三方信封，
            # 供其做联系人数据暂存；对端本身不会转发这些数据。
            if sub_own_watch_hash(target) in conn.peer_watch:
                return True
        return envelope.get("content_type") in SUBSCRIBER_RELAY_TYPES

    async def _send_relay_job(self, conn: PeerConn, items: list[dict]) -> int:
        sent = 0
        for chunk in chunk_relay_items(items):
            frame = {
                "v": PROTOCOL_VERSION,
                "kind": "relay_batch",
                "items": chunk,
            }
            # 慢邻居最多占用 5 秒，避免阻塞其他邻居与停机流程
            await asyncio.wait_for(conn.send_json(frame), timeout=5)
            sent += len(chunk)
        return sent

    # -- ACK 缓存 -------------------------------------------------------

    def _ack_cache_get(self, peer_id: str, msg_id: str) -> Optional[dict]:
        key = (peer_id, msg_id)
        entry = self._ack_cache.get(key)
        if entry is None:
            return None
        if now_ms() - entry["created_ms"] > TS_WINDOW_MS:
            self._ack_cache.pop(key, None)
            return None
        self._ack_cache.move_to_end(key)
        return entry

    def _ack_cache_put(self, peer_id: str, msg_id: str, envelope: dict) -> None:
        key = (peer_id, msg_id)
        now = now_ms()
        self._ack_cache[key] = {
            "envelope": envelope,
            "created_ms": now,
            "last_sent_ms": now,
        }
        self._ack_cache.move_to_end(key)
        while len(self._ack_cache) > ACK_CACHE_LIMIT:
            self._ack_cache.popitem(last=False)

    async def _resend_cached_ack(self, peer_id: str, msg_id: str) -> None:
        entry = self._ack_cache_get(peer_id, msg_id)
        if entry is None:
            return
        now = now_ms()
        if now - entry["last_sent_ms"] < ACK_DUP_MIN_INTERVAL_MS:
            return
        entry["last_sent_ms"] = now
        with contextlib.suppress(Exception):
            await self._route_own_envelope(entry["envelope"], peer_id)

    async def _send_ack(
        self, peer_identity: dict, msg_id: str, peer_id: str
    ) -> None:
        # 同一 msg_id 只挖一次矿：发送方重试时复用已封好的 ACK 信封
        if self._ack_cache_get(peer_id, msg_id) is not None:
            await self._resend_cached_ack(peer_id, msg_id)
            return
        payload = json.dumps(
            {"type": "ack", "ack_for": msg_id}, separators=(",", ":")
        ).encode("utf-8")
        try:
            envelope = await build_envelope_async(
                self.identity_file,
                self.node_id,
                peer_id,
                peer_identity["dh_pub"],
                CONTENT_JSON,
                payload,
            )
        except DchatError as exc:
            log.warning("构造 ACK 失败：%s", exc)
            return
        self._ack_cache_put(peer_id, msg_id, envelope)
        try:
            routed = await self._route_own_envelope(envelope, peer_id)
        except Exception as exc:
            log.info("发送 ACK 失败：%r", exc)
            return
        if not routed:
            log.info("ACK 无法路由到 %s", short_node(peer_id))

    async def _route_own_envelope(self, envelope: dict, recipient_id: str) -> bool:
        """自己构造的信封：入队等待本秒窗口合并后泛洪给所有邻居，不直连目标。

        目标仅以 node_id（公钥）寻址，由网络中的中继节点逐跳转发抵达；
        发送方不为投递消息而主动建立到目标的直连。
        """
        self._remember_relay_hash(envelope_hash(envelope))
        alive = any(not conn.closed for conn in self._iter_connections())
        if alive:
            self._enqueue_relay(
                {"ttl": RELAY_TTL_DEFAULT, "hops": 0, "envelope": envelope}
            )
        return alive

    async def _try_direct_connect(self, peer_id: str, timeout: float = 6) -> None:
        base = self.max_connections
        hard_limit = None if base <= 0 else base + self.manual_burst
        if peer_id in self.connections or (
            hard_limit is not None
            and self._count_neighbors(outbound=True) >= hard_limit
        ):
            return
        endpoints = self.store.get_peer_endpoints(peer_id)
        if not endpoints:
            return
        with contextlib.suppress(Exception):
            await self.connect_endpoint(
                endpoints[0],
                expected_node_id=peer_id,
                timeout=timeout,
                priority=True,
            )

    # -- 发送 -----------------------------------------------------------

    def resolve_contact(self, query: str) -> dict:
        contacts_direct = self.store.get_contact(query)
        if contacts_direct:
            return contacts_direct
        matches = self.store.find_contacts(query)
        if not matches:
            raise DchatError(f"未找到联系人：{query}")
        if len(matches) > 1:
            names = ", ".join(
                f"{short_node(item['node_id'])}"
                + (f"({item['alias']})" if item.get("alias") else "")
                for item in matches[:6]
            )
            raise DchatError(f"匹配到多个联系人：{names}，请使用更完整的节点 ID")
        return matches[0]

    def export_received_file(
        self, peer_id: str, file_query: str, target_path: str
    ) -> dict:
        """把已接收的加密文件解密导出到指定路径。"""
        query = (file_query or "").strip()
        if not query:
            raise DchatError("文件 ID 不能为空")
        rows = self.store.list_files(
            peer_id=peer_id, direction="in", status="complete"
        )
        matches = [
            row
            for row in rows
            if row["file_id"].startswith(query) or row["name"] == query
        ]
        if not matches:
            raise DchatError("未找到对应的已接收文件")
        if len(matches) > 1:
            names = ", ".join(
                f"{row['name']}({row['file_id'][:12]})" for row in matches[:5]
            )
            raise DchatError(f"匹配到多个文件：{names}，请使用更完整的文件 ID")
        row = matches[0]
        path_text = row.get("path")
        if not path_text:
            raise DchatError("文件不存在或已被移动")
        base = (self.data_dir / "files").resolve()
        source = Path(path_text).resolve()
        if (
            not str(source).startswith(str(base) + os.sep)
            or not source.is_file()
        ):
            raise DchatError("文件不存在或路径无效")
        target = Path(target_path).expanduser()
        if target.exists():
            raise DchatError(f"目标文件已存在：{target}")
        decrypt_file_to_path(source, target, self.storage_key)
        return {
            "file_id": row["file_id"],
            "name": row["name"],
            "size": row["size"],
            "path": str(target),
        }

    async def send_text(self, peer_query: str, text: str) -> str:
        if not text:
            raise DchatError("消息不能为空")
        text = normalize_emoji_text(text, strict=True)
        if not text:
            raise DchatError("消息不能为空")
        avatar_b64 = avatar_base64_from_data_url(self.avatar)
        prefix = f"{AVATAR_TAG_PREFIX}{avatar_b64}]" if avatar_b64 else ""
        payload = (prefix + text).encode("utf-8")
        if len(payload) > MAX_TEXT_BYTES:
            suffix = "，含头像数据" if prefix else ""
            raise DchatError(
                f"消息过长（上限 {MAX_TEXT_BYTES // 1024} KiB{suffix}）"
            )
        contact = self.resolve_contact(peer_query)
        peer_id = contact["node_id"]
        peer_identity = contact_identity(contact)
        if peer_identity is None:
            raise DchatError(
                "尚未获取对方身份：请先连接对方，或在联系人详情中粘贴对方身份卡后再发消息"
            )

        envelope = await build_envelope_async(
            self.identity_file,
            self.node_id,
            peer_id,
            peer_identity["dh_pub"],
            CONTENT_TEXT,
            payload,
        )
        self.store.save_message(
            envelope["msg_id"],
            peer_id,
            "out",
            envelope["ts_ms"],
            CONTENT_TEXT,
            text,
            "pending",
            raw=json.dumps(envelope, ensure_ascii=False),
        )
        self._archive_offline_envelope(
            envelope, self.node_id, peer_id, kind="text", self_role="out"
        )
        pending_key = (peer_id, envelope["msg_id"])
        self._pending[pending_key] = {
            "peer_id": peer_id,
            "envelope": envelope,
            "peer_identity": peer_identity,
            "payload": payload,
            "meta": {},
            "content_type": CONTENT_TEXT,
            "done": False,
        }
        try:
            routed = await self._route_own_envelope(envelope, peer_id)
        except Exception as exc:
            self._pending.pop(pending_key, None)
            self.store.update_message_status(
                envelope["msg_id"], "failed", peer_id=peer_id
            )
            raise DchatError(f"发送失败：{exc}") from exc
        if not routed:
            self._pending.pop(pending_key, None)
            self.store.update_message_status(
                envelope["msg_id"], "failed", peer_id=peer_id
            )
            raise DchatError(
                f"{short_node(peer_id)} 不可达：没有直连，也没有可用的中继节点"
            )
        self._spawn(self._retry_loop(envelope["msg_id"], peer_id))
        return envelope["msg_id"]

    # -- 群聊 v2 --------------------------------------------------------

    def _group2_verified_state(self, group: dict) -> Optional[dict]:
        text = group.get("state_json") or ""
        if not text:
            return None
        try:
            state = json.loads(text)
            return verify_group2_state(
                state, group["group_id"], group["owner_id"]
            )
        except Exception:
            log.warning("群 %s 名册无法解析", short_node(group["group_id"]))
            return None

    def _group2_owner_identity(self, group: dict) -> Optional[dict]:
        text = group.get("owner_identity") or ""
        if text:
            try:
                card = json.loads(text)
                if check_identity_record(card):
                    return card
            except Exception:
                pass
        contact = self.store.get_contact(group["owner_id"])
        return contact_identity(contact) if contact else None

    def _group2_member_dh_pubs(self, verified: dict) -> dict[str, str]:
        result: dict[str, str] = {}
        for item in verified["members"]:
            if item["id"] == self.node_id:
                continue
            if item.get("dh_pub"):
                result[item["id"]] = item["dh_pub"]
        return result

    def _group2_view(self, group_id: str) -> Optional[dict]:
        group = self.store.get_group2(group_id)
        if group is None:
            return None
        verified = self._group2_verified_state(group)
        owner_identity = (
            verified["owner_identity"]
            if verified is not None
            else self._group2_owner_identity(group)
        )
        members = []
        for entry in self.store.list_group2_members(group_id):
            member_id = entry["member_id"]
            contact = self.store.get_contact(member_id)
            members.append(
                {
                    "node_id": member_id,
                    "alias": "我"
                    if member_id == self.node_id
                    else ((contact or {}).get("alias") or ""),
                    "is_owner": member_id == group["owner_id"],
                }
            )
        if not members and group["owner_id"] != self.node_id:
            owner_contact = self.store.get_contact(group["owner_id"])
            members.append(
                {
                    "node_id": group["owner_id"],
                    "alias": (owner_contact or {}).get("alias") or "",
                    "is_owner": True,
                }
            )
        owner_contact = (
            self.store.get_contact(group["owner_id"])
            if group["owner_id"] != self.node_id
            else None
        )
        owner_alias = (
            "我"
            if group["owner_id"] == self.node_id
            else ((owner_contact or {}).get("alias") or short_node(group["owner_id"]))
        )
        owner_fp = (
            fingerprint_from_sign_pub(owner_identity["sign_pub"])
            if owner_identity
            else ""
        )
        last = self.store.last_group2_message(group_id)
        last_body = (last or {}).get("body") or ""
        last_preview = emoji_preview_text(last_body)
        if len(last_preview) > 240:
            last_preview = last_preview[:240] + "…"
        return {
            "node_id": group2_conv_id(group_id),
            "group_id": group_id,
            "name": group["name"],
            "alias": group["name"],
            "owner_id": group["owner_id"],
            "owner_alias": owner_alias,
            "owner_fingerprint": owner_fp,
            "version": int(group["version"]),
            "status": group["status"],
            "is_owner": group["owner_id"] == self.node_id,
            "members": members,
            "member_count": int(group.get("member_count") or len(members)),
            "muted": bool(group.get("muted")),
            "pending": group["status"] in ("invited", "joining"),
            "last_message": last_preview,
            "last_message_ts": int((last or {}).get("ts_ms") or 0),
            "is_group": True,
            "avatar": "",
        }

    def set_group2_muted(self, group_id: str, muted: bool) -> dict:
        group = self.store.get_group2(group_id)
        if group is None:
            raise DchatError("群聊不存在")
        self.store.set_group2_muted(group_id, bool(muted))
        self.emit("group2_updated", group_id=group_id)
        return {"group_id": group_id, "muted": bool(muted)}

    async def create_group2(self, name: str) -> dict:
        name = (name or "").strip()
        if not name:
            raise DchatError("群名称不能为空")
        if len(name) > MAX_GROUP2_NAME_CHARS:
            raise DchatError(f"群名称不能超过 {MAX_GROUP2_NAME_CHARS} 个字符")
        async with self._group2_lock:
            if self.store.count_group2_used() >= MAX_GROUP2_GROUPS:
                raise DchatError("群数量已达上限")
            nonce = new_group2_nonce()
            group_id = derive_group2_id(
                self.identity.get("sign_pub") or "", nonce
            )
            if not group_id:
                raise DchatError("群 ID 生成失败")
            while self.store.get_group2(group_id) is not None:
                nonce = new_group2_nonce()
                group_id = derive_group2_id(
                    self.identity.get("sign_pub") or "", nonce
                )
                if not group_id:
                    raise DchatError("群 ID 生成失败")
            state = build_group2_state(
                self.identity_file,
                group_id,
                name,
                1,
                "active",
                [self.identity],
                nonce,
            )
            verified = verify_group2_state(state)
            state_json = json.dumps(state, ensure_ascii=False, sort_keys=True)
            self.store.set_group2_state(
                group_id,
                name,
                self.node_id,
                1,
                "active",
                state_json,
                verified["members"],
                json.dumps(
                    self.identity, ensure_ascii=False, sort_keys=True
                ),
                len(verified["members"]),
                nonce=nonce,
            )
        self.emit("group2_updated", group_id=group_id)
        return self._group2_view(group_id) or {}

    async def invite_group2_member(self, group_id: str, member_id: str) -> dict:
        group = self.store.get_group2(group_id)
        if (
            group is None
            or group["status"] != "active"
            or group["owner_id"] != self.node_id
        ):
            raise DchatError("只有群主可以邀请成员")
        if not isinstance(member_id, str) or NODE_ID_RE.match(member_id) is None:
            raise DchatError("成员 ID 无效")
        if member_id == self.node_id or self.store.get_group2_member(
            group_id, member_id
        ):
            raise DchatError("该成员已在群中")
        contact = self.store.get_contact(member_id)
        identity = contact_identity(contact) if contact else None
        if identity is None:
            raise DchatError("需要先添加对方为联系人并获取身份")
        if not identity_has_cap(identity, CAP_GROUP2):
            raise DchatError("对方版本不支持新群聊，请先升级")
        if not group2_member_card_fits(identity):
            raise DchatError("对方身份信息过大，无法加入群聊")
        verified = self._group2_verified_state(group)
        if verified is None:
            raise DchatError("群名册状态异常")
        if len(verified["members"]) >= MAX_GROUP2_MEMBERS:
            raise DchatError(f"群成员上限为 {MAX_GROUP2_MEMBERS} 人")
        expires_ms = now_ms() + GROUP2_INVITE_TTL_MS
        self.store.save_group2_invite(
            group_id,
            member_id,
            json.dumps(identity, ensure_ascii=False, sort_keys=True),
            expires_ms,
        )
        payload = {
            "v": GROUP2_PROTOCOL_VERSION,
            "type": "group2",
            "action": "invite",
            "group_id": group_id,
            "name": group["name"],
            "owner_id": self.node_id,
            "nonce": group.get("nonce") or verified["nonce"],
            "version": int(group["version"]),
            "member_count": len(verified["members"]),
        }
        sent = await self._group2_send_json_to_identity(
            member_id, identity.get("dh_pub") or "", payload
        )
        if not sent:
            raise DchatError("邀请发送失败：当前没有可用连接")
        self.emit("group2_updated", group_id=group_id)
        return self._group2_view(group_id) or {}

    async def join_group2(self, group_id: str) -> dict:
        group = self.store.get_group2(group_id)
        if group is None:
            raise DchatError("群聊不存在")
        if group["status"] not in ("invited", "joining"):
            raise DchatError("当前群状态无法加入")
        owner_identity = self._group2_owner_identity(group)
        if owner_identity is None or not identity_has_cap(
            owner_identity, CAP_GROUP2
        ):
            raise DchatError("群主版本不支持新群聊")
        self.store.set_group2_status(group_id, "joining")
        self._group2_join_retry[group_id] = {
            "next": time.monotonic(),
            "backoff": GROUP2_JOIN_RETRY_INITIAL_SECONDS,
            "attempts": 0,
        }
        self.emit("group2_updated", group_id=group_id)
        await self._group2_send_join(group)
        return self._group2_view(group_id) or {}

    async def decline_group2(self, group_id: str) -> dict:
        group = self.store.get_group2(group_id)
        if group is None:
            return {}
        if group["status"] not in ("invited", "joining"):
            raise DchatError("当前群状态无法拒绝")
        owner_identity = self._group2_owner_identity(group)
        if owner_identity is not None:
            await self._group2_send_json_to_identity(
                group["owner_id"],
                owner_identity.get("dh_pub") or "",
                {
                    "v": GROUP2_PROTOCOL_VERSION,
                    "type": "group2",
                    "action": "decline",
                    "group_id": group_id,
                },
            )
        self.store.delete_group2(group_id)
        self._group2_join_retry.pop(group_id, None)
        self.emit("group2_removed", group_id=group_id, name=group["name"])
        return {}

    async def leave_group2(self, group_id: str) -> dict:
        group = self.store.get_group2(group_id)
        if group is None:
            raise DchatError("群聊不存在")
        if group["owner_id"] == self.node_id:
            return await self.disband_group2(group_id)
        if group["status"] not in ("active", "joining"):
            raise DchatError("当前群状态无法退出")
        owner_identity = self._group2_owner_identity(group)
        if owner_identity is not None:
            await self._group2_send_json_to_identity(
                group["owner_id"],
                owner_identity.get("dh_pub") or "",
                {
                    "v": GROUP2_PROTOCOL_VERSION,
                    "type": "group2",
                    "action": "leave",
                    "group_id": group_id,
                },
            )
        self.store.set_group2_status(group_id, "left")
        self._group2_join_retry.pop(group_id, None)
        self.emit("group2_removed", group_id=group_id, name=group["name"])
        return {}

    async def disband_group2(self, group_id: str) -> dict:
        async with self._group2_lock:
            group = self.store.get_group2(group_id)
            if (
                group is None
                or group["status"] != "active"
                or group["owner_id"] != self.node_id
            ):
                raise DchatError("只有群主可以解散群聊")
            verified = self._group2_verified_state(group)
            if verified is None:
                raise DchatError("群名册状态异常")
            cards = [item["identity"] for item in verified["members"]]
            version = int(group["version"]) + 1
            state = build_group2_state(
                self.identity_file,
                group_id,
                group["name"],
                version,
                "dissolved",
                cards,
                group.get("nonce") or verified["nonce"],
            )
            verified_new = verify_group2_state(state)
            state_json = json.dumps(state, ensure_ascii=False, sort_keys=True)
            self.store.set_group2_state(
                group_id,
                group["name"],
                self.node_id,
                version,
                "dissolved",
                state_json,
                verified_new["members"],
                json.dumps(
                    verified_new["owner_identity"],
                    ensure_ascii=False,
                    sort_keys=True,
                ),
                len(verified_new["members"]),
                nonce=group.get("nonce") or verified["nonce"],
            )
            self.store.save_group2_tombstone(
                group_id, "", "dissolved", version, state_json
            )
        await self._group2_broadcast_state(group_id, state, verified_new)
        self.emit("group2_dissolved", group_id=group_id, name=group["name"])
        return {}

    async def remove_group2_member(self, group_id: str, member_id: str) -> dict:
        async with self._group2_lock:
            group = self.store.get_group2(group_id)
            if (
                group is None
                or group["status"] != "active"
                or group["owner_id"] != self.node_id
            ):
                raise DchatError("只有群主可以移除成员")
            if member_id == self.node_id:
                raise DchatError("不能移除群主")
            verified = self._group2_verified_state(group)
            if verified is None:
                raise DchatError("群名册状态异常")
            target = next(
                (item for item in verified["members"] if item["id"] == member_id),
                None,
            )
            if target is None:
                raise DchatError("成员不存在")
            cards = [
                item["identity"]
                for item in verified["members"]
                if item["id"] != member_id
            ]
            version = int(group["version"]) + 1
            state = build_group2_state(
                self.identity_file,
                group_id,
                group["name"],
                version,
                "active",
                cards,
                group.get("nonce") or verified["nonce"],
            )
            verified_new = verify_group2_state(state)
            state_json = json.dumps(state, ensure_ascii=False, sort_keys=True)
            self.store.set_group2_state(
                group_id,
                group["name"],
                self.node_id,
                version,
                "active",
                state_json,
                verified_new["members"],
                json.dumps(
                    verified_new["owner_identity"],
                    ensure_ascii=False,
                    sort_keys=True,
                ),
                len(verified_new["members"]),
                nonce=group.get("nonce") or verified["nonce"],
            )
            self.store.save_group2_tombstone(
                group_id,
                member_id,
                "removed",
                version,
                json.dumps(
                    {
                        "group_id": group_id,
                        "name": group["name"],
                        "version": version,
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                ),
            )
            self.store.delete_group2_invite(group_id, member_id)
        await self._group2_broadcast_state(group_id, state, verified_new)
        await self._group2_send_json_to_identity(
            member_id,
            target.get("dh_pub") or "",
            {
                "v": GROUP2_PROTOCOL_VERSION,
                "type": "group2",
                "action": "removed",
                "group_id": group_id,
                "name": group["name"],
                "version": version,
            },
        )
        self.emit("group2_updated", group_id=group_id)
        return self._group2_view(group_id) or {}

    async def send_group2_text(self, group_id: str, text: str) -> dict:
        text = normalize_emoji_text(text or "", strict=True)
        if not text:
            raise DchatError("消息不能为空")
        if len(text.encode("utf-8")) > GROUP2_MAX_TEXT_BYTES:
            raise DchatError(
                f"群消息过长（上限 {GROUP2_MAX_TEXT_BYTES // 1024} KiB）"
            )
        group = self.store.get_group2(group_id)
        if group is None or group["status"] != "active":
            raise DchatError("群聊不存在或不可用")
        verified = self._group2_verified_state(group)
        if verified is None:
            raise DchatError("群名册状态异常")
        if not any(item["id"] == self.node_id for item in verified["members"]):
            raise DchatError("你不在该群聊中")
        dh_pubs = self._group2_member_dh_pubs(verified)
        if not dh_pubs:
            raise DchatError("群内没有其他可发送成员")
        envelope = await build_group2_envelope_async(
            self.identity_file,
            self.node_id,
            group_id,
            int(group["version"]),
            CONTENT_GROUP2,
            text.encode("utf-8"),
            dh_pubs,
        )
        if not self.store.save_group2_message(
            envelope["msg_id"],
            group_id,
            self.node_id,
            "out",
            int(group["version"]),
            envelope["ts_ms"],
            text,
            "pending",
        ):
            raise DchatError("群消息写入失败")
        deliveries = []
        for item in verified["members"]:
            if item["id"] == self.node_id:
                continue
            deliveries.append(
                (
                    item["id"],
                    "pending" if item["id"] in dh_pubs else "skipped",
                )
            )
        self.store.save_group2_deliveries(
            envelope["msg_id"], group_id, deliveries
        )
        delivery = self.store.group2_delivery_summary(
            envelope["msg_id"], group_id
        )
        if not await self._route_own_envelope(envelope, group_id):
            self.store.update_group2_message_status(
                envelope["msg_id"], "failed", group_id, self.node_id
            )
            raise DchatError("没有可用连接，无法发送群消息")
        self.emit(
            "message",
            node_id=group2_conv_id(group_id),
            group_id=group_id,
            sender_id=self.node_id,
            direction="out",
            status="pending",
            alias=group["name"],
            muted=bool(group.get("muted")),
            msg_id=envelope["msg_id"],
            ts_ms=envelope["ts_ms"],
            text=text,
            version=int(group["version"]),
            content_type=CONTENT_TEXT,
            delivery=delivery,
        )
        return {
            "node_id": group2_conv_id(group_id),
            "msg_id": envelope["msg_id"],
            "ts_ms": envelope["ts_ms"],
            "status": "pending",
            "version": int(group["version"]),
            "delivery": delivery,
        }

    def _group2_dh_pub_for_peer(
        self, peer_id: str, group: Optional[dict] = None
    ) -> str:
        conn = self.connections.get(peer_id)
        if conn is not None and conn.identity is not None:
            dh_pub = conn.identity.get("dh_pub")
            if isinstance(dh_pub, str) and dh_pub:
                return dh_pub
        contact = self.store.get_contact(peer_id)
        identity = contact_identity(contact) if contact else None
        if identity is not None and identity.get("dh_pub"):
            return identity.get("dh_pub") or ""
        if group is not None:
            owner_identity = self._group2_owner_identity(group)
            if group["owner_id"] == peer_id and owner_identity:
                return owner_identity.get("dh_pub") or ""
            member = self.store.get_group2_member(group["group_id"], peer_id)
            if member is not None:
                return member.get("dh_pub") or ""
        return ""

    async def _group2_send_json_to_identity(
        self, peer_id: str, dh_pub: str, payload: dict
    ) -> bool:
        if not isinstance(dh_pub, str) or not dh_pub:
            return False
        try:
            envelope = await build_envelope_async(
                self.identity_file,
                self.node_id,
                peer_id,
                dh_pub,
                CONTENT_JSON,
                json.dumps(payload, ensure_ascii=False, sort_keys=True).encode(
                    "utf-8"
                ),
            )
            return await self._route_own_envelope(envelope, peer_id)
        except DchatError as exc:
            log.warning("群控制消息发送失败：%s", exc)
            return False

    async def _group2_send_state_dm(
        self, peer_id: str, dh_pub: str, state: dict
    ) -> bool:
        if not isinstance(dh_pub, str) or not dh_pub:
            return False
        try:
            envelope = await build_envelope_async(
                self.identity_file,
                self.node_id,
                peer_id,
                dh_pub,
                CONTENT_GROUP2_STATE,
                json.dumps(state, ensure_ascii=False, sort_keys=True).encode(
                    "utf-8"
                ),
            )
            return await self._route_own_envelope(envelope, peer_id)
        except DchatError as exc:
            log.warning("群名册补发失败：%s", exc)
            return False

    async def _group2_send_join(self, group: dict) -> bool:
        owner_identity = self._group2_owner_identity(group)
        if owner_identity is None:
            return False
        payload = {
            "v": GROUP2_PROTOCOL_VERSION,
            "type": "group2",
            "action": "sync",
            "items": [
                {
                    "group_id": group["group_id"],
                    "version": int(group["version"]),
                    "join": True,
                }
            ],
        }
        return await self._group2_send_json_to_identity(
            group["owner_id"],
            owner_identity.get("dh_pub") or "",
            payload,
        )

    def _start_group2_sync(self, group_id: str) -> None:
        """异步补一次名册；request_group2_sync 内部已有 10 秒节流。"""
        try:
            self._spawn(self.request_group2_sync(group_id))
        except RuntimeError:
            return

    async def request_group2_sync(self, group_id: str) -> None:
        group = self.store.get_group2(group_id)
        if group is None or group["status"] not in ("active", "joining"):
            return
        now = time.monotonic()
        if now - self._group2_sync_last.get(group_id, 0.0) < GROUP2_SYNC_MIN_INTERVAL_SECONDS:
            return
        target = group["owner_id"]
        if group["status"] == "active" and target not in self.connections:
            for member_id in self.store.list_group2_member_ids(group_id):
                if member_id != self.node_id and member_id in self.connections:
                    target = member_id
                    break
        dh_pub = self._group2_dh_pub_for_peer(target, group)
        if not dh_pub:
            return
        payload = {
            "v": GROUP2_PROTOCOL_VERSION,
            "type": "group2",
            "action": "sync",
            "items": [
                {
                    "group_id": group_id,
                    "version": int(group["version"]),
                    "join": group["status"] == "joining",
                }
            ],
        }
        if await self._group2_send_json_to_identity(target, dh_pub, payload):
            self._group2_sync_last[group_id] = now

    async def _group2_sync_with_peer(self, peer_id: str) -> None:
        if self._stopping or peer_id == self.node_id:
            return
        now = time.monotonic()
        if now - self._group2_peer_sync_last.get(peer_id, 0.0) < GROUP2_SYNC_MIN_INTERVAL_SECONDS:
            return
        dh_pub = self._group2_dh_pub_for_peer(peer_id)
        if not dh_pub:
            return
        # 退群 DM 可能因对方离线而丢失：群主上线时补发一次 leave，避免群主名册长期保留自己。
        sent_leave = False
        for group in self.store.list_group2(("left",)):
            if group["owner_id"] != peer_id:
                continue
            if await self._group2_send_json_to_identity(
                peer_id,
                dh_pub,
                {
                    "v": GROUP2_PROTOCOL_VERSION,
                    "type": "group2",
                    "action": "leave",
                    "group_id": group["group_id"],
                },
            ):
                sent_leave = True
        items = []
        for group in self.store.list_group2(("active", "joining")):
            group_id = group["group_id"]
            if group["status"] == "joining":
                if group["owner_id"] == peer_id:
                    items.append(
                        {
                            "group_id": group_id,
                            "version": int(group["version"]),
                            "join": True,
                        }
                    )
                continue
            if peer_id == group["owner_id"] or self.store.get_group2_member(
                group_id, peer_id
            ):
                items.append(
                    {
                        "group_id": group_id,
                        "version": int(group["version"]),
                        "join": False,
                    }
                )
        if not items:
            if sent_leave:
                self._group2_peer_sync_last[peer_id] = now
            return
        dh_pub = self._group2_dh_pub_for_peer(peer_id)
        if not dh_pub:
            return
        payload = {
            "v": GROUP2_PROTOCOL_VERSION,
            "type": "group2",
            "action": "sync",
            "items": items[:MAX_GROUP2_GROUPS],
        }
        if await self._group2_send_json_to_identity(peer_id, dh_pub, payload):
            self._group2_peer_sync_last[peer_id] = now

    async def _group2_resend_pending_invites(self, peer_id: str) -> None:
        """被邀请人上线时补发未处理的群邀请（邀请只发一次，离线会丢）。"""
        if self._stopping or peer_id == self.node_id:
            return
        now = time.monotonic()
        for invite in self.store.list_group2_invites(peer_id):
            group_id = invite["group_id"]
            throttle_key = (group_id, peer_id)
            if now - self._group2_invite_resend_last.get(throttle_key, 0.0) < 60.0:
                continue
            group = self.store.get_group2(group_id)
            if (
                group is None
                or group["status"] != "active"
                or group["owner_id"] != self.node_id
            ):
                self.store.delete_group2_invite(group_id, peer_id)
                continue
            if int(invite.get("expires_ms") or 0) <= now_ms():
                self.store.delete_group2_invite(group_id, peer_id)
                continue
            if self.store.get_group2_member(group_id, peer_id) is not None:
                self.store.delete_group2_invite(group_id, peer_id)
                continue
            verified = self._group2_verified_state(group)
            if verified is None:
                continue
            dh_pub = self._group2_dh_pub_for_peer(peer_id, group)
            if not dh_pub:
                try:
                    dh_pub = str(json.loads(invite.get("identity_json") or "{}").get("dh_pub") or "")
                except Exception:
                    dh_pub = ""
            if not dh_pub:
                continue
            payload = {
                "v": GROUP2_PROTOCOL_VERSION,
                "type": "group2",
                "action": "invite",
                "group_id": group_id,
                "name": group["name"],
                "owner_id": self.node_id,
                "nonce": group.get("nonce") or verified["nonce"],
                "version": int(group["version"]),
                "member_count": len(verified["members"]),
            }
            if await self._group2_send_json_to_identity(peer_id, dh_pub, payload):
                self._group2_invite_resend_last[throttle_key] = now
                if len(self._group2_invite_resend_last) > 2048:
                    self._group2_invite_resend_last.clear()

    def _on_peer_online_group2(self, event: dict) -> None:
        peer_id = event.get("node_id")
        if not isinstance(peer_id, str) or not peer_id:
            return
        try:
            self._spawn(self._group2_sync_with_peer(peer_id))
            self._spawn(self._group2_resend_pending_invites(peer_id))
        except RuntimeError:
            return

    async def _group2_maintenance_loop(self) -> None:
        while True:
            await asyncio.sleep(GROUP2_MAINTENANCE_TICK_SECONDS)
            if self._stopping:
                return
            try:
                now_wall = now_ms()
                expired = self.store.cleanup_group2_pending(now_wall)
                for group_id in expired:
                    self._group2_join_retry.pop(group_id, None)
                    self.emit("group2_removed", group_id=group_id, name="")
                self.store.cleanup_group2_invites(now_wall)
                self.store.fail_stale_group2_messages(
                    now_wall - GROUP2_STALE_MESSAGE_MS
                )
                now = time.monotonic()
                for group in self.store.list_group2(("joining",)):
                    group_id = group["group_id"]
                    item = self._group2_join_retry.get(group_id)
                    if item is None:
                        item = {
                            "next": now,
                            "backoff": GROUP2_JOIN_RETRY_INITIAL_SECONDS,
                            "attempts": 0,
                        }
                        self._group2_join_retry[group_id] = item
                    if now < float(item.get("next") or 0):
                        continue
                    await self._group2_send_join(group)
                    backoff = float(
                        item.get("backoff") or GROUP2_JOIN_RETRY_INITIAL_SECONDS
                    )
                    item["next"] = time.monotonic() + backoff
                    item["attempts"] = int(item.get("attempts") or 0) + 1
                    item["backoff"] = min(
                        max(backoff * 2, GROUP2_JOIN_RETRY_INITIAL_SECONDS),
                        GROUP2_JOIN_RETRY_MAX_SECONDS,
                    )
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("群聊 v2 维护任务失败")

    async def _group2_broadcast_state(
        self, group_id: str, state: dict, verified: dict
    ) -> bool:
        dh_pubs = self._group2_member_dh_pubs(verified)
        if not dh_pubs:
            return True
        try:
            envelope = await build_group2_envelope_async(
                self.identity_file,
                self.node_id,
                group_id,
                verified["version"],
                CONTENT_GROUP2_CTRL,
                json.dumps(state, ensure_ascii=False, sort_keys=True).encode(
                    "utf-8"
                ),
                dh_pubs,
            )
            return await self._route_own_envelope(envelope, group_id)
        except DchatError as exc:
            log.warning("群名册广播失败：%s", exc)
            self.emit(
                "warning",
                message="群名册过大或无法广播，本次群状态未发送成功",
            )
            return False

    def _group2_decrypt_payload(self, info: dict) -> Optional[bytes]:
        try:
            wraps = b64d(info["meta"]["wraps"])
        except Exception:
            return None
        if not wraps or len(wraps) % GROUP2_WRAP_BYTES:
            return None
        try:
            pairwise_key = derive_message_key(
                self.identity_file["dh_priv"],
                info["identity"]["dh_pub"],
                info["from_id"],
                self.node_id,
            )
        except Exception:
            return None
        content_key = None
        for offset in range(0, len(wraps), GROUP2_WRAP_BYTES):
            chunk = wraps[offset : offset + GROUP2_WRAP_BYTES]
            try:
                content_key = AESGCM(pairwise_key).decrypt(
                    chunk[:12], chunk[12:], info["wrap_aad"]
                )
                break
            except InvalidTag:
                continue
        if content_key is None or len(content_key) != 32:
            return None
        try:
            return AESGCM(content_key).decrypt(
                info["nonce"], info["ciphertext"], info["body_aad"]
            )
        except InvalidTag:
            return None

    async def _apply_group2_state(
        self, raw_state: Any, sender_id: str, via: str
    ) -> None:
        try:
            verified = verify_group2_state(raw_state)
        except Exception as exc:
            raise ProtocolError("群名册验证失败") from exc
        group_id = verified["group_id"]
        group = self.store.get_group2(group_id)
        if group is None:
            return
        if group["owner_id"] != verified["owner_id"]:
            return
        if verified["version"] <= int(group["version"]):
            return
        if group["status"] == "dissolved":
            return
        if group["status"] in ("left", "removed") and verified["status"] == "active":
            return
        member_ids = {item["id"] for item in verified["members"]}
        self_member = next(
            (item for item in verified["members"] if item["id"] == self.node_id),
            None,
        )
        if self_member is not None:
            if (
                self_member["sign_pub"] != self.identity.get("sign_pub")
                or self_member["dh_pub"] != self.identity.get("dh_pub")
            ):
                raise ProtocolError("群名册中的本机身份不一致")
        state_json = json.dumps(raw_state, ensure_ascii=False, sort_keys=True)
        owner_identity_json = json.dumps(
            verified["owner_identity"], ensure_ascii=False, sort_keys=True
        )
        if verified["status"] == "dissolved":
            if self_member is None:
                return
            self.store.set_group2_state(
                group_id,
                verified["name"],
                verified["owner_id"],
                verified["version"],
                "dissolved",
                state_json,
                verified["members"],
                owner_identity_json,
                len(verified["members"]),
                nonce=verified["nonce"],
            )
            self.store.save_group2_tombstone(
                group_id, "", "dissolved", verified["version"], state_json
            )
            self._group2_join_retry.pop(group_id, None)
            self.emit(
                "group2_dissolved",
                group_id=group_id,
                name=verified["name"],
            )
            return
        if self_member is None:
            if group["status"] == "active":
                self.store.set_group2_state(
                    group_id,
                    verified["name"],
                    verified["owner_id"],
                    verified["version"],
                    "removed",
                    state_json,
                    verified["members"],
                    owner_identity_json,
                    len(verified["members"]),
                    nonce=verified["nonce"],
                )
                self._group2_join_retry.pop(group_id, None)
                self.emit(
                    "group2_removed",
                    group_id=group_id,
                    name=verified["name"],
                )
            return
        self.store.set_group2_state(
            group_id,
            verified["name"],
            verified["owner_id"],
            verified["version"],
            "active",
            state_json,
            verified["members"],
            owner_identity_json,
            len(verified["members"]),
            nonce=verified["nonce"],
        )
        self._group2_join_retry.pop(group_id, None)
        self.emit("group2_updated", group_id=group_id)

    # -- 文件发送 -------------------------------------------------------

    async def send_file(
        self,
        peer_query: str,
        path: str,
        display_name: Optional[str] = None,
        remove_after: bool = False,
    ) -> dict:
        """按 [files=...] 分片发送文件；返回后由后台任务继续发送剩余分片。"""
        source = Path(path)
        try:
            if not source.is_file():
                raise DchatError("文件不存在")
            size = source.stat().st_size
        except OSError as exc:
            raise DchatError(f"无法读取文件：{exc}") from exc
        if size <= 0:
            raise DchatError("不能发送空文件")
        if size > MAX_FILE_BYTES:
            raise DchatError(
                f"文件过大（上限 {MAX_FILE_BYTES // 1024 // 1024} MiB）"
            )
        contact = self.resolve_contact(peer_query)
        peer_id = contact["node_id"]
        peer_identity = contact_identity(contact)
        if peer_identity is None:
            raise DchatError(
                "尚未获取对方身份：请先连接对方，或在联系人详情中粘贴对方身份卡后再发送文件"
            )
        if not any(not conn.closed for conn in self.connections.values()):
            raise DchatError("当前没有可用连接，无法发送文件")
        name = sanitize_filename(display_name or source.name)
        digest = hashlib.sha256()
        try:
            with source.open("rb") as handle:
                while True:
                    block = handle.read(1024 * 1024)
                    if not block:
                        break
                    digest.update(block)
        except OSError as exc:
            raise DchatError(f"读取文件失败：{exc}") from exc
        file_id = digest.hexdigest()
        key = (peer_id, file_id)
        if key in self._outgoing_files or key in self._outgoing_claims:
            raise DchatError("该文件正在发送中，请等待当前传输完成")
        # 图片/视频发送后保留一份加密副本；临时文件 + 原子替换，失败不破坏已有副本
        local_path = source
        preview_ready = False
        self._outgoing_claims.add(key)
        try:
            suffix = Path(name).suffix.lower()
            if suffix in INLINE_MEDIA_MIME_TYPES:
                saved = self.data_dir / "files" / peer_id / f"{file_id}.foc"
                expected_size = (
                    size
                    + len(LOCAL_FILE_MAGIC)
                    + LOCAL_FILE_NONCE_BYTES
                    + LOCAL_FILE_TAG_BYTES
                )
                try:
                    if not (
                        saved.is_file()
                        and saved.stat().st_size == expected_size
                        and is_encrypted_file(saved)
                    ):
                        tmp_path = saved.with_name(f".{file_id}.copy.tmp")
                        try:
                            await asyncio.to_thread(
                                encrypt_file_from_parts,
                                [source],
                                tmp_path,
                                self.storage_key,
                            )
                            os.replace(tmp_path, saved)
                        finally:
                            with contextlib.suppress(OSError):
                                if tmp_path.exists():
                                    tmp_path.unlink()
                    local_path = saved
                    preview_ready = True
                except Exception:  # noqa: BLE001
                    log.exception("保存发送图片副本失败，仍继续发送")
        finally:
            self._outgoing_claims.discard(key)
        total = (size + FILE_CHUNK_BYTES - 1) // FILE_CHUNK_BYTES
        ts = now_ms()
        anchor_msg_id = random_msg_id()
        # 每次发送都创建独立记录（主键含 msg_id），同一文件重发不会覆盖旧消息
        self.store.save_file(
            file_id,
            peer_id,
            "out",
            name,
            size,
            file_id,
            "sending",
            str(local_path),
            anchor_msg_id,
            ts,
            total,
            0,
        )
        self.store.save_message(
            anchor_msg_id,
            peer_id,
            "out",
            ts,
            CONTENT_TEXT,
            f"[文件] {name}",
            "pending",
        )
        self._outgoing_files[key] = {
            "peer_id": peer_id,
            "file_id": file_id,
            "name": name,
            "size": size,
            "total": total,
            "acked": 0,
            "msg_id": anchor_msg_id,
            "source": str(source),
            "preview": preview_ready,
        }
        self.emit(
            "file_progress",
            node_id=peer_id,
            file_id=file_id,
            msg_id=anchor_msg_id,
            name=name,
            size=size,
            direction="out",
            status="sending",
            chunks_done=0,
            chunks_total=total,
            preview=preview_ready,
        )
        self._spawn(
            self._file_send_loop(
                peer_id,
                peer_identity,
                file_id,
                source,
                name,
                size,
                total,
                anchor_msg_id,
                remove_after,
            )
        )
        return {
            "file_id": file_id,
            "msg_id": anchor_msg_id,
            "name": name,
            "size": size,
            "chunks_total": total,
            "status": "sending",
            "direction": "out",
            "preview": preview_ready,
        }

    async def _file_send_loop(
        self,
        peer_id: str,
        peer_identity: dict,
        file_id: str,
        source: Path,
        name: str,
        size: int,
        total: int,
        anchor_msg_id: str,
        remove_after: bool,
    ) -> None:
        key = (peer_id, file_id)
        # 预计算队列：生产者先把后续分片的 PoW 与信封算好，ACK 到达后
        # 调度器可以直接投递下一片，不再把挖矿时间叠加进每片往返延迟。
        queue: asyncio.Queue = asyncio.Queue(maxsize=FILE_SEND_PRECOMPUTE)
        ack_event = asyncio.Event()
        info = self._outgoing_files.get(key)
        if info is not None:
            info["ack_event"] = ack_event
        producer = asyncio.create_task(
            self._file_chunk_producer(
                key,
                peer_id,
                peer_identity,
                file_id,
                source,
                name,
                size,
                total,
                anchor_msg_id,
                queue,
            )
        )
        try:
            await self._file_chunk_dispatcher(
                key,
                peer_id,
                peer_identity,
                file_id,
                anchor_msg_id,
                total,
                queue,
                ack_event,
            )
            if key not in self._outgoing_files or self._stopping:
                producer.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await producer
        except asyncio.CancelledError:
            producer.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await producer
            self._fail_outgoing_file(peer_id, file_id, "程序退出，传输中断")
            raise
        except Exception as exc:
            producer.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await producer
            log.info("文件 %s 发送失败：%r", file_id, exc)
            self._fail_outgoing_file(peer_id, file_id, str(exc))
        finally:
            info = self._outgoing_files.get(key)
            if info is not None:
                info.pop("ack_event", None)
            if remove_after:
                with contextlib.suppress(OSError):
                    source.unlink()

    async def _file_chunk_producer(
        self,
        key: tuple[str, str],
        peer_id: str,
        peer_identity: dict,
        file_id: str,
        source: Path,
        name: str,
        size: int,
        total: int,
        anchor_msg_id: str,
        queue: asyncio.Queue,
    ) -> None:
        """按顺序读取文件并预计算分片信封；队列满时阻塞等待调度器消费。"""
        try:
            with source.open("rb") as handle:
                for index in range(total):
                    if self._stopping or key not in self._outgoing_files:
                        with contextlib.suppress(Exception):
                            await queue.put(("abort", None))
                        return
                    data = handle.read(FILE_CHUNK_BYTES)
                    if not data:
                        raise DchatError("读取文件时提前结束")
                    text = build_file_tag(
                        {
                            "v": 1,
                            "id": file_id,
                            "n": name,
                            "s": size,
                            "i": index,
                            "t": total,
                            "d": b64e(data),
                        }
                    )
                    payload = text.encode("utf-8")
                    if len(payload) > MAX_TEXT_BYTES:
                        raise DchatError("文件分片超过单条消息上限")
                    envelope = await build_envelope_async(
                        self.identity_file,
                        self.node_id,
                        peer_id,
                        peer_identity["dh_pub"],
                        CONTENT_TEXT,
                        payload,
                        msg_id=anchor_msg_id if index == 0 else None,
                    )
                    if self._stopping or key not in self._outgoing_files:
                        with contextlib.suppress(Exception):
                            await queue.put(("abort", None))
                        return
                    if index == 0:
                        # 首片信封就是文件索引的签名证明
                        self._archive_offline_file_index(
                            "out",
                            peer_id,
                            file_id,
                            anchor_msg_id,
                            name,
                            size,
                            int(envelope["ts_ms"]),
                            total,
                            envelope,
                        )
                    await queue.put(
                        (
                            "chunk",
                            {
                                "index": index,
                                "envelope": envelope,
                                "payload": payload,
                            },
                        )
                    )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            with contextlib.suppress(Exception):
                await queue.put(("error", exc))
            raise

    async def _file_chunk_dispatcher(
        self,
        key: tuple[str, str],
        peer_id: str,
        peer_identity: dict,
        file_id: str,
        anchor_msg_id: str,
        total: int,
        queue: asyncio.Queue,
        ack_event: asyncio.Event,
    ) -> None:
        """消费预计算队列；在途分片数未满时立即投递下一片。"""
        sent = 0
        while sent < total:
            kind, item = await queue.get()
            if kind == "abort":
                return
            if kind == "error":
                raise item
            while True:
                if self._stopping or key not in self._outgoing_files:
                    return
                inflight = sum(
                    1
                    for pending in self._pending.values()
                    if pending.get("file_id") == file_id
                )
                if inflight < FILE_SEND_INFLIGHT:
                    break
                ack_event.clear()
                # clear 后重新统计，避免 ACK 恰好落在 clear 之前丢失唤醒
                inflight = sum(
                    1
                    for pending in self._pending.values()
                    if pending.get("file_id") == file_id
                )
                if inflight < FILE_SEND_INFLIGHT:
                    break
                try:
                    await asyncio.wait_for(ack_event.wait(), timeout=0.5)
                except asyncio.TimeoutError:
                    pass
            if self._stopping or key not in self._outgoing_files:
                return
            envelope = item["envelope"]
            pending_key = (peer_id, envelope["msg_id"])
            self._pending[pending_key] = {
                "peer_id": peer_id,
                "envelope": envelope,
                "peer_identity": peer_identity,
                "payload": item["payload"],
                "meta": {},
                "content_type": CONTENT_TEXT,
                "done": False,
                "file_id": file_id,
            }
            try:
                routed = await self._route_own_envelope(envelope, peer_id)
            except Exception as exc:
                self._pending.pop(pending_key, None)
                raise DchatError("没有可用连接，文件发送中断") from exc
            if not routed:
                self._pending.pop(pending_key, None)
                raise DchatError("没有可用连接，文件发送中断")
            self._spawn(self._retry_loop(envelope["msg_id"], peer_id))
            sent += 1

    def _file_chunk_acked(self, peer_id: str, file_id: str) -> None:
        key = (peer_id, file_id)
        info = self._outgoing_files.get(key)
        if info is None:
            return
        info["acked"] = min(info["total"], info["acked"] + 1)
        ack_event = info.get("ack_event")
        if ack_event is not None:
            # 唤醒调度器：在途名额已释放，可以立即投递下一片预计算分片
            ack_event.set()
        done = info["acked"]
        status = "complete" if done >= info["total"] else "sending"
        self.store.update_file(
            file_id, peer_id, "out", status=status, chunks_done=done,
            for_msg_id=info["msg_id"],
        )
        if status == "complete":
            self._outgoing_files.pop(key, None)
            self.store.update_file(
                file_id, peer_id, "out", status="complete", chunks_done=info["total"],
                for_msg_id=info["msg_id"],
            )
        self.emit(
            "file_progress",
            node_id=peer_id,
            file_id=file_id,
            msg_id=info["msg_id"],
            name=info["name"],
            size=info["size"],
            direction="out",
            status=status,
            chunks_done=done,
            chunks_total=info["total"],
            preview=bool(info.get("preview")),
        )
        if status == "complete":
            self.emit(
                "file",
                node_id=peer_id,
                file_id=file_id,
                msg_id=info["msg_id"],
                name=info["name"],
                size=info["size"],
                direction="out",
                status="complete",
                chunks_done=info["total"],
                chunks_total=info["total"],
                preview=bool(info.get("preview")),
            )

    def _fail_outgoing_file(
        self, peer_id: str, file_id: str, reason: str = ""
    ) -> None:
        key = (peer_id, file_id)
        info = self._outgoing_files.pop(key, None)
        if info is None:
            return
        ack_event = info.get("ack_event")
        if ack_event is not None:
            # 唤醒正在等待在途名额的调度器/生产者，尽快结束本轮发送
            ack_event.set()
        self.store.update_file(
            file_id, peer_id, "out", status="failed", error=reason or "发送失败",
            for_msg_id=info["msg_id"],
        )
        self.store.update_message_status(info["msg_id"], "failed", peer_id=peer_id)
        self.emit("send_failed", node_id=peer_id, msg_id=info["msg_id"])
        self.emit(
            "file",
            node_id=peer_id,
            file_id=file_id,
            msg_id=info["msg_id"],
            name=info["name"],
            size=info["size"],
            direction="out",
            status="failed",
            chunks_done=info["acked"],
            chunks_total=info["total"],
            error=reason,
            preview=bool(info.get("preview")),
        )

    def cancel_file_send(self, peer_id: str, file_id: str) -> dict:
        """取消正在发送的文件：停止后续分片，并把文件标记为已取消。"""
        key = (str(peer_id or ""), str(file_id or ""))
        info = self._outgoing_files.get(key)
        if info is None:
            raise DchatError("文件不在发送中")
        self._fail_outgoing_file(key[0], key[1], "已取消")
        return {
            "file_id": key[1],
            "msg_id": info["msg_id"],
            "status": "failed",
            "error": "已取消",
        }

    async def _retry_loop(self, msg_id: str, peer_id: str) -> None:
        pending_key = (peer_id, msg_id)
        for _ in range(PENDING_RETRY_ATTEMPTS):
            await asyncio.sleep(PENDING_RETRY_SECONDS)
            info = self._pending.get(pending_key)
            if info is None or info["done"]:
                return
            peer_identity = info["peer_identity"]
            refreshed = contact_identity(self.store.get_contact(peer_id))
            if refreshed is not None:
                peer_identity = refreshed
            try:
                retry_envelope = await build_envelope_async(
                    self.identity_file,
                    self.node_id,
                    peer_id,
                    peer_identity["dh_pub"],
                    info["content_type"],
                    info["payload"],
                    info.get("meta") or {},
                    msg_id=msg_id,
                )
            except DchatError as exc:
                log.warning("构造重试信封失败：%s", exc)
                continue
            info["envelope"] = retry_envelope
            try:
                routed = await self._route_own_envelope(retry_envelope, peer_id)
            except Exception:
                routed = False
            if routed:
                continue
        info = self._pending.pop(pending_key, None)
        if info is not None and not info["done"]:
            self.store.update_message_status(msg_id, "failed", peer_id=peer_id)
            self.emit("send_failed", node_id=peer_id, msg_id=msg_id)
            file_id = info.get("file_id")
            if file_id:
                self._fail_outgoing_file(peer_id, file_id, "文件分片重试失败")

    # -- 节点列表 -------------------------------------------------------

    async def _send_peer_list(self, conn: PeerConn) -> None:
        peers = []
        per_ip: dict[str, int] = {}
        for row in self.store.list_peers():
            node_id = row["node_id"]
            if node_id == self.node_id or node_id == conn.node_id:
                continue
            if row["fail_count"] >= MAX_DIAL_FAILURES:
                continue
            if not row.get("endpoint_trusted"):
                continue
            endpoints = row["endpoints_list"]
            if not endpoints:
                continue
            # 同一台服务器最多占 MAX_PEERS_PER_IP 个广播名额，
            # 避免一个 IP 用大量域名/公钥刷满别人的节点列表
            ip_key = row.get("ip_key") or ""
            if ip_key and per_ip.get(ip_key, 0) >= MAX_PEERS_PER_IP:
                continue
            # 不把回环/链路本地等对别人无意义的地址扩散出去；本机已知的私网
            # 端点仍会广播给同处私网的邻居，由接收方按来源再判断是否探测
            if not self._is_probeable_endpoint(endpoints[0], allow_private=True):
                continue
            peers.append(
                {
                    "node_id": node_id,
                    "endpoint": endpoints[0],
                    "last_seen_ms": row["last_seen_ms"],
                }
            )
            if ip_key:
                per_ip[ip_key] = per_ip.get(ip_key, 0) + 1
            if len(peers) >= MAX_PEER_LIST:
                break
        if conn.local_shadow:
            # 传输身份连接：节点列表也必须用它签名，否则对端按连接身份验签会失败
            from_id = self.transport_node_id
            sign_key = self.transport_identity_file["sign_priv"]
        else:
            from_id = self.node_id
            sign_key = self.identity_file["sign_priv"]
        message = {
            "v": PROTOCOL_VERSION,
            "kind": "peer_list",
            "from_id": from_id,
            "ts_ms": now_ms(),
            "peers": peers,
        }
        message["sig"] = sign_blob(sign_key, canonical(message))
        await conn.send_json(message)

    def _handle_peer_list(self, conn: PeerConn, message: dict) -> None:
        if conn.identity is None:
            raise ProtocolError("连接尚未完成认证")
        if message.get("v") != PROTOCOL_VERSION:
            raise ProtocolError("节点列表协议版本不支持")
        if message.get("from_id") != conn.node_id:
            raise ProtocolError("节点列表来源与连接身份不一致")
        unsigned = {k: v for k, v in message.items() if k != "sig"}
        if not verify_blob(
            conn.identity["sign_pub"], canonical(unsigned), str(message.get("sig", ""))
        ):
            raise ProtocolError("节点列表签名无效")
        ts_ms = message.get("ts_ms")
        if not isinstance(ts_ms, int) or abs(now_ms() - ts_ms) > GOSSIP_TS_WINDOW_MS:
            raise ProtocolError("节点列表时间无效")
        peers = message.get("peers")
        if not isinstance(peers, list):
            raise ProtocolError("节点列表格式错误")
        allow_private = self._is_private_host(conn.remote_ip)
        for entry in peers[:MAX_PEER_LIST]:
            if not isinstance(entry, dict):
                continue
            node_id = entry.get("node_id")
            endpoint = entry.get("endpoint")
            if not isinstance(node_id, str) or not NODE_ID_RE.match(node_id):
                continue
            if node_id == self.node_id or node_id == conn.node_id:
                continue
            if not isinstance(endpoint, str) or not endpoint:
                continue
            try:
                normalized = normalize_endpoint(endpoint)
            except DchatError:
                continue
            # 节点列表只作为“候选”：必须逐条实际连接并校验身份通过，
            # 才会写入本机节点表；连不上或身份不符的候选一律丢弃
            if node_id in self.connections:
                continue
            if self._is_peer_ignored(node_id):
                continue
            # 只测试尚未入库的新节点：已在节点库、已连接、冷却中的都跳过
            if self.store.get_peer(node_id) is not None:
                continue
            self._queue_peer_verification(
                conn, node_id, normalized, allow_private=allow_private
            )

    @staticmethod
    def _ip_limit_key(remote_ip: str) -> str:
        """同一服务器判定键：IPv4 用精确地址，IPv6 按 /64 聚合。"""
        text = (remote_ip or "").split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(text)
        except ValueError:
            return text
        if ip.version == 6:
            if ip.ipv4_mapped is not None:
                return str(ip.ipv4_mapped)
            try:
                return str(ipaddress.ip_network(f"{ip}/64", strict=False))
            except ValueError:
                return ip.compressed
        return str(ip)

    @staticmethod
    def _is_private_host(host: str) -> bool:
        try:
            ip = ipaddress.ip_address((host or "").split("%", 1)[0])
        except ValueError:
            return False
        if ip.version == 6 and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        return ip.is_private and not ip.is_loopback and not ip.is_link_local

    @staticmethod
    def _address_probe_allowed(ip: Any, allow_private: bool) -> bool:
        if ip.version == 6 and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if (
            ip.is_loopback
            or ip.is_link_local
            or ip.is_unspecified
            or ip.is_multicast
            or ip.is_reserved
        ):
            return False
        if ip.is_private:
            return allow_private
        # 只放行全球可路由地址，避免 100.64.0.0/10（CGNAT/Tailscale）等
        # 既不算 private 也不算 reserved 的内网段被当成公网地址探测。
        return ip.is_global

    @classmethod
    def _is_probeable_endpoint(cls, endpoint: str, allow_private: bool = False) -> bool:
        """拒绝回环/链路本地/未指定/组播/保留地址。

        域名先放行，真正解析和地址校验放到异步的 _endpoint_allowed_async，
        避免在事件循环里做阻塞 DNS 查询。
        """
        try:
            host = urlparse(endpoint).hostname or ""
        except ValueError:
            return False
        if not host:
            return False
        # IPv6 字面量可能带 zone id（fe80::1%eth0 / %25eth0），先剥离再判断
        host = host.split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return True
        return cls._address_probe_allowed(ip, allow_private)

    async def _endpoint_allowed_async(
        self, endpoint: str, allow_private: bool
    ) -> Optional[str]:
        """校验候选地址并返回解析后的 IP 键；不允许连接时返回 None。

        返回的 IP 键用于“同一服务器”判定；实际拨号仍然使用原域名。
        """
        try:
            host = urlparse(endpoint).hostname or ""
        except ValueError:
            return None
        host = host.split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(host)
            if not self._address_probe_allowed(ip, allow_private):
                return None
            return self._ip_limit_key(host)
        except ValueError:
            pass
        try:
            infos = await asyncio.wait_for(
                asyncio.get_running_loop().getaddrinfo(
                    host, None, type=socket.SOCK_STREAM
                ),
                timeout=PEER_VERIFY_TIMEOUT_SECONDS,
            )
        except (asyncio.TimeoutError, OSError):
            return None
        if not infos:
            return None
        first_key = None
        for info in infos:
            try:
                ip = ipaddress.ip_address(str(info[4][0]).split("%", 1)[0])
            except ValueError:
                return None
            if not self._address_probe_allowed(ip, allow_private):
                return None
            if first_key is None:
                first_key = self._ip_limit_key(str(ip))
        return first_key

    async def _open_pinned_socket(
        self,
        endpoint: str,
        allow_private: bool,
        timeout: float,
        allow_loopback_literal: bool = False,
    ) -> Any:
        """按一次解析结果建立 TCP 连接，避免连接阶段二次解析被 DNS rebinding 换到内网。"""
        try:
            parsed = urlparse(endpoint)
            host = parsed.hostname or ""
            port = parsed.port or (443 if parsed.scheme.lower() == "wss" else 80)
        except ValueError as exc:
            raise DchatError("目标地址无效") from exc
        if not host:
            raise DchatError("目标地址缺少主机名")
        literal_ip = None
        try:
            literal_ip = ipaddress.ip_address(host.split("%", 1)[0])
        except ValueError:
            pass
        loop = asyncio.get_running_loop()
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(host, port, type=socket.SOCK_STREAM),
                timeout=timeout,
            )
        except (asyncio.TimeoutError, OSError) as exc:
            raise DchatError("目标地址解析失败") from exc
        chosen = None
        for family, _socktype, _proto, _canon, sockaddr in infos:
            try:
                ip = ipaddress.ip_address(str(sockaddr[0]).split("%", 1)[0])
            except ValueError:
                continue
            if not self._address_probe_allowed(ip, allow_private):
                # 仅允许“手动添加的地址且本身就是回环 IP 字面量”的情况，
                # 域名解析到回环仍然拦截（防 DNS rebinding）。
                if not (
                    allow_loopback_literal
                    and ip.is_loopback
                    and literal_ip is not None
                    and ip == literal_ip
                ):
                    continue
            chosen = (family, sockaddr)
            break
        if chosen is None:
            raise DchatError("目标地址不在允许连接的范围")
        family, sockaddr = chosen
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.setblocking(False)
        try:
            await asyncio.wait_for(loop.sock_connect(sock, sockaddr), timeout)
        except BaseException:
            sock.close()
            raise
        sock.setblocking(True)
        return sock

    def _queue_peer_verification(
        self,
        conn: PeerConn,
        node_id: str,
        endpoint: str,
        allow_private: bool = False,
    ) -> bool:
        if not self._is_probeable_endpoint(endpoint, allow_private=allow_private):
            log.debug("忽略不可探测的候选地址：%s", endpoint)
            return False
        key = (node_id, endpoint)
        if self._verify_cooldown.get(key, 0.0) > time.monotonic():
            return False
        if any(item[0] == node_id and item[1] == endpoint for item in self._verify_queue):
            return False
        if len(self._verify_queue) >= MAX_PEER_VERIFY_QUEUE:
            log.debug("待验证候选已满，忽略 %s", endpoint)
            return False
        # 配额只在真正入队时消耗，避免重复/冷却条目吃掉邻居的额度
        now = time.monotonic()
        if now - self._verify_global_window >= PEER_VERIFY_WINDOW_SECONDS:
            self._verify_global_window = now
            self._verify_global_count = 0
        if self._verify_global_count >= PEER_VERIFY_GLOBAL_PER_WINDOW:
            log.debug("候选探测总配额已用完，忽略 %s", endpoint)
            return False
        if not conn.take_verify_credit():
            return False
        self._verify_global_count += 1
        self._verify_queue.append((node_id, endpoint, allow_private))
        if self._verify_task is None or self._verify_task.done():
            self._verify_task = self._spawn(self._peer_verify_loop())
        return True

    async def _peer_verify_loop(self) -> None:
        """最多 PEER_VERIFY_CONCURRENCY 路并发验证候选节点。

        只有真实握手成功且返回的节点 ID 与候选一致，才写入本机节点表。
        """
        try:
            while not self._stopping:
                if not self._verify_queue:
                    await asyncio.sleep(0.2)
                    continue
                if len(self._probe_tasks) >= PEER_VERIFY_CONCURRENCY:
                    await asyncio.wait(
                        self._probe_tasks, return_when=asyncio.FIRST_COMPLETED
                    )
                    continue
                node_id, endpoint, allow_private = self._verify_queue.pop(0)
                now = time.monotonic()
                key = (node_id, endpoint)
                if self._verify_cooldown.get(key, 0.0) > now:
                    continue
                self._verify_cooldown[key] = now + PEER_VERIFY_COOLDOWN_SECONDS
                self._verify_cooldown.move_to_end(key)
                # O(1) 裁剪：早期条目被淘汰只会更早重试，不会造成 CPU 放大
                while len(self._verify_cooldown) > 4096:
                    self._verify_cooldown.popitem(last=False)
                task = self._spawn(
                    self._verify_candidate(node_id, endpoint, allow_private)
                )
                self._probe_tasks.add(task)
                task.add_done_callback(self._probe_tasks.discard)
        finally:
            self._verify_task = None

    async def _verify_candidate(
        self, node_id: str, endpoint: str, allow_private: bool
    ) -> None:
        """探测一个候选地址；成功则补充进本机节点库。"""
        if self._is_peer_ignored(node_id):
            return
        ip_key = await self._endpoint_allowed_async(endpoint, allow_private)
        if not ip_key:
            log.debug("候选地址解析到不可探测的网段，已丢弃：%s", endpoint)
            return
        # 同一台服务器（同一解析后 IP）最多保留 MAX_PEERS_PER_IP 个节点，
        # 避免一个 IP 用大量域名/公钥占满节点表和广播列表。
        if self.store.count_peers_by_ip(ip_key) >= MAX_PEERS_PER_IP:
            log.debug("同一 IP 已验证节点已达上限，丢弃候选：%s", endpoint)
            return
        try:
            remote_ip = await self._probe_endpoint(
                endpoint,
                expected_node_id=node_id,
                timeout=PEER_VERIFY_TIMEOUT_SECONDS,
                allow_private=allow_private,
            )
        except Exception as exc:
            log.debug("候选节点 %s 验证失败：%s", endpoint, exc)
            return
        stored_key = self._ip_limit_key(remote_ip) if remote_ip else ip_key
        # 探测是并发的，入库前再检查一次，避免同一 IP 在探测期间被其他候选占满
        if self.store.count_peers_by_ip(stored_key) >= MAX_PEERS_PER_IP:
            log.debug("同一 IP 已验证节点已达上限，丢弃候选：%s", endpoint)
            return
        # 探测通过（真实握手 + 身份匹配）后才写入可信节点表；端点仍保留域名
        self.store.upsert_peer(
            node_id,
            endpoint,
            source="verified",
            trusted=True,
            ip_key=stored_key,
        )
        self.emit("peers_changed")
        self._schedule_peer_list_broadcast()

    async def _probe_endpoint(
        self,
        endpoint: str,
        expected_node_id: str,
        timeout: float,
        allow_private: bool = False,
    ) -> str:
        """临时连接候选地址完成 v3 握手并核对身份，随后立即关闭，不占用连接名额。"""
        # 先解析一次并固定到通过校验的 IP，再交给 websockets，避免二次解析被重绑定到内网。
        sock = await self._open_pinned_socket(endpoint, allow_private, timeout)
        try:
            ws = await self.transport.connect(
                endpoint, open_timeout=timeout, sock=sock
            )
        except BaseException:
            with contextlib.suppress(OSError):
                sock.close()
            raise
        conn = PeerConn(ws=ws, outbound=True, endpoint=endpoint)
        remote = getattr(ws, "remote_address", None)
        if isinstance(remote, (tuple, list)) and remote:
            conn.remote_ip = str(remote[0])
        try:
            await asyncio.wait_for(
                self._handshake(conn, probe=True),
                timeout=timeout + 2,
            )
            if conn.node_id != expected_node_id:
                raise ProtocolError("候选节点身份与声明不一致")
            return conn.remote_ip
        finally:
            with contextlib.suppress(BaseException):
                await conn.close(1000, "probe done")

    async def _broadcast_peer_list(self) -> None:
        for conn in list(self.connections.values()):
            if conn.closed:
                continue
            with contextlib.suppress(Exception):
                await self._send_peer_list(conn)

    def _schedule_peer_list_broadcast(self) -> None:
        if self._peer_list_task is not None and not self._peer_list_task.done():
            return
        self._peer_list_task = self._spawn(self._delayed_peer_list_broadcast())

    async def _delayed_peer_list_broadcast(self) -> None:
        await asyncio.sleep(1.0)
        if not self._stopping:
            await self._broadcast_peer_list()

    # -- 自动拨号与维护 -------------------------------------------------

    async def _bootstrap_connect(self, endpoint: str) -> None:
        if not self.network_enabled():
            return
        last_exc: Optional[Exception] = None
        for attempt in range(3):
            try:
                node_id = await self.connect_endpoint(
                    endpoint, timeout=10, priority=True
                )
                await asyncio.sleep(0.3)
                conn = self.connections.get(node_id)
                if conn is None or conn.closed:
                    # 对端可能因同 node_id 的旧设备仍在线而按重复连接关闭；
                    # 顶号通知送达后旧设备会断开，因此这里重试而不是直接放弃。
                    raise DchatError("连接未建立（可能被其他设备占用）")
                self.emit(
                    "notice",
                    message=f"已连接引导节点 {short_node(node_id)}",
                )
                return
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                last_exc = exc
                if not self.network_enabled():
                    return
                if attempt < 2:
                    await asyncio.sleep(2.0)
                    if not self.network_enabled():
                        return
        if last_exc is not None and self.network_enabled():
            self.emit(
                "warning",
                message=f"引导节点 {endpoint} 连接失败：{last_exc}",
            )

    async def _dial_known_peer(self, node_id: str, endpoint: str) -> None:
        try:
            self.store.record_peer_attempt(node_id)
            row = self.store.get_peer(node_id)
            priority = self.store.get_contact(node_id) is not None or (
                row is not None and row.get("source") == "manual"
            )
            # 自动重拨的是历史入库地址：解析一次并固定到通过校验的 IP，
            # 防止域名后来解析到回环/内网/CGNAT 后被反复拨号（DNS rebinding）。
            # 仅用户手动添加的回环字面量地址允许重拨（本地测试/同机部署），
            # 入站自报端点不会写入可信表，域名解析到回环仍被拦截。
            manual_source = row is not None and row.get("source") == "manual"
            sock = await self._open_pinned_socket(
                endpoint, True, 8, allow_loopback_literal=manual_source
            )
            await self.connect_endpoint(
                endpoint,
                expected_node_id=node_id,
                timeout=8,
                priority=priority,
                sock=sock,
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            fail_count = self.store.record_peer_failure(node_id)
            if fail_count >= MAX_DIAL_FAILURES:
                if self.store.get_contact(node_id) is not None:
                    # 联系人不删除端点，清零后继续按间隔重试
                    self.store.reset_peer_failures(node_id)
                else:
                    self.store.delete_peer(node_id)
                    log.info(
                        "节点 %s 连续 %d 次连接失败，已从节点列表移除",
                        short_node(node_id),
                        fail_count,
                    )
            self.emit("peers_changed")
            log.info("自动连接 %s（%s）失败：%s", node_id, endpoint, exc)
        finally:
            self._dialing.discard(node_id)

    @staticmethod
    def _rotation_batch_size(limit: int) -> int:
        """每批轮换数量：邻居上限的 10%，最多 NEIGHBOR_ROTATE_BATCH 个。"""
        return max(1, min(NEIGHBOR_ROTATE_BATCH, limit // 10))

    def _pick_rotation_victims(
        self, contact_ids: set[str], count: int
    ) -> list[PeerConn]:
        """挑出最老的一批非联系人主动邻居作为轮换对象；联系人永不主动断开。"""
        mono = time.monotonic()
        victims = [
            conn
            for conn in self.connections.values()
            if conn.outbound
            and conn.node_id not in contact_ids
            and not conn.closed
            and mono - conn.connected_at >= NEIGHBOR_MIN_AGE_SECONDS
        ]
        victims.sort(key=lambda conn: conn.connected_at)
        return victims[: max(0, count)]

    def _evict_neighbor(
        self, conn: PeerConn, code: int = 4001, reason: str = "neighbor rotation"
    ) -> None:
        """把邻居移出连接表并异步关闭，空出名额给轮换目标。"""
        node_id = conn.node_id
        had = self.connections.get(node_id) is conn or (
            conn in (self.extra_connections.get(node_id) or [])
        )
        if not had:
            return
        remaining = self._remove_connection(conn)
        conn.closed = True
        self._spawn(conn.close(code, reason))
        if remaining:
            return
        if conn.outbound and not self._stopping:
            self._mark_peer_dropped(node_id)
        contact = self.store.get_contact(node_id)
        self.emit(
            "peer_offline",
            node_id=node_id,
            alias=contact["alias"] if contact else None,
        )

    def _mark_peer_dropped(self, node_id: str) -> None:
        """主动连接断开后冷却该节点，优先去连其他候选节点。"""
        if not node_id:
            return
        mono = time.monotonic()
        self._dropped_until[node_id] = mono + PEER_RECONNECT_COOLDOWN_SECONDS
        if len(self._dropped_until) > 2048:
            for key in [
                k for k, expire in self._dropped_until.items() if expire <= mono
            ]:
                self._dropped_until.pop(key, None)

    async def _expire_passive_neighbor(self, conn: PeerConn) -> None:
        """被动连接达到上限时才回收；未满额则保留连接并定期复查。"""
        while not self._stopping:
            await asyncio.sleep(PASSIVE_NEIGHBOR_CHECK_SECONDS)
            if self._stopping or conn.closed:
                return
            if self.connections.get(conn.node_id) is not conn:
                return
            limit = self._neighbor_limit(outbound=False)
            if limit is None:
                # 被动连接数不设上限：永不因超时断开
                return
            if self._count_neighbors(outbound=False) < limit:
                # 当前被动连接不足上限，保留连接，下个周期再检查
                continue
            self._evict_neighbor(conn, 4002, "passive neighbor expired")
            return

    def _maintain_manual_lanes(self) -> None:
        """手动连接稳定后转为普通连接；超员过久时回收多余连接。"""
        base = self.max_connections
        if base <= 0 or self.manual_burst <= 0:
            return
        now = time.monotonic()
        for conn in list(self.connections.values()):
            if (
                conn.outbound
                and conn.priority
                and not conn.closed
                and now - conn.connected_at >= MANUAL_STABILIZE_SECONDS
            ):
                conn.priority = False
                conn.stabilized_at = now
        used = self._count_neighbors(outbound=True)
        if used <= base:
            self._manual_overflow_since = 0.0
            return
        if self._manual_overflow_since <= 0.0:
            self._manual_overflow_since = now
            return
        if now - self._manual_overflow_since < MANUAL_OVERFLOW_SECONDS:
            return
        contact_ids = {row["node_id"] for row in self.store.list_contacts()}
        candidates = [
            conn
            for conn in self.connections.values()
            if conn.outbound
            and not conn.closed
            and not conn.priority
            and conn.node_id not in contact_ids
        ]
        # 优先回收自动连接，其次回收已稳定的原手动连接；旧的优先
        candidates.sort(key=lambda conn: (1 if conn.stabilized_at else 0, conn.connected_at))
        for conn in candidates:
            if self._count_neighbors(outbound=True) <= base:
                break
            self._evict_neighbor(conn, 4003, "manual burst rebalanced")
        if self._count_neighbors(outbound=True) <= base:
            self._manual_overflow_since = 0.0
        else:
            # 可回收连接不足（例如都是联系人），等下一个窗口再试
            self._manual_overflow_since = now

    async def _dial_due_peers(self) -> None:
        if self._stopping or not self.network_enabled():
            return
        limit = self._neighbor_limit(outbound=True)
        now = now_ms()
        mono = time.monotonic()
        retry_ms = PEER_RETRY_SECONDS * 1000
        # 清理已到期的断开冷却
        for key in [
            k for k, expire in self._dropped_until.items() if expire <= mono
        ]:
            self._dropped_until.pop(key, None)
        # 清理已过期的“用户删除节点”忽略项
        for key in [
            k for k, expire in self._ignored_peers.items() if expire <= mono
        ]:
            self._ignored_peers.pop(key, None)
        contact_ids = {row["node_id"] for row in self.store.list_contacts()}
        candidates: list[tuple[dict, str]] = []
        for row in self.store.list_peers():
            node_id = row["node_id"]
            if node_id == self.node_id or node_id in self.connections or node_id in self._dialing:
                continue
            # 刚断开过的节点先冷却，优先换别的节点连接
            if self._dropped_until.get(node_id, 0.0) > mono:
                continue
            # 兼容旧数据：联系人保留并清零重试，其余节点达到上限后移除
            if row["fail_count"] >= MAX_DIAL_FAILURES:
                if node_id in contact_ids:
                    self.store.reset_peer_failures(node_id)
                else:
                    self.store.delete_peer(node_id)
                self.emit("peers_changed")
                continue
            if not row.get("endpoint_trusted"):
                continue
            endpoints = row["endpoints_list"]
            if not endpoints:
                continue
            # 离线节点固定间隔重试，不做指数退避
            if row["last_attempt_ms"] and now - row["last_attempt_ms"] < retry_ms:
                continue
            # 每次失败后轮换到下一个候选地址：fail_count 对地址数取模
            candidates.append(
                (row, endpoints[row["fail_count"] % len(endpoints)])
            )
        if not candidates:
            return
        # 联系人优先；其余按最久未尝试排序，让轮换能覆盖更多节点
        candidates.sort(
            key=lambda item: (
                0 if item[0]["node_id"] in contact_ids else 1,
                item[0]["last_attempt_ms"],
            )
        )
        if limit is None:
            # 不限连接数：把发现到的节点都连上
            for row, endpoint in candidates:
                self._dialing.add(row["node_id"])
                self._spawn(self._dial_known_peer(row["node_id"], endpoint))
            return
        base = limit
        hard = base + self.manual_burst
        active = self._count_neighbors(outbound=True)
        # 基础名额：自动/手动拨号都可以用
        free = base - active - len(self._dialing)
        if free > 0:
            for row, endpoint in candidates[:free]:
                self._dialing.add(row["node_id"])
                self._spawn(self._dial_known_peer(row["node_id"], endpoint))
        # 临时名额：只留给联系人 / 手动来源的节点
        active_now = self._count_neighbors(outbound=True) + len(self._dialing)
        burst_free = hard - active_now
        if burst_free > 0:
            priority_candidates = [
                (row, endpoint)
                for row, endpoint in candidates
                if row["node_id"] in contact_ids or row.get("source") == "manual"
            ]
            for row, endpoint in priority_candidates:
                if burst_free <= 0:
                    break
                node_id = row["node_id"]
                if node_id in self._dialing:
                    continue
                self._dialing.add(node_id)
                self._spawn(self._dial_known_peer(node_id, endpoint))
                burst_free -= 1
        active_now = self._count_neighbors(outbound=True) + len(self._dialing)
        if active_now > base:
            # 手动 burst 超员期间暂停自动轮换
            return
        if active_now < base:
            return
        if active_now < hard:
            # 还有预留的手动名额，不做自动轮换，避免挤掉手动连接
            return
        # 主动邻居（含临时名额）已满：按固定间隔轮换一批非联系人邻居
        if mono - self._last_neighbor_rotation_mono < NEIGHBOR_ROTATE_SECONDS:
            return
        batch = min(self._rotation_batch_size(base), len(candidates))
        victims = self._pick_rotation_victims(contact_ids, batch)
        if not victims:
            return
        picked = candidates[: len(victims)]
        self._last_neighbor_rotation_mono = mono
        for victim in victims:
            self._evict_neighbor(victim)
        for row, endpoint in picked:
            self._dialing.add(row["node_id"])
            self._spawn(self._dial_known_peer(row["node_id"], endpoint))
        # 轮换后向当前已知邻居重新广播自己的节点列表，扩大彼此的发现视野
        self._schedule_peer_list_broadcast()

    def _cleanup_file_storage(self) -> None:
        """清理超时未完成的分片与 Web 上传临时文件。"""
        now = time.time()
        parts_root = self.data_dir / "files" / ".parts"
        if parts_root.exists():
            for peer_dir in list(parts_root.iterdir()):
                if not peer_dir.is_dir():
                    continue
                for file_dir in list(peer_dir.iterdir()):
                    if not file_dir.is_dir():
                        continue
                    try:
                        if now - file_dir.stat().st_mtime < FILE_PART_TTL_SECONDS:
                            continue
                    except OSError:
                        continue
                    key = (peer_dir.name, file_dir.name)
                    assembly = self._file_parts.pop(key, None)
                    if assembly is not None:
                        self._file_pending_bytes = max(
                            0, self._file_pending_bytes - assembly["size"]
                        )
                    self._file_progress_ts.pop(key, None)
                    shutil.rmtree(file_dir, ignore_errors=True)
                    row = self.store.get_active_file(
                        file_dir.name, peer_dir.name, "in"
                    )
                    if row is not None:
                        self.store.update_file(
                            file_dir.name,
                            peer_dir.name,
                            "in",
                            status="failed",
                            error="接收超时",
                            for_msg_id=row["msg_id"],
                        )
                        self.emit(
                            "file",
                            node_id=peer_dir.name,
                            file_id=file_dir.name,
                            msg_id=row["msg_id"],
                            name=row["name"],
                            size=row["size"],
                            direction="in",
                            status="failed",
                            chunks_done=row["chunks_done"],
                            chunks_total=row["chunks_total"],
                            error="接收超时",
                        )
        uploads_root = self.data_dir / "files" / ".uploads"
        if uploads_root.exists():
            active_sources = {
                info.get("source")
                for info in self._outgoing_files.values()
                if info.get("source")
            }
            for entry in list(uploads_root.iterdir()):
                if str(entry) in active_sources:
                    # 正在发送的大文件临时文件不能被清理
                    continue
                try:
                    if now - entry.stat().st_mtime < FILE_UPLOAD_TTL_SECONDS:
                        continue
                except OSError:
                    continue
                if entry.is_dir():
                    shutil.rmtree(entry, ignore_errors=True)
                else:
                    with contextlib.suppress(OSError):
                        entry.unlink()
        paste_root = self.data_dir / "files" / ".paste"
        if paste_root.exists():
            active_sources = [
                info.get("source")
                for info in self._outgoing_files.values()
                if info.get("source")
            ]
            for entry in list(paste_root.iterdir()):
                if any(
                    str(src).startswith(str(entry) + os.sep)
                    for src in active_sources
                ):
                    # 粘贴后正在发送的文件不能被清理
                    continue
                try:
                    if now - entry.stat().st_mtime < FILE_UPLOAD_TTL_SECONDS:
                        continue
                except OSError:
                    continue
                if entry.is_dir():
                    shutil.rmtree(entry, ignore_errors=True)
                else:
                    with contextlib.suppress(OSError):
                        entry.unlink()

    async def _presence_loop(self) -> None:
        """每分钟向保留虚拟 ID 泛洪一条心跳，让联系人刷新在线状态。"""
        await asyncio.sleep(2)
        rng = secrets.SystemRandom()
        while not self._stopping:
            try:
                settings = self.offline_settings()
                if (
                    settings["heartbeat"]
                    and self.network_enabled()
                    and self.store.list_contacts()
                ):
                    await self._send_presence_heartbeat()
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("在线心跳发送失败")
            delay = PRESENCE_INTERVAL_SECONDS + rng.uniform(
                -PRESENCE_JITTER_SECONDS, PRESENCE_JITTER_SECONDS
            )
            await asyncio.sleep(max(5.0, delay))

    async def _send_presence_heartbeat(self) -> None:
        if not any(not conn.closed for conn in self.connections.values()):
            return
        envelope = await build_envelope_async(
            self.identity_file,
            self.node_id,
            PRESENCE_VIRTUAL_ID,
            self.identity["dh_pub"],
            CONTENT_PRESENCE,
            b'{"v":1}',
            {"v": 1},
        )
        self._remember_relay_hash(envelope_hash(envelope))
        self._enqueue_relay(
            {"ttl": RELAY_TTL_DEFAULT, "hops": 0, "envelope": envelope}
        )

    def _cleanup_offline_parts(self) -> None:
        """清理超时未完成的同步分片缓存。"""
        now = time.monotonic()
        for key, part in list(self._offline_parts.items()):
            updated = float(part.get("updated") or 0)
            created = float(part.get("created") or updated)
            if (
                now - updated > OFFLINE_SYNC_PART_TTL_SECONDS
                or now - created > OFFLINE_SYNC_PART_MAX_AGE_SECONDS
            ):
                self._drop_offline_part(key)

    async def _offline_sync_tick(self) -> None:
        """清理超时回合；同步协议的细化处理由后续方法补充。"""
        self._cleanup_offline_parts()
        now = time.monotonic()
        for peer_id, round_data in list(self._offline_out_rounds.items()):
            started = float(round_data.get("started", now))
            last = float(round_data.get("updated", started))
            phase = str(round_data.get("phase") or "")
            if now - started > OFFLINE_SYNC_ABSOLUTE_TIMEOUT_SECONDS:
                # 防止对端用“每 <180 秒发一点数据”的方式让回合永久存活
                self._fail_offline_round(
                    peer_id,
                    "同步超时（超过总时长限制）",
                    notify=True,
                    ctx=round_data,
                    retry=True,
                )
                continue
            if (
                phase in ("offer", "wait_have")
                and now - last > OFFLINE_SYNC_WAIT_HAVE_SECONDS
            ):
                self._fail_offline_round(
                    peer_id,
                    "等待对方数据列表超时：请确认对方在线，且已把你添加为联系人",
                    notify=True,
                    ctx=round_data,
                )
                continue
            if now - last > OFFLINE_SYNC_ROUND_TIMEOUT_SECONDS:
                self._fail_offline_round(
                    peer_id, "同步超时", notify=True, ctx=round_data, retry=True
                )

    async def _offline_sync_scheduler(self) -> None:
        """启动后随机抖动发起一轮同步，之后按配置间隔轮询。"""
        await asyncio.sleep(30 + secrets.randbelow(150))
        while not self._stopping:
            try:
                settings = self.offline_settings()
                if settings["enabled"] and self.network_enabled():
                    for contact in self.store.list_contacts():
                        self._clear_offline_retry(contact["node_id"])
                        self._start_offline_round(contact["node_id"])
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("离线数据定时同步调度失败")
            interval = self.offline_settings()["interval_hours"] * 3600
            await asyncio.sleep(max(3600, interval))

    async def _maintenance_loop(self) -> None:
        try:
            while not self._stopping:
                await asyncio.sleep(MAINTENANCE_SECONDS)
                if self._stopping:
                    break
                try:
                    self._maintain_manual_lanes()
                    self._presence_tick()
                    await self._offline_sync_tick()
                    await self._dial_due_peers()
                    mono = time.monotonic()
                    if mono - self._last_offline_trim >= OFFLINE_TRIM_TICK_SECONDS:
                        self._offline_trim_now()
                        self.store.cleanup_offline_tombstones(
                            now_ms() - OFFLINE_TOMBSTONE_RETENTION_MS
                        )
                    if mono - self._last_peer_list_broadcast >= PEER_LIST_BROADCAST_SECONDS:
                        self._last_peer_list_broadcast = mono
                        await self._broadcast_peer_list()
                    if mono - self._last_file_cleanup >= FILE_CLEANUP_INTERVAL_SECONDS:
                        self._last_file_cleanup = mono
                        self._cleanup_file_storage()
                    self.store.cleanup_seen(now_ms() - SEEN_RETENTION_MS)
                    self.store.prune_peers(
                        MAX_PEER_ROWS,
                        {row["node_id"] for row in self.store.list_contacts()},
                    )
                except Exception:
                    log.exception("维护任务异常")
        except asyncio.CancelledError:
            pass


# ---------------------------------------------------------------------------
# 配置
# ---------------------------------------------------------------------------


def default_config() -> dict:
    return {
        "listen_host": "0.0.0.0",
        "listen_port": DEFAULT_PORT,
        "advertise": "",
        "bootstrap": [],
        "max_connections": DEFAULT_MAX_CONNECTIONS,
        "max_passive_connections": DEFAULT_MAX_PASSIVE_CONNECTIONS,
        "manual_burst": DEFAULT_MANUAL_BURST,
        "history_limit_mb": DEFAULT_HISTORY_LIMIT_MB,
        "web": True,
        "web_listen": f"127.0.0.1:{DEFAULT_WEB_PORT}",
        "gui": True,
    }


def config_bool(value: Any, default: bool = True) -> bool:
    """把配置里的布尔值宽松解析；避免字符串 "false" 被 bool() 当成 True。"""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() not in ("", "0", "false", "no", "off")
    if isinstance(value, (int, float)):
        return bool(value)
    return default


def load_config(data_dir: Path) -> dict:
    config = default_config()
    path = data_dir / "config.json"
    if path.exists():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                config.update(loaded)
        except (OSError, json.JSONDecodeError):
            pass
    return config


# ---------------------------------------------------------------------------
# Web UI（本地 HTTP + SSE 操作界面）
# ---------------------------------------------------------------------------


WEB_UI_HTML = r'''<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no">
<title>FOC</title>
<style>
  :root {
    color-scheme: light;
    --bg: #f4f4f5; --panel: #ffffff; --panel2: #eff0f1; --selected: #e8eaec;
    --border: #e3e4e6;
    --text: #1a1c1f; --muted: #666b70; --accent: #1f2328; --accent2: #000000;
    --accent-fg: #ffffff;
    --online: #0e7c4a; --warn: #9a5b00; --err: #c62828; --me: #e3e4e6;
    --scroll-thumb: rgba(31,35,40,.22); --scroll-thumb-hover: rgba(31,35,40,.42);
    --ease: cubic-bezier(.2,.8,.2,1); --fast: .16s; --normal: .22s;
  }
  /* 深色模式 */
  html[data-theme="dark"] {
    color-scheme: dark;
    --bg: #0f1115; --panel: #16181d; --panel2: #1e2127; --selected: #272b33;
    --border: #2c3038;
    --text: #e6e8eb; --muted: #99a0a9; --accent: #e8eaec; --accent2: #ffffff;
    --accent-fg: #14161a;
    --online: #3ecf8e; --warn: #e2a33c; --err: #f0736c; --me: #252932;
    --scroll-thumb: rgba(230,232,235,.26); --scroll-thumb-hover: rgba(230,232,235,.46);
  }
  html[data-theme="dark"] #topbar .brand-mark { background: #e8eaec; color: #14161a; }
  html[data-theme="dark"] .filecard { background: var(--panel2); }
  html[data-theme="dark"] #chatHeader, html[data-theme="dark"] #composer,
  html[data-theme="dark"] .file-status, html[data-theme="dark"] .toast {
    box-shadow: 0 10px 28px rgba(0,0,0,.45); }
  html[data-theme="dark"] #drawer { box-shadow: -10px 0 30px rgba(0,0,0,.5); }
  html[data-theme="dark"] .modal-box { box-shadow: 0 16px 40px rgba(0,0,0,.55); }
  * { box-sizing: border-box; }
  html, body { height: 100%; margin: 0; }
  body {
    font-family: -apple-system, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
    background: var(--bg); color: var(--text); font-size: 14px;
    display: flex; flex-direction: column; overflow: hidden;
  }
  /* 除聊天记录外禁止框选文字；输入框保持可选中 */
  body { user-select: none; -webkit-user-select: none; }
  #messages, #messages * { user-select: text; -webkit-user-select: text; }
  input, textarea, select, [contenteditable="true"] {
    user-select: text; -webkit-user-select: text;
  }
  #topbar {
    height: 52px; flex: 0 0 52px; background: var(--panel);
    border-bottom: 1px solid var(--border); display: flex; align-items: center;
    padding: 0 16px; gap: 16px; user-select: none;
  }
  #topbar .brand-group { display: inline-flex; align-items: center; gap: 8px; flex: 0 0 auto; }
  #topbar .brand-mark { width: 22px; height: 22px; border-radius: 7px; background: #000;
    color: #fff; display: inline-flex; align-items: center; justify-content: center;
    font-weight: 700; font-size: 13px; }
  #topbar .brand { font-weight: 700; color: var(--text); letter-spacing: .5px; }
  #topbar .id { color: var(--muted); font-size: 12px; font-family: monospace; white-space: nowrap; }
  #topbar .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--online); display: inline-block; }
  #topbar .dot.off { background: var(--err); }
  #topbar .syncwarn { color: var(--warn); }
  #topbar .spacer { flex: 1; }
  #topbar button { background: var(--panel2); color: var(--text); border: 1px solid var(--border);
    border-radius: 999px; padding: 6px 14px; cursor: pointer; font-size: 12px; white-space: nowrap;
    transition: background-color var(--fast) var(--ease), border-color var(--fast) var(--ease),
      color var(--fast) var(--ease), transform .12s var(--ease), box-shadow var(--fast) var(--ease); }
  #topbar button:hover { border-color: var(--accent); color: var(--accent); background: var(--selected); }
  #topbar button:active { transform: scale(.97); }
  #topbar button.on { color: var(--warn); border-color: var(--warn); }
  #topbar .net-toggle { display: inline-flex; align-items: center; gap: 8px;
    padding: 4px 12px 4px 5px; border-radius: 999px; background: var(--panel2);
    color: var(--muted); border: 1px solid var(--border); cursor: pointer;
    transition: background-color .22s var(--ease), border-color .22s var(--ease),
      color .22s var(--ease), box-shadow .22s var(--ease); }
  #topbar .net-toggle:hover { border-color: var(--accent); color: var(--text); }
  #topbar .net-toggle.on { color: var(--online); border-color: var(--online); }
  #topbar .net-toggle .net-knob { position: relative; width: 28px; height: 16px;
    flex: 0 0 auto; border-radius: 999px; background: var(--border);
    transition: background-color .22s var(--ease); }
  #topbar .net-toggle .net-knob::after { content: ''; position: absolute; left: 2px;
    top: 2px; width: 12px; height: 12px; border-radius: 50%; background: #fff;
    box-shadow: 0 1px 2px rgba(0, 0, 0, .28);
    transition: transform .22s cubic-bezier(.2, .8, .2, 1); }
  #topbar .net-toggle.on .net-knob { background: var(--online); }
  #topbar .net-toggle.on .net-knob::after { transform: translateX(12px); }
  #topbar .net-toggle .net-label { font-size: 12px; line-height: 1; }
  #topbar .net-toggle:disabled { opacity: .55; cursor: default; }
  #topbar .net-toggle:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
  #topbar .win-controls { display: none; align-items: center; gap: 2px; margin-left: 2px;
    padding-left: 8px; border-left: 1px solid var(--border); }
  html[data-desktop="true"] #topbar .win-controls { display: flex; }
  #topbar .winbtn { width: 38px; height: 30px; padding: 0; display: grid; place-items: center;
    border: none; border-radius: 9px; background: transparent; color: var(--muted);
    cursor: default; transition: background-color var(--fast) var(--ease),
      color var(--fast) var(--ease); }
  #topbar .winbtn:hover { background: var(--panel2); color: var(--text); border: none; }
  #topbar .winbtn.close:hover { background: #b4433a; color: #ffffff; }
  #topbar .winbtn svg { width: 14px; height: 14px; display: block; fill: none;
    stroke: currentColor; stroke-width: 1.2; stroke-linecap: round; stroke-linejoin: round; }
  #topbar .winbtn .icon-restore { display: none; }
  #topbar .winbtn[data-maximized="true"] .icon-maximize { display: none; }
  #topbar .winbtn[data-maximized="true"] .icon-restore { display: block; }
  #topbar #btnTheme, #topbar #btnOfflineSettings { width: 30px; height: 30px; padding: 0; border: none;
    border-radius: 50%; display: inline-flex; align-items: center; justify-content: center;
    background: transparent; color: var(--muted); flex: 0 0 auto; }
  #topbar #btnTheme:hover, #topbar #btnOfflineSettings:hover {
    background: var(--panel2); color: var(--text); border: none; }
  #topbar #btnTheme:active, #topbar #btnOfflineSettings:active { transform: scale(.94); }
  #topbar #btnTheme svg, #topbar #btnOfflineSettings svg { width: 15px; height: 15px; fill: none;
    stroke: currentColor; stroke-width: 1.5; stroke-linecap: round; stroke-linejoin: round;
    display: block; }
  #topbar #btnTheme .icon-sun { display: none; }
  html[data-theme="dark"] #topbar #btnTheme .icon-moon { display: none; }
  html[data-theme="dark"] #topbar #btnTheme .icon-sun { display: block; }
  /* 全局免打扰：搜索框旁的小铃铛，斜杠划掉表示已静音（点击逻辑不变） */
  .search-box #btnMuteAll { flex: 0 0 32px; width: 32px; height: 32px; min-width: 32px;
    padding: 0; border: 1px solid var(--border); border-radius: 50%;
    display: inline-flex; align-items: center; justify-content: center;
    background: var(--panel2); color: var(--muted); cursor: pointer;
    transition: color var(--fast) var(--ease), border-color var(--fast) var(--ease),
      background-color var(--fast) var(--ease), transform .12s var(--ease); }
  .search-box #btnMuteAll:hover { color: var(--text); background: var(--selected); }
  .search-box #btnMuteAll:active { transform: scale(.94); }
  .search-box #btnMuteAll svg { width: 17px; height: 17px; fill: none;
    stroke: currentColor; stroke-width: 1.5; stroke-linecap: round; stroke-linejoin: round;
    display: block; }
  .search-box #btnMuteAll .icon-bell-off { display: none; }
  .search-box #btnMuteAll.on { color: var(--warn); border-color: var(--warn); }
  .search-box #btnMuteAll.on:hover { color: var(--warn); }
  .search-box #btnMuteAll.on .icon-bell { display: none; }
  .search-box #btnMuteAll.on .icon-bell-off { display: block; }
  #topbar #btnMyCard { width: 30px; height: 30px; padding: 0; border: none; border-radius: 50%;
    display: inline-flex; align-items: center; justify-content: center; overflow: hidden;
    background: #000; color: #fff; font-family: inherit; font-weight: 700; font-size: 13px;
    flex: 0 0 auto; }
  html[data-theme="dark"] #topbar #btnMyCard { background: #e8eaec; color: #14161a; }
  #topbar #btnMyCard:hover { background: #000; color: #fff; border: none;
    box-shadow: 0 0 0 3px rgba(0,0,0,.1); }
  html[data-theme="dark"] #topbar #btnMyCard:hover { background: #e8eaec; color: #14161a;
    box-shadow: 0 0 0 3px rgba(255,255,255,.12); }
  #topbar #btnMyCard:active { transform: scale(.94); }
  #topbar #btnMyCard img { width: 100%; height: 100%; object-fit: cover; display: block; }
  #main { flex: 1; display: flex; min-height: 0; }
  #sidebar { width: 270px; flex: 0 0 270px; background: var(--panel);
    border-right: 1px solid var(--border); display: flex; flex-direction: column; min-height: 0; }
  .tabs { display: flex; gap: 4px; padding: 6px 10px 2px; }
  .tabs button { flex: 1; background: transparent; border: 1px solid transparent; color: var(--muted);
    padding: 6px 8px; cursor: pointer; font-size: 12px; border-radius: 999px;
    transition: color var(--fast) var(--ease), border-color var(--fast) var(--ease),
      background-color var(--fast) var(--ease); }
  .tabs button:hover { color: var(--text); background: var(--panel2); }
  .tabs button.active { color: var(--accent); background: var(--selected); border-color: var(--border); }
  .add-box { padding: 6px 10px; display: flex; gap: 8px; }
  .add-box input { flex: 1; background: var(--bg); border: 1px solid var(--border); color: var(--text);
    border-radius: 999px; padding: 7px 12px; font-size: 12px; outline: none; }
  .add-box input:focus { border-color: var(--accent); }
  .add-box button { background: var(--accent); border: none; color: var(--accent-fg); border-radius: 999px;
    padding: 0 14px; cursor: pointer; font-size: 12px; }
  .search-box { padding: 6px 10px 2px; display: flex; gap: 8px; align-items: center; }
  .search-field { flex: 1; min-width: 0; position: relative; display: flex; align-items: center; }
  .search-field input { width: 100%; background: var(--panel2); border: 1px solid var(--border);
    color: var(--text); border-radius: 999px; padding: 7px 12px 7px 30px; font-size: 12px;
    outline: none; }
  .search-field input:focus { border-color: var(--accent); }
  .search-ico { position: absolute; left: 10px; width: 14px; height: 14px; fill: none;
    stroke: var(--muted); stroke-width: 2; stroke-linecap: round; pointer-events: none; }
  .addbtn { flex: 0 0 32px; width: 32px; height: 32px; border-radius: 50%; border: none;
    background: var(--accent); color: var(--accent-fg); display: inline-flex; align-items: center;
    justify-content: center; cursor: pointer; box-shadow: 0 4px 12px rgba(31,35,40,.22);
    transition: transform .12s var(--ease), background-color var(--fast) var(--ease); }
  .addbtn:hover { background: var(--accent2); }
  .addbtn:active { transform: scale(.94); }
  .addbtn svg { width: 16px; height: 16px; fill: none; stroke: currentColor; stroke-width: 2.4;
    stroke-linecap: round; display: block; }
  .list { flex: 1; overflow-y: auto; padding: 4px 8px 10px; }
  .item { padding: 10px 12px; margin: 3px 0; cursor: pointer; border-radius: 18px;
    display: flex; align-items: center; gap: 10px; position: relative;
    transition: background-color var(--fast) var(--ease); }
  .item:hover { background: var(--panel2); }
  .item.active { background: var(--selected); }
  .avatar { width: 36px; height: 36px; border-radius: 50%; background: var(--panel2);
    display: flex; align-items: center; justify-content: center; font-weight: 700;
    color: var(--accent); flex: 0 0 36px; position: relative;
    transition: transform var(--normal) var(--ease), background-color var(--fast) var(--ease); }
  .avatar img { width: 100%; height: 100%; object-fit: cover; border-radius: 50%; }
  .item:hover .avatar { transform: scale(1.05); }
  .avatar .presence { position: absolute; right: -1px; bottom: -1px; width: 10px; height: 10px;
    border-radius: 50%; border: 2px solid var(--panel); background: #b6bec9; }
  .avatar .presence.on { background: var(--online); }
  .item .meta { flex: 1; min-width: 0; }
  .item .name { font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .item .sub { color: var(--muted); font-size: 11px; display: flex; align-items: center;
    gap: 6px; min-width: 0; }
  .item .sub .preview { flex: 1; min-width: 0; white-space: nowrap; overflow: hidden;
    text-overflow: ellipsis; }
  .item .sub .subtime { flex: 0 0 auto; font-size: 10px; color: var(--muted); }
  .item .badge { background: var(--accent); color: var(--accent-fg); font-size: 10px; border-radius: 10px;
    padding: 1px 6px; min-width: 18px; text-align: center; }
  .empty { color: var(--muted); text-align: center; padding: 30px 12px; font-size: 12px; }
  #chat { flex: 1; display: flex; flex-direction: column; min-width: 0; background: var(--bg);
    position: relative; overflow: hidden; }
  #bgShapes { position: absolute; inset: 0; width: 100%; height: 100%; display: block;
    pointer-events: none; z-index: 0; will-change: transform; }
  #chat > *:not(#bgShapes) { position: relative; z-index: 1; }
  #chatHeader { margin: 10px 14px 0; padding: 10px 16px; background: var(--panel);
    border: 1px solid transparent; border-radius: 22px; box-shadow: none;
    display: flex; align-items: center; gap: 12px; }
  #chatHeader .name { font-weight: 700; font-size: 15px; }
  #chatHeader .fp { color: var(--muted); font-size: 11px; font-family: monospace; }
  #chatHeader .spacer { flex: 1; }
  .chat-avatar { width: 36px; height: 36px; flex: 0 0 36px; border-radius: 50%;
    background: var(--panel2); color: var(--accent); font-weight: 700;
    display: flex; align-items: center; justify-content: center; overflow: hidden; }
  .chat-avatar img { width: 100%; height: 100%; object-fit: cover; }
  .iconbtn { background: transparent; border: 1px solid var(--border); color: var(--muted);
    border-radius: 999px; padding: 6px 12px; cursor: pointer; font-size: 12px;
    transition: color var(--fast) var(--ease), border-color var(--fast) var(--ease),
      background-color var(--fast) var(--ease), transform .12s var(--ease); }
  .iconbtn:hover { color: var(--text); border-color: var(--accent); background: var(--selected); }
  .iconbtn:active { transform: scale(.96); }
  .iconbtn.on { color: var(--warn); border-color: var(--warn); }
  .dotsbtn { background: transparent; border: none; color: var(--muted); cursor: pointer;
    padding: 4px 6px; border-radius: 50%; line-height: 0;
    transition: color var(--fast) var(--ease), transform .12s var(--ease); }
  .dotsbtn:hover { color: var(--text); background: transparent; }
  .dotsbtn:active { transform: scale(.94); }
  .dotsbtn svg { width: 18px; height: 18px; fill: currentColor; display: block; }
  #messagesWrap { flex: 1; min-height: 0; position: relative; display: flex; }
  #messagesWrap::before { content: ''; position: absolute; left: 0; right: 12px;
    top: 0; height: 22px; z-index: 3; pointer-events: none;
    background: linear-gradient(var(--bg), transparent); }
  #messages { flex: 1; min-height: 0; overflow-y: auto; padding: 22px 18px;
    display: flex; flex-direction: column; gap: 8px; will-change: scroll-position; }
  /* 统一细窄圆角滚动条：聊天、列表、抽屉、弹窗、表情网格与文本框 */
  #messages, .list, #drawer, .modal-box, .emoji-grid,
  .emoji-popover-grid, textarea {
    scrollbar-width: thin;
    scrollbar-color: var(--scroll-thumb) transparent;
  }
  #messages::-webkit-scrollbar,
  .list::-webkit-scrollbar,
  #drawer::-webkit-scrollbar,
  .modal-box::-webkit-scrollbar,
  .emoji-grid::-webkit-scrollbar,
  .emoji-popover-grid::-webkit-scrollbar,
  textarea::-webkit-scrollbar { width: 8px; height: 8px; }
  #messages::-webkit-scrollbar-track,
  .list::-webkit-scrollbar-track,
  #drawer::-webkit-scrollbar-track,
  .modal-box::-webkit-scrollbar-track,
  .emoji-grid::-webkit-scrollbar-track,
  .emoji-popover-grid::-webkit-scrollbar-track,
  textarea::-webkit-scrollbar-track { background: transparent; }
  #messages::-webkit-scrollbar-thumb,
  .list::-webkit-scrollbar-thumb,
  #drawer::-webkit-scrollbar-thumb,
  .modal-box::-webkit-scrollbar-thumb,
  .emoji-grid::-webkit-scrollbar-thumb,
  .emoji-popover-grid::-webkit-scrollbar-thumb,
  textarea::-webkit-scrollbar-thumb {
    background: var(--scroll-thumb);
    border-radius: 999px;
    border: 2px solid transparent;
    background-clip: padding-box;
    min-height: 32px;
  }
  #messages::-webkit-scrollbar-thumb:hover,
  .list::-webkit-scrollbar-thumb:hover,
  #drawer::-webkit-scrollbar-thumb:hover,
  .modal-box::-webkit-scrollbar-thumb:hover,
  .emoji-grid::-webkit-scrollbar-thumb:hover,
  .emoji-popover-grid::-webkit-scrollbar-thumb:hover,
  textarea::-webkit-scrollbar-thumb:hover {
    background: var(--scroll-thumb-hover);
    background-clip: padding-box;
  }
  #messages::-webkit-scrollbar-button,
  .list::-webkit-scrollbar-button,
  #drawer::-webkit-scrollbar-button,
  .modal-box::-webkit-scrollbar-button,
  .emoji-grid::-webkit-scrollbar-button,
  .emoji-popover-grid::-webkit-scrollbar-button,
  textarea::-webkit-scrollbar-button { display: none; }
  #messages::-webkit-scrollbar-corner,
  .list::-webkit-scrollbar-corner,
  #drawer::-webkit-scrollbar-corner,
  .modal-box::-webkit-scrollbar-corner,
  .emoji-grid::-webkit-scrollbar-corner,
  .emoji-popover-grid::-webkit-scrollbar-corner,
  textarea::-webkit-scrollbar-corner { background: transparent; }
  /* 联系人列表顶部的同步任务进度 */
  #syncProgressPanel { flex: 0 0 auto; margin: 0 8px; padding: 0 12px;
    border: 1px solid transparent; border-radius: 16px; background: var(--panel);
    box-shadow: none; max-height: 0; opacity: 0; transform: translateY(-8px);
    overflow: hidden; pointer-events: none;
    scrollbar-width: thin; scrollbar-color: var(--scroll-thumb) transparent;
    transition: max-height .28s var(--ease), opacity .22s var(--ease),
      transform .28s var(--ease), margin .28s var(--ease), padding .28s var(--ease),
      border-color .24s var(--ease), box-shadow .24s var(--ease); }
  #syncProgressPanel.show { margin: 14px 8px 10px; padding: 10px 12px;
    border-color: var(--border); box-shadow: 0 2px 8px rgba(16,24,40,.05);
    opacity: 1; transform: none; overflow-y: auto; pointer-events: auto; }
  #syncProgressPanel .spt-title { display: flex; align-items: center; justify-content: space-between;
    gap: 8px; margin-bottom: 8px; font-size: 11px; color: var(--muted); }
  #syncProgressPanel .spt-title span:first-child { color: var(--text); font-weight: 600; }
  .sync-progress-row + .sync-progress-row { margin-top: 10px; padding-top: 10px;
    border-top: 1px solid var(--border); }
  .sync-progress-head { display: flex; align-items: baseline; justify-content: space-between;
    gap: 8px; font-size: 12px; font-weight: 600; }
  .sync-progress-head span:last-child { color: var(--muted); font-variant-numeric: tabular-nums; }
  .sync-progress-track { height: 4px; margin-top: 5px; border-radius: 999px;
    background: var(--border); overflow: hidden; }
  .sync-progress-track i { display: block; height: 100%; width: 0; border-radius: 999px;
    background: var(--accent); transition: width .2s var(--ease); }
  .sync-progress-track.indeterminate i { width: 35%; animation: spSlide 1.2s ease-in-out infinite; }
  .sync-progress-meta { margin-top: 4px; font-size: 10px; color: var(--muted);
    line-height: 1.5; word-break: break-all; }
  #syncProgressPanel::-webkit-scrollbar { width: 8px; }
  #syncProgressPanel::-webkit-scrollbar-track { background: transparent; }
  #syncProgressPanel::-webkit-scrollbar-thumb { background: var(--scroll-thumb);
    border-radius: 999px; border: 2px solid transparent; background-clip: padding-box; }
  #syncProgressPanel::-webkit-scrollbar-thumb:hover { background: var(--scroll-thumb-hover);
    background-clip: padding-box; }
  @keyframes spSlide { 0% { transform: translateX(-120%); } 100% { transform: translateX(320%); } }
  html[data-theme="dark"] #syncProgressPanel.show { box-shadow: 0 3px 10px rgba(0,0,0,.2); }
  .older-hint { text-align: center; color: var(--muted); font-size: 11px; padding: 2px 0 8px; flex: 0 0 auto; }
  .row { display: flex; }
  .row.out { justify-content: flex-end; }
  .bubble { max-width: 70%; padding: 6px 12px; border-radius: 20px; word-wrap: break-word;
    white-space: pre-wrap; line-height: 1.42; }
  .row.in .bubble { background: var(--panel); border: 1px solid var(--border);
    border-bottom-left-radius: 6px; }
  .row.out .bubble { background: var(--me); border-bottom-right-radius: 6px; }
  /* 纯表情消息不显示气泡背景，只留表情本身 */
  .row.in .bubble.emoji-only, .row.out .bubble.emoji-only {
    background: transparent; border: none; padding: 0; border-radius: 0; }
  .bubble .time { display: inline-flex; align-items: center; gap: 2px; margin-left: 8px;
    font-size: 10px; color: var(--muted); white-space: nowrap; vertical-align: bottom; }
  .bubble .time .sticon { display: inline-flex; }
  .bubble .time svg { width: 11px; height: 11px; display: block; }
  .bubble .time.filetime { display: flex; justify-content: flex-end; margin: 2px 0 0; }
  .sticon.failed { color: var(--muted); }
  .sticon.sending { color: var(--muted); }
  .day { text-align: center; color: var(--muted); font-size: 11px; margin: 10px 0; }
  #composer { position: relative; margin: 6px 12px 10px; padding: 5px 6px; background: var(--panel);
    border: 1px solid transparent; border-radius: 999px; display: flex; gap: 5px;
    align-items: center; box-shadow: 0 8px 22px rgba(16,24,40,.10); }
  #composer textarea { flex: 1; background: transparent; border: none; color: var(--text);
    border-radius: 999px; padding: 7px 10px; resize: none; font-size: 13px; font-family: inherit;
    outline: none; max-height: 84px; min-height: 34px; height: 34px; line-height: 20px;
    -webkit-appearance: none; appearance: none; scrollbar-width: none; }
  /* 全局 textarea 滚动条会在输入框右缘形成一条竖杠，正好夹在输入框与发送键之间 */
  #composer textarea::-webkit-scrollbar { display: none; width: 0; height: 0; }
  #composer textarea:focus { border-color: transparent; }
  #composer button { border: none; cursor: pointer; font-size: 13px; }
  #composer button:disabled { opacity: .5; cursor: not-allowed; }
  #composer button.filebtn { flex: 0 0 30px; width: 30px; height: 30px; min-width: 30px;
    align-self: center; padding: 0; display: inline-flex; align-items: center; justify-content: center;
    background: var(--panel2); color: var(--muted); border-radius: 50%;
    transition: background-color var(--fast) var(--ease), color var(--fast) var(--ease),
      transform .12s var(--ease); }
  #composer button.filebtn:hover { background: var(--selected); color: var(--accent); }
  #composer button.filebtn:active { transform: scale(.94); }
  #composer button.filebtn svg { width: 16px; height: 16px; display: block; fill: none;
    stroke: currentColor; stroke-width: 1.9; stroke-linecap: round; stroke-linejoin: round; }
  #composer button.sendbtn { flex: 0 0 32px; width: 32px; height: 32px; min-width: 32px;
    align-self: center; padding: 0; display: inline-flex; align-items: center; justify-content: center;
    background: var(--accent); color: var(--accent-fg); border-radius: 50%;
    box-shadow: 0 4px 12px rgba(31,35,40,.26);
    transition: background-color var(--fast) var(--ease), transform .12s var(--ease); }
  #composer button.sendbtn:hover { background: var(--accent2); }
  #composer button.sendbtn:active { transform: scale(.94); }
  #composer button.sendbtn svg { width: 16px; height: 16px; display: block;
    transform: translateX(1px);
    transition: opacity .12s var(--ease), transform .12s var(--ease); }
  /* 图标切换：先淡出微缩，换完再淡入，避免生硬跳变（不旋转，否则像弹一下） */
  #composer button.sendbtn.swapping svg { opacity: 0;
    transform: translateX(1px) scale(.72); }
  .file-status { display: none; margin: 0 22px 4px; padding: 7px 12px; font-size: 11px;
    color: var(--muted); background: var(--panel); border-radius: 14px;
    box-shadow: 0 4px 12px rgba(16,24,40,.06); }
  .file-status .fsbar { height: 3px; margin-top: 5px; border-radius: 999px;
    background: var(--border); overflow: hidden; }
  .file-status .fsbar i { display: block; height: 100%; width: 0; border-radius: 999px;
    background: var(--accent); transition: width .15s var(--ease); }
  .filecard { min-width: 180px; padding: 8px 10px; border-radius: 16px;
    background: var(--panel2); }
  .filecard .fname { font-weight: 600; word-break: break-all; }
  .filecard .fmeta { color: var(--muted); font-size: 11px; margin-top: 3px; }
  .filecard .fdl { display: inline-block; margin-top: 6px; color: var(--accent);
    font-size: 12px; text-decoration: none; }
  .filecard .fdl:hover { text-decoration: underline; }
  /* 图片消息：缩略图 + 点击查看大图 */
  .filecard .imgthumb { display: block; margin: 0 0 8px; padding: 0; border: none;
    background: transparent; cursor: zoom-in; max-width: 100%; }
  .filecard .imgthumb img { display: block; width: auto; height: auto; max-width: 260px;
    max-height: 200px; border-radius: 12px; object-fit: cover; }
  /* 视频消息：内联播放器 */
  .filecard .vidthumb { display: block; width: 100%; max-width: 320px; max-height: 240px;
    margin: 0 0 8px; border-radius: 12px; background: #000; }
  .filecard .fprogress { height: 4px; margin-top: 7px; border-radius: 999px;
    background: var(--border); overflow: hidden; }
  .filecard .fprogress i { display: block; height: 100%; width: 0; border-radius: 999px;
    background: var(--accent); transition: width .18s var(--ease); }
  .filecard .fcancel { display: inline-block; margin-left: 8px; padding: 0;
    border: none; background: transparent; color: var(--muted); font-size: 11px;
    cursor: pointer; }
  .filecard .fcancel:hover { color: var(--accent); }
  .filecard .fcancel:disabled { opacity: .5; cursor: default; }
  /* 语音条：按住说话、气泡内播放（8kHz/16bit 单声道 WAV） */
  /* 语音模式：输入框让位给「按住说话」大按钮 */
  #composer .composer-input-wrap { position: relative; flex: 1 1 auto; min-width: 0;
    display: flex; align-items: center; }
  #composer .voice-hold { position: absolute; inset: 0; display: flex; align-items: center;
    justify-content: center; min-height: 34px; margin: 0; padding: 0 12px;
    border: 1px solid var(--border); border-radius: 999px;
    background: var(--panel2); color: var(--text); font-size: 13px;
    font-family: inherit; cursor: pointer; touch-action: none;
    -webkit-user-select: none; user-select: none; -webkit-touch-callout: none;
    opacity: 0; transform: translateY(4px) scale(.985); pointer-events: none;
    transition: background-color var(--fast) var(--ease), color var(--fast) var(--ease),
      opacity .18s var(--ease), transform .22s var(--ease); }
  #composer .voice-hold:focus { outline: none; }
  #composer .voice-hold:focus-visible { outline: 2px solid var(--accent);
    outline-offset: 2px; }
  #composer .voice-hold.recording { background: var(--accent);
    color: var(--accent-fg); border-color: var(--accent); }
  #composer .voice-hold:hover { background: var(--selected);
    color: var(--text); border-color: var(--accent); }
  #composer .voice-hold.recording:hover { background: var(--accent);
    color: var(--accent-fg); border-color: var(--accent); }
  #composer.voice-mode textarea { opacity: 0; transform: translateY(-4px); pointer-events: none; }
  #composer.voice-mode .voice-hold { opacity: 1; transform: none; pointer-events: auto; }
  /* 发送键三态：纸飞机（有内容）/ 话筒（空）/ 键盘（语音模式） */
  #composer button.sendbtn.is-mic, #composer button.sendbtn.is-kbd {
    background: var(--panel2); color: var(--text); box-shadow: none; }
  #composer button.sendbtn.is-mic:hover, #composer button.sendbtn.is-kbd:hover {
    background: var(--selected); }
  /* 图标填充交给 svg 自身的 fill（纸飞机实心、话筒/键盘描边），不在这里统一覆盖 */
  .voice-bubble { display: flex; align-items: center; gap: 7px; min-width: 96px;
    max-width: 100%; cursor: pointer; user-select: none; -webkit-user-select: none; }
  .voice-bubble .vb-play { flex: 0 0 26px; width: 26px; height: 26px; min-width: 26px;
    padding: 0; border: none; border-radius: 50%; background: transparent;
    color: var(--text); display: inline-flex; align-items: center;
    justify-content: center; cursor: pointer; }
  .voice-bubble .vb-play svg { width: 15px; height: 15px; display: block; }
  .voice-bubble .vb-wave { flex: 1; display: flex; align-items: center; gap: 2px;
    height: 22px; min-width: 42px; overflow: hidden; }
  .voice-bubble .vb-wave i { flex: 1 1 2px; min-width: 2px; border-radius: 2px;
    background: currentColor; opacity: .32; transition: opacity .12s linear; }
  .voice-bubble .vb-wave i.on { opacity: .9; }
  .voice-bubble .vb-sec { flex: 0 0 auto; font-size: 11px; color: var(--muted);
    font-variant-numeric: tabular-nums; }
  .voice-bubble.playing .vb-play { color: var(--accent); }
  /* 发送中的加载圈：静态虚线圆看起来像卡死，补一个旋转动画 */
  .voice-bubble .vb-play.spin svg { animation: foc-voice-spin .9s linear infinite; }
  @keyframes foc-voice-spin { to { transform: rotate(1turn); } }
  @media (prefers-reduced-motion: reduce) {
    .voice-bubble .vb-play.spin svg { animation: none; }
  }
  /* 录音浮层：跟随主题（浅色白底 / 深色深底），波形用 --accent（深色下即白色） */
  /* 收起时必须 display:none：常驻的透明元素仍参与布局，会把下面的输入框顶上去 */
  .voice-hud { position: fixed; left: 0; right: 0; bottom: 92px; z-index: 90;
    display: none; justify-content: center; pointer-events: none;
    opacity: 0; transform: translateY(10px) scale(.96);
    transition: opacity .16s var(--ease), transform .18s var(--ease); }
  .voice-hud.on { display: flex; opacity: 1; transform: none; }
  .voice-hud .vh-inner { min-width: 196px; max-width: 74vw; padding: 13px 18px 12px;
    border-radius: 18px; background: var(--panel); color: var(--text);
    border: 1px solid var(--border); box-shadow: 0 12px 30px rgba(16,24,40,.18);
    display: flex; flex-direction: column; align-items: center; gap: 7px;
    transition: background-color .15s var(--ease), border-color .15s var(--ease);
  }
  .voice-hud .vh-wave { display: flex; align-items: center; justify-content: center;
    gap: 3px; height: 28px; }
  .voice-hud .vh-wave i { width: 3px; height: 5px; border-radius: 2px;
    background: var(--accent); transition: height .09s linear; }
  .voice-hud .vh-time { font-size: 15px; letter-spacing: .5px;
    font-variant-numeric: tabular-nums; }
  .voice-hud .vh-max { margin-left: 5px; font-size: 11px; color: var(--muted); }
  .voice-hud .vh-hint { font-size: 11px; color: var(--muted); }
  .voice-hud.cancel .vh-inner { background: #c63c3c; border-color: #c63c3c; color: #fff; }
  .voice-hud.cancel .vh-wave i { background: #fff; }
  .voice-hud.cancel .vh-hint { color: #fff; opacity: .9; }
  @media (prefers-reduced-motion: reduce) {
    .voice-hud { transition: none; }
  }
  /* 免打扰：明确的按钮样式（点击切换状态，逻辑不变） */
  .mutebtn { display: inline-flex; align-items: center; justify-content: center;
    min-height: 32px; padding: 5px 14px; border: 1px solid var(--border);
    border-radius: 999px; background: var(--panel2); color: var(--text);
    font-size: 12px; line-height: 1.2; cursor: pointer; }
  .mutebtn:hover { border-color: var(--accent); background: var(--selected); }
  .mutebtn:active { transform: scale(.97); }
  .mutebtn.on { border-color: var(--warn); color: var(--warn); background: transparent; }
  #groupMuteBtn.mutebtn { width: 100%; border-radius: 10px; min-height: 36px; }
  /* 独立媒体消息：图片/视频不再放进聊天气泡，单独成条展示。
     时间与发送进度统一排在消息内容下方，不再跟在内容后面 */
  .media-msg { display: flex; flex-direction: column; align-items: flex-start;
    max-width: 78%; margin: 2px 0; }
  .row.out .media-msg { margin-left: auto; align-items: flex-end; }
  .row.in .media-msg { margin-right: auto; }
  .media-msg .filecard { min-width: 0; padding: 4px; border-radius: 14px;
    background: transparent; }
  html[data-theme="dark"] .media-msg .filecard { background: transparent; }
  .media-msg .imgthumb { margin: 0; border-radius: 12px; overflow: hidden; }
  .media-msg .imgthumb img { max-width: 240px; max-height: 280px; border-radius: 12px; }
  .media-msg .vidthumb { max-width: 280px; max-height: 300px; margin: 0; border-radius: 12px; }
  /* 图片/视频消息不显示文件名（DOM 保留，供预览/保存时取名称） */
  .media-msg .fname { display: none; }
  .media-msg .fmeta { padding: 0 4px; }
  .media-msg .fdl, .media-msg .fcancel, .media-msg .fprogress { margin-left: 4px; }
  /* 发送进度条独立成行，落在内容下方 */
  .media-msg .fprogress { margin: 7px 4px 0; }
  .media-msg .time { display: inline-flex; align-items: center; gap: 2px; margin-left: 4px;
    font-size: 10px; color: var(--muted); white-space: nowrap; vertical-align: bottom; }
  .media-msg .time .sticon { display: inline-flex; }
  .media-msg .time svg { width: 11px; height: 11px; display: block; }
  /* 时间独立成行、贴在内容下方 */
  .media-msg .time.filetime { display: flex; align-self: flex-end;
    justify-content: flex-end; margin: 4px 4px 0; }
  .img-viewer { position: fixed; inset: 0; z-index: 80; display: none; flex-direction: column;
    align-items: center; justify-content: center; gap: 12px; padding: 24px;
    background: rgba(8,10,14,.82); }
  .img-viewer.open { display: flex; animation: focViewerIn .22s var(--ease) both; }
  @keyframes focViewerIn {
    from { opacity: 0; transform: scale(.97); }
    to { opacity: 1; transform: scale(1); }
  }
  .img-viewer.open img, .img-viewer.open video { animation: focViewerIn .26s var(--ease) both; }
  .img-viewer img { max-width: 92vw; max-height: 80vh; border-radius: 12px;
    box-shadow: 0 20px 60px rgba(0,0,0,.5); background: var(--panel); }
  .img-viewer-bar { display: flex; align-items: center; gap: 10px; max-width: 92vw;
    color: #fff; font-size: 12px; }
  .img-viewer-bar #imgViewerName { color: rgba(255,255,255,.82); max-width: 58vw;
    overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .img-viewer-bar .iconbtn { background: #26282d;
    border-color: transparent; color: #fff; text-decoration: none; }
  .img-viewer-bar .iconbtn:hover { background: #34373d;
    border-color: transparent; color: #fff; }
  /* 拖拽文件进入聊天页 */
  #chat.dragover { outline: 2px dashed var(--accent); outline-offset: -10px;
    border-radius: 18px; }
  #chat.dragover::after { content: '松开即可发送文件'; position: absolute; left: 50%; top: 50%;
    transform: translate(-50%, -50%); padding: 10px 18px; border-radius: 999px;
    background: var(--panel); border: 1px solid var(--border); color: var(--text);
    font-size: 13px; box-shadow: 0 10px 28px rgba(0,0,0,.18); z-index: 6;
    pointer-events: none; }
  .welcome { margin: auto; text-align: center; color: var(--muted); }
  .welcome h2 { color: var(--text); font-weight: 600; }
  #toast { position: fixed; top: 64px; right: 18px; display: flex; flex-direction: column; gap: 8px; z-index: 50; pointer-events: none; }
  .toast { background: var(--panel); border: 1px solid var(--border); border-left: 3px solid var(--accent);
    color: var(--text); padding: 9px 14px; border-radius: 18px; font-size: 12px; max-width: 320px;
    box-shadow: 0 6px 20px rgba(16,24,40,.14); animation: toastIn .22s var(--ease);
    transition: opacity .18s var(--ease), transform .18s var(--ease); }
  .toast.err { border-left-color: var(--err); }
  .toast.out { opacity: 0; transform: translateY(-6px); }
  /* 消息右键菜单 */
  .msg-menu { position: fixed; z-index: 90; min-width: 156px; padding: 5px;
    background: var(--panel); border: 1px solid var(--border); border-radius: 14px;
    box-shadow: 0 12px 30px rgba(16,24,40,.18); display: none; }
  .msg-menu.open { display: block; animation: menuIn .14s var(--ease); }
  .msg-menu-item { width: 100%; display: flex; align-items: center; gap: 8px;
    background: transparent; border: none; color: var(--text); text-align: left;
    padding: 8px 10px; border-radius: 10px; cursor: pointer; font-size: 12px; }
  .msg-menu-item:hover { background: var(--selected); }
  .msg-menu-item svg { width: 14px; height: 14px; fill: none; stroke: currentColor;
    stroke-width: 1.5; stroke-linecap: round; stroke-linejoin: round; }
  .msg-menu-sep { height: 1px; margin: 4px 6px; background: var(--border); }
  @keyframes menuIn { from { opacity: 0; transform: translateY(-4px) scale(.97); }
    to { opacity: 1; transform: none; } }
  html[data-theme="dark"] .msg-menu { box-shadow: 0 12px 30px rgba(0,0,0,.5); }
  @keyframes toastIn { from { opacity: 0; transform: translateY(-8px) scale(.98); } to { opacity: 1; transform: none; } }
  /* detail drawer */
  #drawer { position: fixed; top: 0; right: 0; width: 320px; height: 100%; background: var(--panel);
    border-left: 1px solid var(--border); border-radius: 28px 0 0 28px;
    box-shadow: -10px 0 30px rgba(16,24,40,.08);
    transform: translateX(340px);
    transition: transform var(--normal) var(--ease), box-shadow var(--normal) var(--ease);
    z-index: 40; padding: 18px;
    display: flex; flex-direction: column; gap: 14px; overflow-y: auto; }
  #drawer.open { transform: translateX(0); }
  #drawer h3 { margin: 0; font-size: 15px; }
  #drawer label { font-size: 11px; color: var(--muted); display: block; margin-bottom: 4px; }
  #drawer input { width: 100%; background: var(--bg); border: 1px solid var(--border); color: var(--text);
    border-radius: 999px; padding: 9px 14px; font-size: 12px; outline: none; }
  #drawer input:focus { border-color: var(--accent); }
  #drawer .row2 { display: flex; gap: 8px; }
  #drawer .row2 input { flex: 1; }
  #drawer .row2 button { background: var(--accent); border: none; color: var(--accent-fg); border-radius: 999px;
    padding: 0 16px; cursor: pointer; font-size: 12px; }
  #drawer .close { align-self: flex-end; background: transparent; border: none; color: var(--muted);
    cursor: pointer; font-size: 18px; transition: color var(--fast) var(--ease), transform .12s var(--ease); }
  #drawer .close:hover { color: var(--text); transform: scale(1.08); }
  #mask { position: fixed; inset: 0; background: rgba(16,24,40,.28); z-index: 30;
    opacity: 0; visibility: hidden; pointer-events: none;
    transition: opacity .18s var(--ease), visibility .18s var(--ease); }
  #mask.open { opacity: 1; visibility: visible; pointer-events: auto; }
  .kv { font-size: 12px; }
  /* 标题与内容原本贴在两行、间距为 0：长 ID 尚可，按钮就顶到标题下面了 */
  .kv .k { color: var(--muted); display: block; margin-bottom: 4px; }
  /* 「消息通知」这一行是按钮而非文本，比纯文本再多留一点呼吸空间 */
  #drawer .kv .mutebtn { margin-top: 4px; }
  .kv .v { font-family: monospace; word-break: break-all; }
  /* 无身份占位联系人 */
  .item.pending .name { color: var(--muted); }
  .item.pending .sub { color: var(--muted); }
  .item .tag { font-size: 10px; color: var(--warn); border: 1px solid var(--warn);
    border-radius: 999px; padding: 0 7px; flex: 0 0 auto; }
  .item-del { margin-left: 4px; flex: 0 0 auto; background: transparent; border: 1px solid var(--border);
    color: var(--muted); border-radius: 999px; padding: 3px 10px; font-size: 11px; cursor: pointer;
    transition: color var(--fast) var(--ease), border-color var(--fast) var(--ease),
      background-color var(--fast) var(--ease); }
  .item-del:hover { color: var(--err); border-color: var(--err); background: rgba(198,40,40,.08); }
  .msender { font-size: 10px; color: var(--muted); margin-bottom: 2px; line-height: 1.4; }
  .gdelivery { display: inline-flex; align-items: center; margin-left: 6px; padding: 0 6px;
    height: 16px; border: 1px solid var(--border); border-radius: 9px; background: transparent;
    color: var(--muted); font-size: 10px; cursor: pointer; vertical-align: bottom; }
  .gdelivery:hover { color: var(--text); border-color: var(--accent); }
  #groupModal .modal-box { display: flex; flex-direction: column; }
  #groupModal .modal-box > * { flex-shrink: 0; }
  #groupModal .modal-box h3 { margin-bottom: 6px; }
  #groupModal .modal-box .hint { margin: 0 0 10px; }
  #groupMuteBtn.mutebtn { width: 100%; min-height: 42px; margin: 0 0 12px; border-radius: 999px; }
  #groupMembers { display: flex; flex-direction: column; gap: 8px; margin: 0 0 12px; }
  .gmember { display: flex; align-items: center; gap: 8px; padding: 10px 12px;
    border-radius: 16px; background: var(--panel2); }
  .gmember .gname { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .gmember .role { flex: 0 0 auto; font-size: 10px; color: var(--accent); background: var(--selected);
    border-radius: 999px; padding: 2px 8px; }
  .gmember .iconbtn { flex: 0 0 auto; padding: 4px 10px; font-size: 11px; color: var(--muted);
    border-color: transparent; background: transparent; }
  .gmember .iconbtn:hover { color: var(--err); border-color: transparent; background: rgba(198,40,40,.08); }
  #groupAddRow { display: flex; align-items: center; gap: 8px; margin-top: 0; }
  #groupAddPicker { flex: 1; min-width: 0; height: 42px; display: flex; align-items: center;
    justify-content: space-between; gap: 8px; padding: 0 16px; border: 1px solid transparent;
    border-radius: 999px; background: var(--panel2); color: var(--text); font-size: 12px;
    font-family: inherit; cursor: pointer; text-align: left; }
  #groupAddPicker:disabled { opacity: .55; cursor: not-allowed; }
  #groupAddPicker span { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  #groupAddPicker svg { width: 14px; height: 14px; flex: 0 0 14px; fill: none; stroke: currentColor;
    stroke-width: 2; stroke-linecap: round; stroke-linejoin: round; opacity: .65; }
  #groupAddBtn { flex: 0 0 auto; height: 42px; display: inline-flex; align-items: center; justify-content: center;
    gap: 6px; padding: 0 16px; border: none; border-radius: 999px; background: var(--accent);
    color: var(--accent-fg); font-size: 12px; font-weight: 500; cursor: pointer; white-space: nowrap;
    transition: background-color var(--fast) var(--ease), box-shadow var(--fast) var(--ease),
      transform .12s var(--ease), opacity var(--fast) var(--ease); }
  #groupAddBtn svg { width: 14px; height: 14px; fill: none; stroke: currentColor; stroke-width: 2.2;
    stroke-linecap: round; stroke-linejoin: round; }
  #groupAddBtn:not(:disabled):hover { background: var(--accent2); box-shadow: 0 4px 14px rgba(31,35,40,.2); }
  #groupAddBtn:not(:disabled):active { transform: scale(.97); }
  #groupAddBtn:disabled { opacity: .55; cursor: not-allowed; }
  #groupLeaveBtn { margin-top: 12px; }
  .group-picker-box { display: flex; flex-direction: column; max-height: 72vh; }
  .group-picker-list { flex: 1; min-height: 0; display: flex; flex-direction: column; gap: 8px;
    overflow-y: auto; margin-top: 4px; }
  .group-picker-item { display: flex; align-items: center; gap: 10px; width: 100%;
    padding: 10px 12px; border: 1px solid transparent; border-radius: 16px;
    background: var(--panel2); color: var(--text); font-family: inherit;
    text-align: left; cursor: pointer; }
  .group-picker-item.selected { background: var(--selected); box-shadow: inset 0 0 0 1px var(--accent); }
  .group-picker-item .avatar { width: 36px; height: 36px; flex: 0 0 36px; font-size: 14px; }
  .group-picker-info { flex: 1; min-width: 0; }
  .group-picker-info .name { font-size: 14px; font-weight: 600; overflow: hidden;
    text-overflow: ellipsis; white-space: nowrap; }
  .group-picker-info .sub { margin-top: 2px; font-size: 11px; color: var(--muted);
    font-family: monospace; }
  .group-picker-check { flex: 0 0 auto; color: var(--accent); font-size: 16px; opacity: 0; }
  .group-picker-item.selected .group-picker-check { opacity: 1; }
  .group-picker-empty { padding: 24px 0; color: var(--muted); font-size: 12px; text-align: center; }
  #emojiModal .modal-box { display: flex; flex-direction: column; }
  #emojiModal .modal-box .hint { margin: 0 0 12px; }
  #emojiModal .ghostbtn { width: 100%; margin-top: 12px; }
  .emoji-img { width: 80px; height: 80px; object-fit: contain; vertical-align: middle;
    border-radius: 6px; margin: 2px 0; }
  .emoji-grid { display: grid; grid-template-columns: repeat(auto-fill, 80px); gap: 10px;
    max-height: 300px; overflow-y: auto; padding: 4px 0; align-items: start; }
  .emoji-cell { position: relative; width: 80px; height: 80px; display: flex;
    align-items: center; justify-content: center; border: 1px solid var(--border);
    border-radius: 10px; background: var(--panel2); cursor: pointer;
    transition: border-color var(--fast) var(--ease), background-color var(--fast) var(--ease); }
  .emoji-cell:hover { border-color: var(--accent); background: var(--panel); }
  .emoji-cell img { width: 80px; height: 80px; object-fit: contain; pointer-events: none; }
  .emoji-del { position: absolute; top: -7px; right: -7px; width: 20px; height: 20px;
    border-radius: 50%; border: 1px solid var(--border); background: var(--panel);
    color: var(--muted); font-size: 13px; line-height: 1; cursor: pointer; padding: 0;
    display: flex; align-items: center; justify-content: center; }
  .emoji-del:hover { color: var(--err); border-color: var(--err); }
  .emoji-move { position: absolute; bottom: 3px; width: 18px; height: 18px; padding: 0;
    border-radius: 50%; border: 1px solid var(--border); background: var(--panel);
    color: var(--muted); cursor: pointer; display: flex; align-items: center;
    justify-content: center;
    transition: color var(--fast) var(--ease), border-color var(--fast) var(--ease),
      opacity var(--fast) var(--ease); }
  .emoji-move.left { left: 3px; }
  .emoji-move.right { right: 3px; }
  .emoji-move:hover:not(:disabled) { color: var(--accent); border-color: var(--accent); }
  .emoji-move:disabled { opacity: .3; cursor: default; }
  .emoji-move svg { width: 10px; height: 10px; fill: none; stroke: currentColor;
    stroke-width: 1.6; stroke-linecap: round; stroke-linejoin: round; }
  .emoji-empty { grid-column: 1 / -1; color: var(--muted); font-size: 12px;
    padding: 18px 0; text-align: center; }
  .emoji-popover { position: absolute; left: 4px; bottom: calc(100% + 10px); width: 450px;
    max-width: calc(100% - 8px);
    background: var(--panel); border: 1px solid var(--border); border-radius: 14px;
    box-shadow: 0 14px 40px rgba(16,24,40,.18); padding: 10px; display: none;
    z-index: 40; }
  .emoji-popover.open { display: block; animation: emojiPopIn .18s var(--ease);
    transform-origin: left bottom; }
  .emoji-popover.closing { display: block; pointer-events: none;
    animation: emojiPopOut .14s var(--ease) forwards; transform-origin: left bottom; }
  @keyframes emojiPopIn {
    from { opacity: 0; transform: translateY(8px) scale(.96); }
    to { opacity: 1; transform: none; }
  }
  @keyframes emojiPopOut {
    from { opacity: 1; transform: none; }
    to { opacity: 0; transform: translateY(6px) scale(.97); }
  }
  .emoji-popover-head { display: flex; align-items: center; justify-content: space-between;
    gap: 8px; padding: 0 2px 8px; color: var(--text); font-size: 12px; font-weight: 500; }
  #composer .emoji-popover-head button { border: 1px solid var(--border); background: var(--panel2);
    color: var(--text); font-size: 12px; line-height: 1.4; font-weight: 500; cursor: pointer;
    padding: 3px 10px; border-radius: 999px;
    transition: color var(--fast) var(--ease), background-color var(--fast) var(--ease),
      border-color var(--fast) var(--ease); }
  #composer .emoji-popover-head button:not(:disabled):hover {
    color: var(--text); background: var(--selected); border-color: var(--accent); box-shadow: none; }
  #composer .emoji-popover-head button:focus-visible {
    outline: none; color: var(--text); background: var(--selected); border-color: var(--accent);
    box-shadow: 0 0 0 3px rgba(31,35,40,.16);
  }
  .emoji-popover-grid { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr));
    gap: 7px; max-height: 260px; overflow-y: auto; justify-content: center; }
  .emoji-popover-grid .emoji-cell { width: 100%; height: auto; aspect-ratio: 1; }
  .emoji-popover-grid .emoji-cell img { width: 100%; height: 100%; }
  .emoji-popover-hint { color: var(--muted); font-size: 10px; text-align: center;
    padding-top: 8px; }
  .ghostbtn { width: 100%; height: 36px; margin-top: 12px; border: 1px solid var(--border);
    border-radius: 999px; background: transparent; color: var(--text); font-size: 12px;
    cursor: pointer; transition: border-color var(--fast) var(--ease), color var(--fast) var(--ease); }
  .ghostbtn:hover { border-color: var(--accent); color: var(--accent); }
  .ghostbtn.on { border-color: var(--warn); color: var(--warn); }
  .danger-btn { width: 100%; margin-top: 4px; background: transparent; border: 1px solid var(--err);
    color: var(--err); border-radius: 999px; padding: 9px 14px; font-size: 12px; cursor: pointer;
    transition: background-color var(--fast) var(--ease), color var(--fast) var(--ease); }
  .danger-btn:hover { background: rgba(198,40,40,.08); }
  /* 设置卡片里的开关行：不中继数据 */
  .own-data-row { display: flex; align-items: flex-start; gap: 12px; margin-top: 14px;
    padding: 12px 14px; border: 1px solid var(--border); border-radius: 14px;
    background: var(--panel2); }
  .own-data-text { flex: 1; min-width: 0; }
  .own-data-title { font-size: 13px; font-weight: 600; color: var(--text); }
  .own-data-desc { margin-top: 4px; font-size: 12px; line-height: 1.55; color: var(--muted); }
  .own-data-switch { flex: 0 0 auto; width: 42px; height: 24px; margin-top: 2px; padding: 0;
    border: 0; border-radius: 12px; background: var(--border); position: relative;
    cursor: pointer; transition: background-color .18s var(--ease); }
  .own-data-switch::after { content: ''; position: absolute; left: 2px; top: 2px;
    width: 20px; height: 20px; border-radius: 50%; background: #fff;
    box-shadow: 0 1px 3px rgba(0,0,0,.28);
    transition: transform .18s var(--ease); }
  .own-data-switch.on { background: var(--accent); }
  .own-data-switch.on::after { transform: translateX(18px); }
  .own-data-switch:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
  /* 弹窗：普通弹窗从触发按钮所在角扩散，大悬浮从左侧滑入 */
  .modal-mask { position: fixed; inset: 0; background: rgba(16,24,40,.35); z-index: 60;
    display: flex; align-items: center; justify-content: center;
    opacity: 0; visibility: hidden; pointer-events: none;
    transition: opacity .24s var(--ease), visibility .24s var(--ease); }
  .modal-mask.open { opacity: 1; visibility: visible; pointer-events: auto; }
  .modal-box { background: var(--panel); border: 1px solid var(--border); border-radius: 28px;
    width: 420px; max-width: 92vw; max-height: 90vh; overflow-y: auto; padding: 20px; position: relative;
    box-shadow: 0 16px 40px rgba(16,24,40,.18);
    opacity: 0; transform: scale(0); transform-origin: top left;
    transition: transform .24s var(--ease), opacity .24s var(--ease); }
  .modal-mask.open .modal-box { opacity: 1; transform: scale(1); }
  .modal-box.modal-large {
    transform-origin: left center;
    transform: translateX(-72px) scale(.99);
    transition: transform .32s var(--ease), opacity .32s var(--ease);
    scrollbar-gutter: stable; }
  .modal-mask.open .modal-box.modal-large {
    opacity: 1; transform: translateX(0) scale(1); }
  #cardModal.modal-mask, #groupModal.modal-mask,
  #emojiModal.modal-mask, #offlineModal.modal-mask,
  #syncStatusModal.modal-mask {
    transition-duration: .32s; }
  @media (prefers-reduced-motion: reduce) {
    .modal-mask, #cardModal.modal-mask, #groupModal.modal-mask,
    #emojiModal.modal-mask, #offlineModal.modal-mask,
    #syncStatusModal.modal-mask {
      transition: opacity .12s linear, visibility .12s linear; }
    .modal-box, .modal-box.modal-large {
      transform: none !important; transition: opacity .12s linear !important; }
  }
  .sync-row { display: flex; align-items: flex-start; gap: 10px; padding: 10px 0;
    border-top: 1px solid var(--border); }
  .sync-row:first-child { border-top: none; }
  .sync-main { flex: 1; min-width: 0; }
  .sync-name { font-size: 13px; font-weight: 600; word-break: break-all; }
  .sync-meta { font-size: 11px; color: var(--muted); margin-top: 3px;
    line-height: 1.6; word-break: break-all; }
  .sync-actions { display: flex; gap: 6px; flex: 0 0 auto; }
  .sync-actions button { padding: 5px 10px; border-radius: 999px; border: 1px solid var(--border);
    background: transparent; color: var(--muted); font-size: 11px; cursor: pointer;
    font-family: inherit; transition: color var(--fast) var(--ease),
    background-color var(--fast) var(--ease), border-color var(--fast) var(--ease); }
  .sync-actions button:hover { color: var(--text); background: var(--panel2); }
  .sync-actions button:disabled { opacity: .45; cursor: not-allowed; }
  .sync-actions button.sync-clear:hover { color: var(--err); border-color: var(--err); }
  .modal-box h3 { margin: 0 0 12px; font-size: 15px; padding-right: 24px; }
  .modal-box .close { position: absolute; top: 10px; right: 12px; background: transparent;
    border: none; color: var(--muted); cursor: pointer; font-size: 18px;
    transition: color var(--fast) var(--ease), transform .12s var(--ease); }
  .modal-box .close:hover { color: var(--text); transform: scale(1.08); }
  .modal-box label { font-size: 11px; color: var(--muted); display: block; margin: 10px 0 4px; }
  .modal-box input, .modal-box textarea { width: 100%; background: var(--bg); border: 1px solid var(--border);
    color: var(--text); border-radius: 16px; padding: 9px 14px; font-size: 12px; outline: none;
    font-family: inherit; resize: vertical; }
  .modal-box textarea { border-radius: 20px; }
  .modal-box input:focus, .modal-box textarea:focus { border-color: var(--accent); }
  .modal-box .hint { color: var(--muted); font-size: 11px; margin: 8px 0 0; line-height: 1.6; }
  .modal-box .mErr { color: var(--err); font-size: 11px; margin-top: 6px; min-height: 14px; }
  .modal-box button.primary { background: var(--accent); border: none; color: var(--accent-fg); border-radius: 999px;
    padding: 10px 16px; cursor: pointer; font-size: 13px; width: 100%; margin-top: 12px; }
  .modal-box button.primary:disabled { opacity: .5; cursor: not-allowed; }
  /* 通用对话框（替代浏览器原生 alert/confirm/prompt） */
  .ui-dialog-box { width: 380px; }
  .ui-dialog-msg { color: var(--text); font-size: 13px; line-height: 1.65;
    white-space: pre-wrap; word-break: break-word; }
  .ui-dialog-box #uiDialogInput { margin-top: 12px; }
  .ui-dialog-actions { display: flex; gap: 8px; margin-top: 16px; }
  .ui-dialog-actions button { flex: 1; border: 1px solid var(--border); background: var(--panel2);
    color: var(--text); border-radius: 999px; padding: 9px 14px; cursor: pointer; font-size: 13px;
    transition: background-color var(--fast) var(--ease), border-color var(--fast) var(--ease),
      color var(--fast) var(--ease), transform .12s var(--ease); }
  .ui-dialog-actions button:hover { border-color: var(--accent); color: var(--accent); }
  .ui-dialog-actions button:active { transform: scale(.97); }
  .ui-dialog-actions button.primary { background: var(--accent); border: none;
    color: var(--accent-fg); margin: 0; width: auto; }
  .ui-dialog-actions button.primary:hover { background: var(--accent2); color: var(--accent-fg); }
  /* 我的身份卡 */
  .card-box { width: 460px; }
  .card-hero { display: flex; align-items: center; gap: 12px; padding: 12px 14px;
    border: 1px solid var(--border); border-radius: 22px; background: var(--bg); }
  .card-avatar { width: 42px; height: 42px; flex: 0 0 42px; border-radius: 16px;
    background: var(--selected); color: var(--accent); font-weight: 700; font-size: 14px;
    display: flex; align-items: center; justify-content: center;
    overflow: hidden; cursor: pointer; }
  .card-avatar img { width: 100%; height: 100%; object-fit: cover; border-radius: 16px; }
  .card-avatar-actions { display: flex; align-items: center; gap: 8px; margin-top: 10px;
    flex-wrap: wrap; }
  .card-tip { color: var(--muted); font-size: 11px; }
  label.iconbtn { display: inline-flex; align-items: center; cursor: pointer; }
  .card-meta { flex: 1; min-width: 0; }
  .card-label { color: var(--muted); font-size: 11px; display: block; margin-bottom: 3px; }
  .card-value { font-family: monospace; font-size: 12px; line-height: 1.5; word-break: break-all; }
  .card-hero .iconbtn, .card-block .iconbtn { padding: 4px 9px; font-size: 11px; flex: 0 0 auto; }
  .card-block { margin-top: 10px; padding: 10px 14px 12px;
    border: 1px solid var(--border); border-radius: 22px; background: var(--bg); }
  .card-block-head { display: flex; align-items: center; gap: 8px; margin-bottom: 2px; }
  .card-block-head .card-label { flex: 1; margin: 0; }
  .card-box label { margin: 14px 0 6px; }
  /* 身份卡内容不展示：弹窗里只保留「复制身份卡」按钮，避免一长串 JSON 铺开。
     #cardText 仅作为隐藏的数据载体，供二维码生成读取紧凑原文（data-raw）。 */
  .card-box .card-json { display: none !important; }
  .composer-hint { color: var(--warn); font-size: 11px; padding: 4px 22px 10px; background: transparent;
    border-top: none; display: none; }
  /* 过渡与动效 */
  .add-box input, #composer textarea, #drawer input, .modal-box input, .modal-box textarea {
    transition: border-color var(--fast) var(--ease), box-shadow var(--fast) var(--ease),
      opacity .18s var(--ease), transform .22s var(--ease);
  }
  .add-box input:focus, #composer textarea:focus, #drawer input:focus,
  .modal-box input:focus, .modal-box textarea:focus {
    box-shadow: 0 0 0 3px rgba(31,35,40,.12);
  }
  .add-box button, #composer button, #drawer .row2 button, .modal-box button.primary {
    transition: background-color var(--fast) var(--ease), box-shadow var(--fast) var(--ease),
      transform .12s var(--ease), opacity var(--fast) var(--ease);
  }
  .add-box button:hover, #drawer .row2 button:hover,
  /* 语音相关按钮有各自的 hover 配色（--selected + --text），
     不能被 accent2 的反转色接管，否则浅色下是黑底黑字、深色下是白底白字 */
  #composer button:not(:disabled):not(.voice-hold):not(.is-mic):not(.is-kbd):not(.filebtn):hover,
  .modal-box button.primary:not(:disabled):hover {
    background: var(--accent2); box-shadow: 0 4px 14px rgba(31,35,40,.2);
  }
  .add-box button:active, #composer button:not(:disabled):active,
  #drawer .row2 button:active, .modal-box button.primary:not(:disabled):active {
    transform: scale(.98);
  }
  #composer button.filebtn:not(:disabled):hover {
    background: var(--selected); color: var(--accent);
    border-color: var(--border); box-shadow: none;
  }
  #composer button.filebtn:not(:disabled):active { transform: scale(.94); }
  #composer button.filebtn:focus-visible {
    outline: none; color: var(--accent);
    box-shadow: 0 0 0 3px rgba(31,35,40,.16);
  }
  @keyframes listIn { from { opacity: 0; transform: translateY(4px); } to { opacity: 1; transform: none; } }
  .list.switch { animation: listIn .2s var(--ease); }
  @keyframes chatIn { from { opacity: 0; transform: translateY(4px); } to { opacity: 1; transform: none; } }
  #messages.chat-in { animation: chatIn .22s var(--ease); }
  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after {
      animation-duration: .01ms !important; animation-iteration-count: 1 !important;
      transition-duration: .01ms !important;
    }
  }
</style>
<script>
  // 首屏前先应用主题，避免深色模式闪白；具体模式在 /api/status 返回后同步
  (function(){
    var mode = 'system';
    try { mode = localStorage.getItem('foc-theme') || 'system'; } catch (e) {}
    var dark = mode === 'dark' || (mode !== 'light' && window.matchMedia &&
      window.matchMedia('(prefers-color-scheme: dark)').matches);
    document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  })();
</script>
</head>
<body>
<div id="topbar">
  <span class="brand-group"><span class="brand-mark">F</span><span class="brand">FOC</span></span>
  <span class="spacer"></span>
  <span class="id"><span class="dot" id="tbDot"></span> <span id="tbConns">0</span> 连接</span>
  <span class="id" id="tbSync">同步中…</span>
  <button id="btnNetwork" class="net-toggle on" role="switch" aria-checked="true"
    title="联网中，点击断开">
    <span class="net-knob" aria-hidden="true"></span>
    <span class="net-label">联网</span>
  </button>
  <button id="btnTheme" title="切换深色模式" aria-label="切换深色/浅色模式">
    <svg class="icon-moon" viewBox="0 0 16 16" aria-hidden="true"><path d="M13.2 9.6A5.6 5.6 0 1 1 6.4 2.8a4.6 4.6 0 0 0 6.8 6.8Z"></path></svg>
    <svg class="icon-sun" viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="3.1"></circle><path d="M8 1.4v1.8M8 12.8v1.8M1.4 8h1.8M12.8 8h1.8M3.3 3.3l1.3 1.3M11.4 11.4l1.3 1.3M12.7 3.3l-1.3 1.3M4.6 11.4l-1.3 1.3"></path></svg>
  </button>
  <button id="btnOfflineSettings" title="离线数据与在线状态" aria-label="离线数据与在线状态">
    <svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="3.2"></circle><path d="M19.4 15a1.7 1.7 0 0 0 .34 1.88l.06.06-2.83 2.83-.06-.06a1.7 1.7 0 0 0-1.88-.34 1.7 1.7 0 0 0-1.03 1.56V21h-4v-.09A1.7 1.7 0 0 0 8.9 19.4a1.7 1.7 0 0 0-1.88.34l-.06.06-2.83-2.83.06-.06A1.7 1.7 0 0 0 4.6 15a1.7 1.7 0 0 0-1.56-1.03H3v-4h.09A1.7 1.7 0 0 0 4.6 8.9a1.7 1.7 0 0 0-.34-1.88l-.06-.06 2.83-2.83.06.06A1.7 1.7 0 0 0 8.9 4.6a1.7 1.7 0 0 0 1.03-1.56V3h4v.09A1.7 1.7 0 0 0 15 4.6a1.7 1.7 0 0 0 1.88-.34l.06-.06 2.83 2.83-.06.06A1.7 1.7 0 0 0 19.4 8.9a1.7 1.7 0 0 0 1.56 1.03H21v4h-.09A1.7 1.7 0 0 0 19.4 15Z"></path></svg>
  </button>
  <button id="btnMyCard" title="我的身份卡" aria-label="我的身份卡">F</button>
  <div class="win-controls" id="winControls" aria-label="窗口控制">
    <button class="winbtn" data-window-action="minimize" title="最小化" aria-label="最小化">
      <svg viewBox="0 0 12 12" aria-hidden="true"><path d="M2.5 6h7"></path></svg>
    </button>
    <button class="winbtn" data-window-action="maximize" title="最大化" aria-label="最大化">
      <svg class="icon-maximize" viewBox="0 0 12 12" aria-hidden="true"><rect x="2.6" y="2.6" width="6.8" height="6.8" rx="1"></rect></svg>
      <svg class="icon-restore" viewBox="0 0 12 12" aria-hidden="true"><rect x="2" y="4" width="6" height="6" rx="1"></rect><path d="M4.5 4V2h5.5v5.5H8.5"></path></svg>
    </button>
    <button class="winbtn close" data-window-action="close" title="关闭" aria-label="关闭">
      <svg viewBox="0 0 12 12" aria-hidden="true"><path d="M3 3l6 6M9 3l-6 6"></path></svg>
    </button>
  </div>
</div>
<div id="main">
  <div id="sidebar">
    <div class="tabs">
      <button id="tabContacts" class="active" data-tab="contacts">联系人</button>
      <button id="tabPeers" data-tab="peers">节点</button>
    </div>
    <div class="search-box" id="addContactBox">
      <div class="search-field">
        <svg class="search-ico" viewBox="0 0 24 24" aria-hidden="true" focusable="false">
          <circle cx="11" cy="11" r="6.5"></circle>
          <path d="M16 16l4.5 4.5"></path>
        </svg>
        <input id="contactSearch" placeholder="搜索联系人" autocomplete="off" />
      </div>
      <button id="btnMuteAll" class="mute-icon-btn" title="开启免打扰：静音所有人的系统通知" aria-label="全局消息免打扰" aria-pressed="false">
        <svg class="icon-bell" viewBox="0 0 16 16" aria-hidden="true"><path d="M8 2a4 4 0 0 0-4 4v2.5L2.7 11h10.6L12 8.5V6a4 4 0 0 0-4-4Z"></path><path d="M6.4 13.2a1.7 1.7 0 0 0 3.2 0"></path></svg>
        <svg class="icon-bell-off" viewBox="0 0 16 16" aria-hidden="true"><path d="M8 2a4 4 0 0 0-4 4v2.5L2.7 11h10.6L12 8.5V6a4 4 0 0 0-4-4Z"></path><path d="M6.4 13.2a1.7 1.7 0 0 0 3.2 0"></path><path d="M2.2 2.2l11.6 11.6"></path></svg>
      </button>
      <button class="addbtn" id="addContactBtn" title="添加联系人" aria-label="添加联系人">
        <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">
          <path d="M12 5v14M5 12h14"></path>
        </svg>
      </button>
      <button class="addbtn" id="addGroupBtn" title="创建群聊" aria-label="创建群聊">
        <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">
          <circle cx="9" cy="8" r="3"></circle>
          <path d="M3.5 19c0-3 2.4-5 5.5-5s5.5 2 5.5 5"></path>
          <path d="M16 5.5a3 3 0 010 5M17.5 14.5c2 .6 3.5 2.3 3.5 4.5"></path>
        </svg>
      </button>
    </div>
    <div class="add-box" id="addPeerBox" style="display:none">
      <input id="addPeerInput" placeholder="ws://ip:port  添加节点" />
      <button id="addPeerBtn">添加</button>
    </div>
    <div id="syncProgressPanel" style="display:none">
      <div class="spt-title"><span id="syncProgressTitle">正在同步</span><span id="syncProgressCount"></span></div>
      <div id="syncProgressRows"></div>
    </div>
    <div class="list" id="list"></div>
  </div>
  <div id="chat">
    <canvas id="bgShapes" aria-hidden="true"></canvas>
    <div class="welcome" id="welcome">
      <h2>选择一个联系人开始对话</h2>
      <p>在左侧添加节点或选择已有联系人</p>
    </div>
    <div id="chatHeader" style="display:none">
      <div class="chat-avatar" id="chatAvatar">—</div>
      <div>
        <div class="name" id="chatName">—</div>
        <div class="fp" id="chatFp">—</div>
      </div>
      <span class="spacer"></span>
      <button class="dotsbtn" id="btnDetail" title="详情" aria-label="详情">
        <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">
          <circle cx="12" cy="5" r="1.8"></circle>
          <circle cx="12" cy="12" r="1.8"></circle>
          <circle cx="12" cy="19" r="1.8"></circle>
        </svg>
      </button>
    </div>
    <div id="messagesWrap"><div id="messages"></div></div>
    <div class="file-status" id="fileStatus">
      <span id="fileStatusText"></span>
      <div class="fsbar"><i id="fileStatusBar"></i></div>
    </div>
    <div id="composer" style="display:none">
      <button id="emojiBtn" class="filebtn" type="button" title="表情包" aria-label="表情包">
        <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="9"/><path d="M8.5 14.5c.9 1.2 2.1 1.8 3.5 1.8s2.6-.6 3.5-1.8M9 9.5h.01M15 9.5h.01"/></svg>
      </button>
      <button id="fileBtn" class="filebtn" type="button" title="发送文件" aria-label="发送文件">
        <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M21.44 11.05l-9.19 9.19a6 6 0 0 1-8.49-8.49l9.19-9.19a4 4 0 0 1 5.66 5.66l-9.2 9.19a2 2 0 0 1-2.83-2.83l8.49-8.48"/></svg>
      </button>
      <div class="composer-input-wrap">
        <textarea id="input" rows="1" placeholder="输入消息，Enter 发送，Shift+Enter 换行"></textarea>
        <button id="voiceHoldBtn" class="voice-hold" type="button" title="按住说话（最长 60 秒）">按住 说话</button>
      </div>
      <button id="sendBtn" class="sendbtn" title="发送" aria-label="发送">
        <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">
          <path d="M3.4 20.4l17.45-7.48a1 1 0 000-1.84L3.4 3.6a1 1 0 00-1.4.92v5.06a1 1 0 00.76.97L15 12 2.76 13.45a1 1 0 00-.76.97v5.06a1 1 0 001.4.92z"></path>
        </svg>
      </button>
      <div class="emoji-popover" id="emojiPopover">
        <div class="emoji-popover-head">
          <span>我的表情</span>
          <button id="emojiManageBtn" type="button">管理</button>
        </div>
        <div class="emoji-popover-grid" id="emojiPopoverGrid"></div>
        <div class="emoji-popover-hint">点击表情立即发送</div>
      </div>
    </div>
      <input type="file" id="fileInput" style="display:none" />
      <div class="composer-hint" id="composerHint">尚未获取对方身份，无法发送。请等待连接成功自动补全，或通过「添加联系人」粘贴对方身份卡离线添加。</div>
  </div>
</div>
<div class="voice-hud" id="voiceHud" aria-hidden="true">
  <div class="vh-inner">
    <div class="vh-wave" id="vhWave"></div>
    <div class="vh-time"><span id="vhTime">0:00</span><span class="vh-max">/ 1:00</span></div>
    <div class="vh-hint" id="vhHint">松开发送 · 上滑取消</div>
  </div>
</div>
<div id="mask"></div>
<div id="drawer">
  <button class="close" id="drawerClose">×</button>
  <h3 id="dName">—</h3>
  <div class="kv"><div class="k">节点 ID</div><div class="v" id="dNodeId">—</div></div>
  <div class="kv"><div class="k">指纹</div><div class="v" id="dFp">—</div></div>
  <div class="kv"><div class="k">验证状态</div><div class="v" id="dVerified">—</div></div>
  <div class="kv"><div class="k">消息通知</div><div class="v"><button type="button" class="mutebtn" id="dMute">消息免打扰</button></div></div>
  <div>
    <label>别名</label>
    <div class="row2"><input id="dAlias" /><button id="dAliasSave">保存</button></div>
  </div>
  <div>
    <label>核对指纹（通过其他渠道确认后填入）</label>
    <div class="row2"><input id="dFpInput" placeholder="如 e57f-f3f5-..." /><button id="dVerify">核对</button></div>
  </div>
  <div style="color:var(--muted);font-size:11px;line-height:1.5">删除联系人会同时清空与对方的全部聊天记录，此操作不可恢复。</div>
  <button class="danger-btn" id="dDelete">删除联系人</button>
</div>
<div id="toast"></div>
<div id="msgMenu" class="msg-menu" role="menu" aria-hidden="true">
  <button class="msg-menu-item" id="msgMenuAddEmoji" role="menuitem" style="display:none">
    <svg viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="6.2"></circle><path d="M8 5v6M5 8h6"></path></svg>
    <span>添加表情</span>
  </button>
  <button class="msg-menu-item" id="msgMenuCopyText" role="menuitem">
    <svg viewBox="0 0 16 16" aria-hidden="true"><rect x="5.5" y="5.5" width="8" height="8" rx="1.6"></rect><path d="M10.5 5.5V4A1.5 1.5 0 0 0 9 2.5H4A1.5 1.5 0 0 0 2.5 4v5A1.5 1.5 0 0 0 4 10.5h1.5"></path></svg>
    <span>复制文字</span>
  </button>
  <button class="msg-menu-item" id="msgMenuCopyFile" role="menuitem">
    <svg viewBox="0 0 16 16" aria-hidden="true"><path d="M4 2h5l3.5 3.5V14H4z"></path><path d="M9 2v3.5h3.5"></path></svg>
    <span>复制文件</span>
  </button>
  <button class="msg-menu-item" id="msgMenuCopyName" role="menuitem">
    <svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3 4h10M3 8h6.5M3 12h4"></path></svg>
    <span>复制文件名</span>
  </button>
  <div class="msg-menu-sep" id="msgMenuSep"></div>
  <button class="msg-menu-item" id="msgMenuDelete" role="menuitem">
    <svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3 4.5h10M6.5 4.5V3h3v1.5M4.5 4.5l.6 8a1 1 0 0 0 1 .9h3.8a1 1 0 0 0 1-.9l.6-8M6.5 7v4M9.5 7v4"></path></svg>
    <span>删除这条消息</span>
  </button>
</div>

<!-- 群聊成员管理 -->
<div class="modal-mask" id="groupModal">
  <div class="modal-box modal-large">
    <button class="close" id="groupModalClose">×</button>
    <h3 id="groupModalTitle">群聊</h3>
    <div class="hint" id="groupModalMeta"></div>
    <button class="mutebtn" id="groupMuteBtn" type="button">正常通知 · 点击免打扰</button>
    <div id="groupMembers"></div>
    <div class="row2" id="groupAddRow">
      <button id="groupAddPicker" class="group-add-picker" type="button">
        <span id="groupAddPickerText">选择联系人</span>
        <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">
          <path d="M6 9l6 6 6-6"></path>
        </svg>
      </button>
      <button id="groupAddBtn" type="button">
        <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">
          <path d="M12 5v14M5 12h14"></path>
        </svg>
        <span id="groupAddBtnText">邀请成员</span>
      </button>
    </div>
    <button class="danger-btn" id="groupLeaveBtn">退出群聊</button>
  </div>
</div>

<!-- 邀请成员选择器 -->
<div class="modal-mask" id="groupPickerModal">
  <div class="modal-box group-picker-box">
    <button class="close" id="groupPickerClose">×</button>
    <h3>邀请成员</h3>
    <div class="hint">选择一个可邀请的联系人</div>
    <div class="group-picker-list" id="groupPickerList"></div>
  </div>
</div>

<!-- 我的表情包 -->
<div class="modal-mask" id="emojiModal">
  <div class="modal-box modal-large">
    <button class="close" id="emojiModalClose">×</button>
    <h3>我的表情包</h3>
    <div class="hint">支持 GIF、SVG、PNG、JPG、WebP、BMP；显示 80×80；单文件不超过 32 KiB；最多保存 500 个。超过限制的图片会自动压缩为符合要求的文件（动图会转为静态图）。点击表情立即发送；使用表情下方的箭头调整顺序。</div>
    <div class="emoji-grid" id="emojiGrid"></div>
    <button class="ghostbtn" id="emojiAddBtn" type="button">添加表情</button>
    <input type="file" id="emojiFileInput" multiple
      accept=".gif,.svg,.png,.jpg,.jpeg,.webp,.bmp,image/gif,image/svg+xml,image/png,image/jpeg,image/webp,image/bmp"
      style="display:none" />
  </div>
</div>

<!-- 添加联系人弹窗 -->
<div class="modal-mask" id="addModal">
  <div class="modal-box">
    <button class="close" id="addModalClose">×</button>
    <h3>添加联系人</h3>
    <div class="modal-body">
      <label>对方身份卡（公钥）<span style="color:var(--err)">*</span></label>
      <textarea id="mIdentity" rows="5" placeholder='粘贴对方导出的身份卡 JSON，如 {"v":2,"sign_pub":"...","dh_pub":"...","sig":"..."}'></textarea>
      <label>节点 ID（可选，用于校验一致性）</label>
      <input id="mNodeIdKey" placeholder="dc1... 留空则由身份卡推导" />
      <label>备注（可选）</label>
      <input id="mAliasKey" placeholder="给对方起个名字" />
      <div class="hint">无需连接即可立即发消息。系统会校验身份卡签名及节点 ID 一致性。</div>
      <div class="mErr" id="mErrKey"></div>
      <button class="primary" id="mSubmitKey">添加</button>
    </div>
  </div>
</div>

<!-- 我的身份卡弹窗 --><div class="modal-mask" id="cardModal">
  <div class="modal-box card-box modal-large">
    <button class="close" id="cardModalClose">×</button>
    <h3>我的身份卡</h3>
    <div class="card-hero">
      <div class="card-avatar" id="cardAvatar" title="点击更换头像">ID</div>
      <div class="card-meta">
        <div class="card-label">节点 ID</div>
        <div class="card-value" id="cardNodeId">—</div>
      </div>
      <button class="iconbtn" id="cardCopyId">复制</button>
    </div>
    <div class="card-avatar-actions">
      <label class="iconbtn" id="avatarPickLabel" for="avatarFile">设置头像</label>
      <button class="iconbtn" id="cardClearAvatar" style="display:none">清除头像</button>
      <span class="card-tip">PNG/JPEG/GIF/WebP，自动压缩为 80×80、不超过 8 KiB</span>
    </div>
    <input type="file" id="avatarFile" accept="image/png,image/jpeg,image/gif,image/webp" style="display:none" />
    <div class="card-block">
      <div class="card-block-head">
        <span class="card-label">身份验证密码</span>
        <button class="iconbtn" id="btnChangePwd">修改密码</button>
      </div>
      <div class="card-tip">用于加密本地身份私钥；修改后下次启动需使用新密码。</div>
    </div>
    <div class="card-block">
      <div class="card-block-head">
        <span class="card-label">指纹（请通过其他渠道核对）</span>
        <button class="iconbtn" id="cardCopyFp">复制</button>
      </div>
      <div class="card-value" id="cardFp">—</div>
    </div>
    <label>身份卡内容</label>
    <pre id="cardText" class="card-json" spellcheck="false" hidden></pre>
    <div class="hint">内容不在此显示，点击下方「复制身份卡」发送给对方，或生成二维码供对方扫码。对方在「添加联系人」中粘贴即可添加你，无需先建立连接。身份卡可以公开分享，但请让对方核对指纹，防止被替换。</div>
    <button class="primary" id="cardCopy">复制身份卡</button>
  </div>
</div>
<!-- 修改身份密码 -->
<div class="modal-mask" id="pwdModal">
  <div class="modal-box">
    <button class="close" id="pwdModalClose">×</button>
    <h3>修改身份密码</h3>
    <label>当前密码</label>
    <input id="pwdOld" type="password" autocomplete="current-password" />
    <label>新密码（至少 8 位）</label>
    <input id="pwdNew" type="password" autocomplete="new-password" />
    <label>确认新密码</label>
    <input id="pwdNew2" type="password" autocomplete="new-password" />
    <div class="hint">密码用于加密本地身份私钥。修改成功后，下次启动请使用新密码；忘记密码只能删除数据目录重建身份。</div>
    <div class="mErr" id="pwdErr"></div>
    <button class="primary" id="pwdSubmit">确认修改</button>
  </div>
</div>
<!-- 通用确认/输入弹窗（替代浏览器原生 alert/confirm/prompt） -->
<!-- 离线数据与在线状态 -->
<div class="modal-mask" id="offlineModal">
  <div class="modal-box modal-large" style="max-height:82vh;overflow:auto">
    <button class="close" id="offlineModalClose">×</button>
    <h3>离线数据与在线状态</h3>
    <div class="hint">离线数据会加密保存在本机，包含你与联系人之间的消息信封，以及你转发过的第三方密文。文件消息只同步索引，不同步文件内容。从本版本起持续记录新数据包，此前的历史不会自动归档。</div>
    <div class="hint" style="color:var(--text);margin-top:12px">离线数据同步与每分钟在线心跳已强制开启，不提供关闭入口。</div>
    <label>归档容量（MB，最低 200）</label>
    <input id="offLimit" type="number" min="200" max="4096" />
    <label>保留时长（小时，最长 24）</label>
    <input id="offRetention" type="number" min="1" max="24" />
    <label>同步间隔（小时）</label>
    <input id="offInterval" type="number" min="1" max="24" />
    <label>单轮同步上限（MB）</label>
    <input id="offRound" type="number" min="8" max="64" />
    <div class="hint" id="offUsage">—</div>
    <div class="own-data-row">
      <div class="own-data-text">
        <div class="own-data-title">不中继数据</div>
        <div class="own-data-desc">只接收发件/收件为自己的数据；别人发给联系人的消息仍会保存但不转发，继续向你转发无关他人数据的旧节点会自动断开。</div>
      </div>
      <button type="button" class="own-data-switch" id="offOwnDataOnly"
        role="switch" aria-checked="false" aria-label="不中继数据"></button>
    </div>
    <button class="ghostbtn" id="offStatusBtn" type="button">查看联系人与同步状态</button>
    <button class="primary" id="offSave">保存设置</button>
    <button class="ghostbtn" id="offSyncNow" type="button">立即同步全部联系人</button>
    <button class="danger-btn" id="offPurge" type="button">清空离线数据归档</button>
  </div>
</div>
<!-- 联系人与同步数据状态（独立窗口） -->
<div class="modal-mask" id="syncStatusModal">
  <div class="modal-box modal-large" style="max-height:82vh;overflow:auto">
    <button class="close" id="syncStatusClose">×</button>
    <h3>联系人与同步数据状态</h3>
    <div class="hint" id="syncStatusUsage">—</div>
    <div id="syncStatusList"></div>
    <div class="hint">同步仅在本机与联系人之间进行；文件消息只同步索引，不同步文件内容。</div>
  </div>
</div>
<div class="modal-mask" id="uiDialog">
  <div class="modal-box ui-dialog-box" role="dialog" aria-modal="true">
    <h3 id="uiDialogTitle">提示</h3>
    <div class="ui-dialog-msg" id="uiDialogMsg"></div>
    <input id="uiDialogInput" style="display:none" />
    <div class="mErr" id="uiDialogErr"></div>
    <div class="ui-dialog-actions">
      <button id="uiDialogCancel">取消</button>
      <button class="primary" id="uiDialogOk">确定</button>
    </div>
  </div>
</div>
<!-- 图片预览 -->
<div class="img-viewer" id="imgViewer">
  <img id="imgViewerImg" alt="图片预览" />
  <div class="img-viewer-bar">
    <span id="imgViewerName"></span>
    <a class="iconbtn" id="imgViewerDl" href="#" download>下载</a>
    <button class="iconbtn" id="imgViewerClose">关闭</button>
  </div>
</div>
<script>
(function(){
  var bridgeMode = !!(window.__DCHAT_BRIDGE_MODE__ || location.protocol === 'dchat-file:');
  var token = new URLSearchParams(location.search).get('token') || '';
  if (!token){
    try { token = localStorage.getItem('dchat_token') || ''; } catch(e) {}
  }
  if (bridgeMode && !token) token = 'desktop';
  if (token) { try { localStorage.setItem('dchat_token', token); } catch(e) {} }
  if (!token && !bridgeMode) { document.body.innerHTML = '<div style="padding:40px;color:#c62828">缺少访问令牌，请从启动终端打印的链接打开。</div>'; return; }
  var bridgeReadyResolve = null, bridgeReadyDone = false, bridgePending = {}, bridgeSeq = 0;
  var bridgeReady = new Promise(function(resolve){ bridgeReadyResolve = resolve; });
  function markBridgeReady(){
    if (bridgeReadyDone) return;
    bridgeReadyDone = true;
    var br = window.dchatBridge;
    if (br){
      try {
        br.responseMessage.connect(function(id, data){
          var cb = bridgePending[id];
          if (!cb) return;
          delete bridgePending[id];
          var obj;
          try { obj = JSON.parse(data); }
          catch(e) { obj = {ok:false, error:'响应格式错误'}; }
          cb(obj);
        });
      } catch(e) {}
      try {
        br.nodeEvent.connect(function(data){
          try { handleEvent(JSON.parse(data)); } catch(e) {}
        });
      } catch(e) {}
    }
    if (bridgeReadyResolve){ bridgeReadyResolve(); bridgeReadyResolve = null; }
  }
  if (window.dchatBridge) markBridgeReady();
  window.addEventListener('dchat-bridge-ready', markBridgeReady);
  setTimeout(markBridgeReady, 5000);
  function bridgeCall(method, path, body){
    return bridgeReady.then(function(){
      return new Promise(function(resolve){
        var br = window.dchatBridge;
        if (!br || !br.requestApi){
          resolve({ok:false, error:'桌面桥接未就绪'});
          return;
        }
        var id = 'r' + (++bridgeSeq);
        var timer = setTimeout(function(){
          if (bridgePending[id]){
            delete bridgePending[id];
            resolve({ok:false, error:'操作超时'});
          }
        }, 60000);
        bridgePending[id] = function(obj){ clearTimeout(timer); resolve(obj); };
        try {
          br.requestApi(id, method, path, body || '');
        } catch(e) {
          clearTimeout(timer);
          delete bridgePending[id];
          resolve({ok:false, error:'桌面桥接调用失败'});
        }
      });
    });
  }
  // 禁止用户缩放页面：Ctrl+滚轮、Ctrl+加减、触控板捏合
  document.addEventListener('wheel', function(e){
    if (e.ctrlKey){ e.preventDefault(); e.stopPropagation(); }
  }, {passive:false});
  document.addEventListener('keydown', function(e){
    if (!(e.ctrlKey || e.metaKey)) return;
    var k = e.key;
    if (k === '+' || k === '=' || k === '-' || k === '_' || k === '0'){
      e.preventDefault(); e.stopPropagation();
    }
  }, true);
  document.addEventListener('gesturestart', function(e){ e.preventDefault(); }, {passive:false});
  document.addEventListener('gesturechange', function(e){ e.preventDefault(); }, {passive:false});
  var sessionDead = false;
  function markSync(state){
    var el = $('tbSync'), dot = $('tbDot');
    if (!el || !dot) return;
    if (state === 'ok'){ el.textContent = '已同步'; el.className = 'id'; dot.classList.remove('off'); }
    else if (state === 'dead'){ el.textContent = '会话已失效，请刷新页面'; el.className = 'id syncwarn'; dot.classList.add('off'); }
    else { el.textContent = '连接中断，正在重试…'; el.className = 'id syncwarn'; dot.classList.add('off'); }
  }

  var api = function(path, opts){
    opts = opts || {};
    if (bridgeMode){
      var method = String(opts.method || 'GET').toUpperCase();
      var body = typeof opts.body === 'string' ? opts.body : '';
      return bridgeCall(method, path, body).catch(function(){
        markSync('warn');
        return {ok:false, error:'本地桥接失败'};
      });
    }
    opts.headers = Object.assign({'Authorization':'Bearer '+token}, opts.headers||{});
    return fetch(path, opts).then(function(r){
      if (r.status === 401){
        if (!sessionDead){
          sessionDead = true; markSync('dead');
          toast('会话已失效（服务可能已重启），请刷新页面', true);
        }
        return {ok:false, error:'未授权'};
      }
      return r.json();
    }).catch(function(){
      markSync('warn');
      return {ok:false, error:'网络错误'};
    });
  };
  var apiGet = function(p){ return api(p); };
  var apiPost = function(p, b){ return api(p, {method:'POST', headers:{'Authorization':'Bearer '+token,'Content-Type':'application/json'}, body: JSON.stringify(b||{})}); };

  var currentPeer = null, chatLoadSeq = 0, contacts = [], peers = [], groups = [], unread = {}, tab = 'contacts', lastRenderedTab = '', msgScrollAnim = 0, origTitle = document.title, notifyMuted = false, contactQuery = '';
  var activeSyncTasks = [], syncProgressTimer = 0, syncProgressLast = 0, syncPanelTimer = 0;
  var contactsSig = '', groupsSig = '', peersSig = '', renderListRaf = 0, listItems = {}, modalSig = '';
  var groupModalId = null, groupAddSelected = null, groupInviteChoices = [];
  var emojis = [], emojisLoaded = false;
  var EMOJI_MAX_BYTES = 32 * 1024, EMOJI_MAX_TAGS = 20, EMOJI_LIBRARY_MAX = 500;
  var EMOJI_RENDER_MAX_B64 = 4 * 1024 * 1024;  // 兼容历史消息里超出当前上限的表情
  function isGroupConv(id){ return String(id || '').indexOf('g2_') === 0; }
  var deletedMsgs = Object.create(null);
  var CHAT_PAGE_SIZE = 20;
  var chatMessages = [], chatHasMore = false, chatLoadingOlder = false;
  var myCard = '', statusSnap = null;
  var $ = function(id){ return document.getElementById(id); };
  // 弹窗动效：普通弹窗从触发按钮所在半区的角部扩散
  var lastModalTrigger = null;
  document.addEventListener('pointerdown', function(e){
    var target = e.target;
    if (!target || !target.closest) return;
    var trigger = target.closest('button, .addbtn, .iconbtn, [role="button"], .msg-menu-item');
    if (trigger) lastModalTrigger = trigger;
  }, true);
  function modalOriginFor(){
    var trigger = lastModalTrigger;
    if (!trigger || !document.contains(trigger)) trigger = document.activeElement;
    if (!trigger || !trigger.getBoundingClientRect) return 'top left';
    var rect = trigger.getBoundingClientRect();
    if (!rect.width && !rect.height) return 'top left';
    var horizontal = (rect.left + rect.width / 2) < window.innerWidth / 2 ? 'left' : 'right';
    var vertical = (rect.top + rect.height / 2) < window.innerHeight / 2 ? 'top' : 'bottom';
    return vertical + ' ' + horizontal;
  }
  function prepareModal(id){
    var mask = $(id);
    if (!mask) return;
    var box = mask.querySelector('.modal-box');
    if (!box || box.classList.contains('modal-large')) return;
    box.style.transformOrigin = modalOriginFor();
  }

  // 主题：system 跟随系统，light/dark 为用户手动选择，服务端持久化
  var themeMode = 'system', serverTheme = null;
  function systemPrefersDark(){
    return !!(window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
  }
  function themeBackground(){
    return document.documentElement.dataset.theme === 'dark' ? '#0f1115' : '#f4f4f5';
  }
  function applyTheme(mode){
    themeMode = (mode === 'light' || mode === 'dark') ? mode : 'system';
    var effective = themeMode === 'system'
      ? (systemPrefersDark() ? 'dark' : 'light') : themeMode;
    document.documentElement.dataset.theme = effective;
    try { localStorage.setItem('foc-theme', themeMode); } catch (e) {}
    document.dispatchEvent(new Event('foc-theme'));
    var btn = $('btnTheme');
    if (btn) btn.title = effective === 'dark' ? '切换浅色模式' : '切换深色模式';
    // 让 Qt 窗口底色与页面主题一致，减少缩放/拖动时露出的白边
    if (window.dchatBridge && typeof window.dchatBridge.setThemeBackground === 'function'){
      try { window.dchatBridge.setThemeBackground(themeBackground()); } catch (e) {}
    }
  }
  if (window.matchMedia){
    var themeMq = window.matchMedia('(prefers-color-scheme: dark)');
    if (themeMq.addEventListener){
      themeMq.addEventListener('change', function(){
        if (themeMode === 'system') applyTheme('system');
      });
    }
  }

  function short(id){ return id ? (id.slice(0,8) + '…' + id.slice(-4)) : '—'; }
  function fmtTime(ms){ try { return new Date(ms).toLocaleTimeString('zh-CN', {hour12:false}); } catch(e){ return ''; } }
  function fmtDate(ms){ try { return new Date(ms).toLocaleDateString('zh-CN'); } catch(e){ return ''; } }
  function fmtShort(ms){ if (!ms) return ''; var t = fmtTime(ms); return (new Date(ms).getMonth()+1)+'/'+new Date(ms).getDate()+' '+t.slice(0,5); }
  function fmtListTime(ms){
    if (!ms) return '';
    var d = new Date(ms), now = new Date();
    if (d.toDateString() === now.toDateString()) return fmtTime(ms).slice(0,5);
    if (d.getFullYear() === now.getFullYear()) return (d.getMonth()+1)+'/'+d.getDate();
    return (d.getFullYear()%100)+'/'+(d.getMonth()+1)+'/'+d.getDate();
  }

  function refreshTitle(){
    var n = Object.values(unread).reduce(function(a,b){ return a + b; }, 0);
    document.title = n ? ('(' + n + ') ' + origTitle) : origTitle;
  }

  function toast(msg, isErr){
    var el = document.createElement('div'); el.className = 'toast' + (isErr?' err':''); el.textContent = msg;
    $('toast').appendChild(el);
    setTimeout(function(){
      el.classList.add('out');
      setTimeout(function(){ el.remove(); }, 200);
    }, 3300);
  }

  // 通用对话框：用自绘弹窗替代 alert / confirm / prompt
  var uiDialogState = null;
  function uiDialogFinish(value){
    if (!uiDialogState) return;
    var done = uiDialogState;
    uiDialogState = null;
    if (done.mode === 'prompt' && value === false) value = null;
    $('uiDialog').classList.remove('open');
    $('uiDialogInput').blur();
    done.resolve(value);
  }
  function uiDialogOpen(opts){
    if (uiDialogState) uiDialogFinish(false);
    opts = opts || {};
    var mode = opts.mode || 'alert';
    var hasInput = mode === 'prompt';
    $('uiDialogTitle').textContent = opts.title ||
      (mode === 'confirm' ? '确认操作' : (mode === 'prompt' ? '请输入' : '提示'));
    $('uiDialogMsg').textContent = opts.message || '';
    var input = $('uiDialogInput');
    input.style.display = hasInput ? '' : 'none';
    input.value = hasInput ? String(opts.value == null ? '' : opts.value) : '';
    input.placeholder = opts.placeholder || '';
    $('uiDialogErr').textContent = '';
    $('uiDialogCancel').style.display = mode === 'alert' ? 'none' : '';
    var ok = $('uiDialogOk');
    ok.textContent = opts.okText || (mode === 'alert' ? '知道了' : '确定');
    prepareModal('uiDialog');
    $('uiDialog').classList.add('open');
    return new Promise(function(resolve){
      uiDialogState = { resolve: resolve, mode: mode };
      setTimeout(function(){
        if (hasInput){ input.focus(); input.select(); }
        else ok.focus();
      }, 30);
    });
  }
  function uiAlert(message, title){
    return uiDialogOpen({ mode: 'alert', message: message, title: title });
  }
  function uiConfirm(message, opts){
    opts = opts || {};
    return uiDialogOpen({ mode: 'confirm', message: message, title: opts.title,
      okText: opts.okText });
  }
  function uiPrompt(message, value, opts){
    opts = opts || {};
    return uiDialogOpen({ mode: 'prompt', message: message, value: value, title: opts.title,
      placeholder: opts.placeholder, okText: opts.okText });
  }
  function uiDialogSubmit(){
    if (!uiDialogState) return;
    var mode = uiDialogState.mode;
    var value = mode === 'prompt' ? $('uiDialogInput').value : true;
    uiDialogFinish(value);
  }
  $('uiDialogOk').onclick = uiDialogSubmit;
  $('uiDialogCancel').onclick = function(){ uiDialogFinish(false); };
  $('tbConns').onclick = function(){ if (statusSnap && statusSnap.preempted) showPreempted(); };
  $('uiDialog').addEventListener('click', function(e){
    if (e.target === this) uiDialogFinish(false);
  });
  $('uiDialog').addEventListener('keydown', function(e){
    if (e.isComposing) return;
    if (e.key === 'Escape'){ e.preventDefault(); uiDialogFinish(false); }
    else if (e.key === 'Enter' && e.target.id !== 'uiDialogOk' && e.target.id !== 'uiDialogCancel'){
      e.preventDefault(); uiDialogSubmit();
    }
  });

  function setNetworkToggle(on){
    var btn = $('btnNetwork');
    if (!btn) return;
    btn.classList.toggle('on', !!on);
    btn.setAttribute('aria-checked', on ? 'true' : 'false');
    btn.title = on ? '联网中，点击断开' : '已断网，点击联网并顶掉其他客户端';
  }

  function renderTop(s){
    statusSnap = s; myCard = s.identity_card || '';
    window.FocIdentityCard = myCard;
    var online = s.network_enabled !== false && !s.preempted;
    $('tbConns').textContent = online ? s.connections : (s.preempted ? '已下线' : '已断网');
    $('tbConns').style.cursor = s.preempted ? 'pointer' : '';
    $('tbConns').title = s.preempted ? '点击重新登录' : '';
    setNetworkToggle(online);
    setAvatarBox($('btnMyCard'), s.avatar || '', 'F');
    notifyMuted = !!s.notification_muted;
    var muteBtn = $('btnMuteAll');
    muteBtn.classList.toggle('on', notifyMuted);
    muteBtn.title = notifyMuted ? '已静音，点击恢复通知' : '开启免打扰：静音所有人的系统通知';
    muteBtn.setAttribute('aria-pressed', notifyMuted ? 'true' : 'false');
    var ownOnlyEl = $('offOwnDataOnly');
    if (ownOnlyEl){
      var ownOn = !!s.own_data_only;
      ownOnlyEl.classList.toggle('on', ownOn);
      ownOnlyEl.setAttribute('aria-checked', ownOn ? 'true' : 'false');
    }
    if (s.theme && s.theme !== serverTheme){ serverTheme = s.theme; applyTheme(s.theme); }
    if (Array.isArray(s.offline_active)) setSyncProgress(s.offline_active);
  }

  var SYNC_PHASE_TEXT = {
    offer: '准备请求', wait_have: '等待列表', have: '获取列表',
    want: '请求缺失包', bundle: '接收数据'
  };
  function setSyncProgress(tasks){
    activeSyncTasks = Array.isArray(tasks) ? tasks : [];
    var now = Date.now();
    var wait = Math.max(0, 200 - (now - syncProgressLast));
    if (syncProgressTimer) clearTimeout(syncProgressTimer);
    syncProgressTimer = setTimeout(function(){
      syncProgressTimer = 0;
      syncProgressLast = Date.now();
      renderSyncProgress();
    }, wait);
  }
  function showSyncPanel(){
    var panel = $('syncProgressPanel');
    if (!panel) return;
    if (syncPanelTimer){ clearTimeout(syncPanelTimer); syncPanelTimer = 0; }
    if (panel.classList.contains('show')){
      panel.style.maxHeight = Math.min(200, panel.scrollHeight + 2) + 'px';
      return;
    }
    panel.style.display = 'block';
    panel.style.maxHeight = '0px';
    void panel.offsetHeight;
    panel.classList.add('show');
    panel.style.maxHeight = Math.min(200, panel.scrollHeight + 2) + 'px';
    syncPanelTimer = setTimeout(function(){
      syncPanelTimer = 0;
      if (panel.classList.contains('show')){
        panel.style.maxHeight = Math.min(200, panel.scrollHeight + 2) + 'px';
      }
    }, 320);
  }
  function hideSyncPanel(){
    var panel = $('syncProgressPanel');
    if (!panel) return;
    if (syncPanelTimer){ clearTimeout(syncPanelTimer); syncPanelTimer = 0; }
    if (!panel.classList.contains('show')){ panel.style.display = 'none'; return; }
    panel.style.maxHeight = (panel.scrollHeight + 2) + 'px';
    void panel.offsetHeight;
    panel.classList.remove('show');
    panel.style.maxHeight = '0px';
    syncPanelTimer = setTimeout(function(){
      syncPanelTimer = 0;
      if (!panel.classList.contains('show')) panel.style.display = 'none';
    }, 320);
  }
  function renderSyncProgress(){
    var panel = $('syncProgressPanel');
    if (!panel) return;
    if (!activeSyncTasks.length){ hideSyncPanel(); return; }
    $('syncProgressTitle').textContent = '正在同步';
    $('syncProgressCount').textContent = activeSyncTasks.length + ' 个任务';
    $('syncProgressRows').innerHTML = activeSyncTasks.map(function(t){
      var phase = SYNC_PHASE_TEXT[t.phase] || '同步中';
      var total = Number(t.total) || 0, done = Number(t.done) || 0;
      var chunkDone = Number(t.chunk_done) || 0;
      var chunkTotal = Number(t.chunk_total) || 0;
      var fraction = total > 0
        ? (done + (chunkTotal > 0 ? Math.min(1, chunkDone / chunkTotal) : 0)) / total
        : 0;
      var percent = total > 0
        ? Math.max(0, Math.min(100, Math.round(fraction * 100))) : 0;
      var indeterminate = total <= 0;
      var parts = [phase];
      if (total > 0) parts.push(done + '/' + total + ' 页');
      if (chunkTotal > 0) parts.push('当前页 ' + chunkDone + '/' + chunkTotal + ' 分片');
      var restored = (Number(t.restored_messages) || 0) + (Number(t.restored_files) || 0);
      if (restored) parts.push('已恢复 ' + restored + ' 条');
      return '<div class="sync-progress-row">'+
        '<div class="sync-progress-head"><span>'+escapeHtml(t.alias || short(t.node_id))+
          '</span><span>'+(indeterminate ? '…' : percent + '%')+'</span></div>'+
        '<div class="sync-progress-track'+(indeterminate ? ' indeterminate' : '')+
          '"><i style="width:'+(indeterminate ? 35 : percent)+'%"></i></div>'+
        '<div class="sync-progress-meta">'+escapeHtml(parts.join(' · '))+'</div>'+
      '</div>';
    }).join('');
    showSyncPanel();
    panel.style.maxHeight = Math.min(200, panel.scrollHeight + 2) + 'px';
  }

  function onlineOf(id){
    var contact = contacts.filter(function(c){ return c.node_id===id; })[0];
    if (contact) return !!contact.online;
    return peers.some(function(p){ return p.node_id===id && p.online; });
  }

  function matchContact(c){
    if (!contactQuery) return true;
    var q = contactQuery.toLowerCase();
    return String(c.alias||'').toLowerCase().indexOf(q) >= 0
      || String(c.node_id||'').toLowerCase().indexOf(q) >= 0
      || String(c.last_message||'').toLowerCase().indexOf(q) >= 0;
  }

  function scheduleRenderList(){
    if (renderListRaf) return;
    renderListRaf = requestAnimationFrame(function(){
      renderListRaf = 0;
      renderList();
    });
  }
  function renderList(){
    var box = $('list');
    // 切换联系人/节点标签时播放一次淡入动画；普通刷新不重放
    if (tab !== lastRenderedTab){
      lastRenderedTab = tab;
      box.classList.remove('switch'); void box.offsetWidth; box.classList.add('switch');
    }
    var arr = tab==='contacts'
      ? groups.filter(matchContact).concat(contacts.filter(matchContact))
      : peers;
    var contactIdSet = {};
    for (var ci0 = 0; ci0 < contacts.length; ci0++){
      contactIdSet[contacts[ci0].node_id] = 1;
    }
    if (!arr.length){
      var emptyText = tab==='contacts'
        ? (contactQuery ? '没有匹配的联系人或群聊' : '暂无联系人，点击「+」粘贴身份卡')
        : '暂无已知节点';
      box.innerHTML = '<div class="empty">'+emptyText+'</div>';
      listItems = {};
      return;
    }
    var seen = {};
    arr.forEach(function(it){
      var key = it.node_id;
      seen[key] = 1;
      var isGroup = !!it.is_group;
      var pending = (tab==='contacts' && (it.has_identity===false || (isGroup && it.pending)));
      var name = isGroup ? (it.name || '群聊') : (it.alias || short(it.node_id));
      var subHtml;
      if (tab === 'contacts'){
        if (isGroup && it.pending){
          subHtml = escapeHtml(it.status === 'joining' ? '等待群主确认' : ('群邀请 · ' + (it.member_count || 1) + ' 人'));
        } else if (!isGroup && it.has_identity===false){
          subHtml = escapeHtml('未获取身份 · 待连接');
        } else {
          var preview = emojiPreviewText(String(it.last_message || '')).replace(/\s+/g, ' ').trim() || '暂无消息';
          subHtml = '<span class="preview">'+escapeHtml(preview)+'</span>';
          if (it.last_message_ts){
            subHtml += '<span class="subtime">'+escapeHtml(fmtListTime(it.last_message_ts))+'</span>';
          }
        }
      } else {
        var sub = it.online ? ('在线 · ' + (it.endpoints[0] || '—'))
                            : (it.last_seen_ms ? ('离线 · 最近 ' + fmtShort(it.last_seen_ms))
                                               : '未连接');
        if (!it.online && it.fail_count >= 3) sub += ' · 失败 ' + it.fail_count + ' 次';
        subHtml = escapeHtml(sub);
      }
      var badge = (unread[it.node_id] || 0);
      var avatar = isGroup
        ? (name ? escapeHtml(name[0].toUpperCase()) : '#')
        : (it.avatar
          ? '<img alt="" src="'+escapeAttr(it.avatar)+'">'
          : (name ? escapeHtml(name[0].toUpperCase()) : '?'));
      var isContact = !!contactIdSet[it.node_id];
      var delBtn = (tab === 'peers' && !isContact)
        ? '<button class="item-del" title="删除节点">删除</button>' : '';
      var avatarHtml = '<div class="avatar">'+avatar+
        (isGroup ? '' : '<span class="presence '+(it.online?'on':'')+'"></span>')+'</div>';
      var groupTag = '';
      if (isGroup){
        groupTag = '<span class="tag">'+(it.status==='joining' ? '等待' : (it.pending ? '邀请' : '群'))+'</span>';
      }
      var restHtml = '<div class="meta"><div class="name">'+escapeHtml(name)+'</div><div class="sub">'+subHtml+'</div></div>'+
        groupTag +
        (!isGroup && pending ? '<span class="tag">待连接</span>' : '') +
        (it.muted ? '<span class="tag">免打扰</span>' : '') +
        (badge ? '<span class="badge">'+badge+'</span>' : '') + delBtn;
      var html = avatarHtml + restHtml;
      var className = 'item' + (it.node_id===currentPeer?' active':'') + (pending?' pending':'');
      var node = listItems[key];
      if (!node) node = listItems[key] = { el: document.createElement('div'), html: '', avatar: '' };
      if (node.html !== html){
        if (node.avatar === avatarHtml){
          // 头像没变时保留原 img，避免新消息刷新列表时头像重新解码闪一下
          var oldAvatar = node.el.querySelector('.avatar');
          if (oldAvatar){
            node.el.innerHTML = restHtml;
            node.el.insertBefore(oldAvatar, node.el.firstChild);
          } else {
            node.el.innerHTML = html;
          }
        } else {
          node.el.innerHTML = html;
          node.avatar = avatarHtml;
        }
        node.html = html;
      }
      if (node.el.className !== className) node.el.className = className;
      // 每次刷新都重新绑定，点击时使用最新数据
      var del = node.el.querySelector('.item-del');
      if (del){
        del.onclick = function(e){
          e.stopPropagation();
          deletePeer(it.node_id);
        };
      }
      node.el.onclick = function(){
        if (tab==='contacts'){
          if (isGroup && it.pending) promptGroupInvite(it);
          else openChat(it.node_id);
        }
        // 节点在线/离线气泡已按需求隐藏
        else { /* toast('节点 '+short(it.node_id)+(it.online?' 在线':' 离线')); */ }
      };
    });
    // 移除已不在列表中的节点
    Object.keys(listItems).forEach(function(key){
      if (seen[key]) return;
      var node = listItems[key];
      if (node && node.el && node.el.parentNode) node.el.parentNode.removeChild(node.el);
      delete listItems[key];
    });
    var empty = box.querySelector('.empty');
    if (empty) empty.remove();
    // 只在顺序变化时移动节点，避免整列表重建造成闪烁
    var ref = null;
    for (var i = arr.length - 1; i >= 0; i--){
      var el = listItems[arr[i].node_id].el;
      if (!ref){
        if (box.lastChild !== el) box.appendChild(el);
      } else if (el.nextSibling !== ref){
        box.insertBefore(el, ref);
      }
      ref = el;
    }
  }

  function refreshStatus(){
    return apiGet('/api/status').then(function(r){
      if (r && r.ok){ renderTop(r.data); markSync('ok'); }
      return r;
    });
  }
  function refreshContacts(){
    return apiGet('/api/contacts').then(function(r){
      if (r && r.ok){
        var sig = JSON.stringify(r.data);
        if (sig !== contactsSig){
          contactsSig = sig;
          contacts = r.data;
          refreshChatHeader();
        }
        // 数据没变也要按当前标签重绘，避免切换标签后仍显示旧列表
        if (tab==='contacts') scheduleRenderList();
      }
      return r;
    });
  }
  function refreshPeers(){
    return apiGet('/api/peers').then(function(r){
      if (r && r.ok){
        var sig = JSON.stringify(r.data);
        if (sig !== peersSig){
          peersSig = sig;
          peers = r.data;
        }
        if (tab==='peers') scheduleRenderList();
      }
      return r;
    });
  }
  function refreshGroups(){
    return apiGet('/api/groups2').then(function(r){
      if (r && r.ok){
        var sig = JSON.stringify(r.data);
        if (sig !== groupsSig){
          groupsSig = sig;
          groups = r.data;
          if (currentPeer) refreshChatHeader();
          if (groupModalId){
            var g = groups.filter(function(x){ return x.group_id===groupModalId; })[0];
            if (!g) closeGroupModal();
            else if (groupModalSignature(g) !== modalSig) openGroupModal();
          }
        }
        if (tab==='contacts') scheduleRenderList();
      }
      return r;
    });
  }
  // 未读数持久化在核心数据库：重启/切后台后仍能恢复
  function loadUnread(){
    return apiGet('/api/unread').then(function(r){
      if (r && r.ok && r.data && r.data.unread){
        var map = r.data.unread, next = {};
        for (var key in map){
          var n = parseInt(map[key], 10);
          if (n > 0) next[key] = n;
        }
        unread = next;
        refreshTitle();
        scheduleRenderList();
        // 当前会话正开着：同步到的未读立即清零
        if (currentPeer && unread[currentPeer]) clearUnread(currentPeer);
      }
      return r;
    });
  }
  // 全量同步：状态栏 + 联系人 + 群聊 + 节点表，任一来源变化或定时兜底都走这里
  function refreshAll(){
    if (sessionDead) return Promise.resolve();
    return Promise.all([refreshStatus(), refreshContacts(), refreshPeers(), refreshGroups(), loadUnread()]);
  }

  function refreshChatHeader(){
    if (!currentPeer) return;
    if (isGroupConv(currentPeer)){
      var g = groups.filter(function(x){ return x.node_id===currentPeer; })[0];
      if (!g){ resetChatView(currentPeer); return; }
      setAvatarBox($('chatAvatar'), '', (g.name || '#')[0].toUpperCase());
      $('composer').style.display = 'flex';
      $('composerHint').style.display = 'none';
      $('fileBtn').style.display = 'none';
      $('chatName').textContent = g.name || '群聊';
      $('chatFp').textContent = g.member_count + ' 人 · v' + (g.version || 1) + ' · ' +
        (g.is_owner ? '我是群主' : '群聊');
      return;
    }
    var c = contacts.filter(function(x){ return x.node_id===currentPeer; })[0];
    if (!c) return;
    $('fileBtn').style.display = '';
    setAvatarBox($('chatAvatar'), c.avatar || '',
      c.alias ? c.alias[0].toUpperCase() : (currentPeer ? currentPeer[0].toUpperCase() : '?'));
    var noId = c.has_identity === false;
    $('composer').style.display = noId ? 'none' : 'flex';
    $('composerHint').style.display = noId ? 'block' : 'none';
    $('chatName').textContent = c.alias || short(currentPeer);
    var fpLine = c.fingerprint_formatted || '';
    $('chatFp').textContent = (noId ? '未获取身份 · ' : '') +
      (fpLine ? (fpLine + (c.verified ? ' · 已核对' : ' · 未核对')) : short(currentPeer));
  }

  function clearUnread(nodeId){
    if (!nodeId) return;
    delete unread[nodeId];
    refreshTitle();
    scheduleRenderList();
    apiPost('/api/unread/clear', {peer: nodeId}).catch(function(){});
  }

  function openChat(nodeId){
    currentPeer = nodeId; clearUnread(nodeId);
    hideEmojiPopover(true);
    voiceStop();          // 切换会话时停掉仍在播放的语音
    var seq = ++chatLoadSeq;
    chatMessages = []; chatHasMore = false; chatLoadingOlder = false;
    $('welcome').style.display = 'none';
    $('chatHeader').style.display = 'flex';
    refreshChatHeader();
    if (msgScrollAnim){ cancelAnimationFrame(msgScrollAnim); msgScrollAnim = 0; }
    $('messages').innerHTML = '';
    if (isGroupConv(nodeId)){
      var gid = nodeId.slice(3);
      apiPost('/api/groups2/'+encodeURIComponent(gid)+'/sync', {}).then(function(){
        refreshGroups();
      });
    }
    apiGet('/api/messages/'+encodeURIComponent(nodeId)+'?limit='+CHAT_PAGE_SIZE).then(function(r){
      // 快速切换联系人时，旧请求返回后不能再渲染到新会话里
      if (seq !== chatLoadSeq || currentPeer !== nodeId) return;
      if (!r.ok){ toast(r.error || '加载聊天记录失败', true); return; }
      var rows = Array.isArray(r.data) ? r.data : [];
      // 合并请求期间通过 SSE 追加的新消息，避免被首屏结果覆盖
      if (chatMessages.length){
        var seen = {};
        rows.forEach(function(m){ seen[chatMsgKey(m)] = 1; });
        chatMessages.forEach(function(m){
          if (!seen[chatMsgKey(m)]){ seen[chatMsgKey(m)] = 1; rows.push(m); }
        });
        rows.sort(function(a, b){
          return (a.ts_ms - b.ts_ms) || (String(a.msg_id) < String(b.msg_id) ? -1 : 1);
        });
      }
      chatMessages = rows;
      chatHasMore = chatMessages.length >= CHAT_PAGE_SIZE;
      renderChat(nodeId, {scrollBottom: true, animate: true});
      ensureChatScrollable(nodeId, seq);
    });
    renderList();
  }

  function resetChatView(nodeId){
    if (nodeId){ delete unread[nodeId]; }
    currentPeer = null;
    hideEmojiPopover(true);
    chatLoadSeq++;
    chatMessages = []; chatHasMore = false; chatLoadingOlder = false;
    if (msgScrollAnim){ cancelAnimationFrame(msgScrollAnim); msgScrollAnim = 0; }
    $('messages').innerHTML = '';
    $('welcome').style.display = '';
    $('chatHeader').style.display = 'none';
    $('composer').style.display = 'none';
    $('composerHint').style.display = 'none';
    refreshTitle();
  }

  // Android 端返回联系人列表时只切换 CSS 层（body.chat-open），核心 JS 感知不到，
  // currentPeer 会一直停留在上一个会话上，后续新消息被当作“正在查看”而立即清零未读，
  // 该联系人就再也不会显示数字气泡。宿主退出会话时派发该事件，核心据此复位会话状态。
  // 这里只复位逻辑状态、不动 DOM：关闭有淡出动画，立即清空消息区会造成明显闪烁，
  // 头部/消息区的重建交给下一次 openChat()。
  document.addEventListener('foc:chat-closed', function(){
    if (!currentPeer) return;
    delete unread[currentPeer];
    currentPeer = null;
    hideEmojiPopover(true);
    chatLoadSeq++;                       // 取消在途的聊天记录请求渲染
    chatMessages = []; chatHasMore = false; chatLoadingOlder = false;
    if (msgScrollAnim){ cancelAnimationFrame(msgScrollAnim); msgScrollAnim = 0; }
    refreshTitle();
  });

  var ICON_CHECK = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 12.5l5 5L20 6.5"></path></svg>';
  var ICON_CLOCK = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="8.5"></circle><path d="M12 7v5l3.5 2"></path></svg>';
  var ICON_HOURGLASS = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7 3h10M7 21h10M8 3c0 4 4 5 4 9s-4 5-4 9M16 3c0 4-4 5-4 9s4 5 4 9"></path><path d="M10.2 7.4c0 1.4 1.8 1.9 1.8 4.6s-1.8 3.2-1.8 4.6"></path></svg>';
  var ICON_FAIL = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" aria-hidden="true"><path d="M7 7l10 10M17 7L7 17"></path></svg>';

  function statusIcon(m){
    if (!m || m.direction !== 'out') return '';
    if (m.status === 'sending') return '<span class="sticon sending" title="正在发送">'+ICON_HOURGLASS+'</span>';
    if (m.status === 'failed') return '<span class="sticon failed" title="发送失败">'+ICON_FAIL+'</span>';
    if (m.status === 'delivered'){
      var tip = '已送达' + (m.delivered_ms ? (' '+fmtTime(m.delivered_ms)) : '');
      return '<span class="sticon" title="'+tip+'">'+ICON_CHECK+'</span>';
    }
    return '<span class="sticon" title="待送达">'+ICON_CLOCK+'</span>';
  }

  function timeHtml(ts, m, isFile){
    return '<span class="time'+(isFile?' filetime':'')+'">'+fmtTime(ts)+statusIcon(m)+'</span>';
  }

  function fmtSize(n){
    n = Number(n) || 0;
    if (n >= 1024*1024*1024) return (n/1024/1024/1024).toFixed(2)+' GB';
    if (n >= 1024*1024) return (n/1024/1024).toFixed(1)+' MB';
    if (n >= 1024) return (n/1024).toFixed(1)+' KB';
    return n+' B';
  }
  function fileStatusText(f, direction){
    if (!f) return '';
    if (f.status === 'index_only') return '内容未同步';
    if (f.status === 'failed') return f.error === '已取消' ? '已取消' : '传输失败';
    if (f.status === 'complete') return direction === 'out' ? '已发送' : '已接收';
    var d = Number(f.chunks_done) || 0, t = Number(f.chunks_total) || 0;
    return (direction === 'out' ? '发送中' : '接收中') + (t ? ' '+d+'/'+t : '');
  }
  var IMAGE_EXTS = {png:1, jpg:1, jpeg:1, gif:1, webp:1, bmp:1};
  var VIDEO_EXTS = {mp4:1, m4v:1, webm:1, ogv:1, ogg:1, '3gp':1};
  function isImageName(name){
    var m = /\.([a-z0-9]+)\s*$/i.exec(String(name || ''));
    return !!(m && IMAGE_EXTS[m[1].toLowerCase()]);
  }
  function isVideoName(name){
    var m = /\.([a-z0-9]+)\s*$/i.exec(String(name || ''));
    return !!(m && VIDEO_EXTS[m[1].toLowerCase()]);
  }
  function filePercent(f){
    var total = Number(f.chunks_total) || 0, done = Number(f.chunks_done) || 0;
    if (total <= 0) return 0;
    return Math.max(0, Math.min(100, Math.round(done * 100 / total)));
  }
  function b64ByteLen(b64){
    var s = String(b64 || '').replace(/=+$/, '');
    return Math.floor(s.length * 3 / 4);
  }
  // 按项目大小限制自动压缩图片：表情 32 KiB、头像 8 KiB，尺寸上限 80×80。
  // 未超限的位图/SVG 原样保留（不动图、不重编码）；超限时逐级降质量、降尺寸重编码为 JPEG。
  function compressImageToLimit(file, maxBytes, maxSide, cover, force, cb){
    var reader = new FileReader();
    reader.onerror = function(){ cb('读取失败'); };
    reader.onload = function(){
      var raw = String(reader.result || '');
      var comma = raw.indexOf(',');
      var b64 = comma >= 0 ? raw.slice(comma + 1) : '';
      if (!force && b64 && b64ByteLen(b64) <= maxBytes){
        cb(null, {dataUrl: raw, base64: b64, bytes: b64ByteLen(b64)});
        return;
      }
      var isSvg = /\.svg$/i.test(file.name || '') || file.type === 'image/svg+xml';
      if (isSvg){ cb('SVG 超过 ' + Math.round(maxBytes/1024) + ' KiB，无法自动压缩'); return; }
      var img = new Image();
      img.onerror = function(){ cb('图片解码失败'); };
      img.onload = function(){
        var qualities = [0.9, 0.82, 0.72, 0.6, 0.5, 0.4, 0.32, 0.25];
        var sides = [maxSide, Math.round(maxSide*0.8), Math.round(maxSide*0.65),
                     Math.round(maxSide*0.5), 48, 40, 32];
        var result = null;
        for (var s = 0; s < sides.length && !result; s++){
          var side = sides[s];
          var canvas = document.createElement('canvas');
          canvas.width = side; canvas.height = side;
          var ctx = canvas.getContext('2d');
          if (!ctx) break;
          ctx.fillStyle = '#ffffff'; ctx.fillRect(0, 0, side, side);
          if (cover){
            var scale = Math.max(side / img.width, side / img.height);
            var w = img.width * scale, h = img.height * scale;
            ctx.drawImage(img, (side - w) / 2, (side - h) / 2, w, h);
          } else {
            var fit = Math.min(side / img.width, side / img.height, 1);
            var fw = Math.max(1, img.width * fit), fh = Math.max(1, img.height * fit);
            ctx.drawImage(img, (side - fw) / 2, (side - fh) / 2, fw, fh);
          }
          for (var q = 0; q < qualities.length; q++){
            var url = canvas.toDataURL('image/jpeg', qualities[q]);
            var payload = url.slice(url.indexOf(',') + 1);
            if (b64ByteLen(payload) <= maxBytes){
              result = {dataUrl: url, base64: payload, bytes: b64ByteLen(payload)};
              break;
            }
          }
        }
        if (!result) cb('自动压缩后仍超过 ' + Math.round(maxBytes/1024) + ' KiB');
        else cb(null, result);
      };
      img.src = raw;
    };
    reader.readAsDataURL(file);
  }
  function fileDownloadUrl(f, nodeId, inline, direction){
    if (bridgeMode){
      return 'dchat-file://dchat/files/'+encodeURIComponent(f.file_id||'')+'?peer='+
        encodeURIComponent(nodeId)+(direction === 'out' ? '&direction=out' : '')+(inline?'&inline=1':'');
    }
    return '/api/files/'+encodeURIComponent(f.file_id||'')+'/download?peer='+
      encodeURIComponent(nodeId)+'&token='+encodeURIComponent(token)+
      (direction === 'out' ? '&direction=out' : '')+(inline?'&inline=1':'');
  }
  function fileCardHtml(f, direction, nodeId){
    f = f || {};
    var meta = fmtSize(f.size) + ' · ' + fileStatusText(f, direction);
    var completed = f.status === 'complete';
    var videoFile = isVideoName(f.name);
    var canPreview = (isImageName(f.name) || videoFile) && (
      (direction === 'in' && completed) ||
      (direction === 'out' && !!f.preview));
    var canDownload = (direction === 'in' && completed) ||
      (direction === 'out' && !!f.preview);
    var link = '', thumb = '';
    if (canDownload){
      link = '<a class="fdl" href="'+fileDownloadUrl(f, nodeId, false, direction)+'">下载</a>';
    }
    if (canPreview){
      var src = fileDownloadUrl(f, nodeId, true, direction);
      if (videoFile){
        thumb = '<video class="vidthumb" controls playsinline preload="metadata" src="'+
          escapeAttr(src)+'"></video>';
      } else {
        thumb = '<button type="button" class="imgthumb" data-src="'+escapeAttr(src)+
          '" data-dl="'+escapeAttr(fileDownloadUrl(f, nodeId, false, direction))+
          '" data-name="'+escapeAttr(f.name||'图片')+'">'+
          '<img src="'+escapeAttr(src)+'" alt="'+escapeAttr(f.name||'图片')+'" loading="lazy"></button>';
      }
    }
    var progress = '';
    var total = Number(f.chunks_total) || 0;
    if (f.status !== 'complete' && f.status !== 'failed' && f.status !== 'index_only' && total > 0){
      progress = '<div class="fprogress"><i style="width:'+filePercent(f)+'%"></i></div>';
    }
    var cancel = '';
    if (direction === 'out' && f.status !== 'complete' && f.status !== 'failed' && f.status !== 'index_only'){
      cancel = '<button type="button" class="fcancel">取消</button>';
    }
    return '<div class="filecard" data-file-id="'+escapeAttr(f.file_id||'')+'">'+
      thumb +
      '<div class="fname">'+escapeHtml(f.name||'文件')+'</div>'+
      '<div class="fmeta">'+escapeHtml(meta)+'</div>'+cancel+progress+link+'</div>';
  }
  function emojiMimeFromB64(b64){
    try {
      var head = atob(String(b64 || '').slice(0, 512));
      if (head.slice(0, 8) === '\x89PNG\r\n\x1a\n') return 'image/png';
      if (head.slice(0, 3) === '\xff\xd8\xff') return 'image/jpeg';
      if (head.slice(0, 4) === 'GIF8') return 'image/gif';
      if (head.slice(0, 2) === 'BM') return 'image/bmp';
      if (head.slice(0, 4) === 'RIFF' && head.slice(8, 12) === 'WEBP') return 'image/webp';
      if (head.toLowerCase().indexOf('<svg') >= 0) return 'image/svg+xml';
    } catch (e) {}
    return '';
  }
  function emojiTextToHtml(text){
    var re = /\[emoji=([A-Za-z0-9+/=]+)\]/g;
    var out = '', last = 0, count = 0, m;
    text = String(text || '');
    while ((m = re.exec(text)) !== null){
      out += escapeHtml(text.slice(last, m.index));
      var b64 = m[1];
      var mime = (count < EMOJI_MAX_TAGS && b64.length <= EMOJI_RENDER_MAX_B64)
        ? emojiMimeFromB64(b64) : '';
      if (mime){
        out += '<img class="emoji-img" alt="[表情]" loading="lazy" decoding="async" src="data:'+mime+';base64,'+b64+'">';
      } else {
        out += '[表情]';
      }
      count++;
      last = re.lastIndex;
    }
    out += escapeHtml(text.slice(last));
    return out;
  }
  function emojiPreviewText(text){
    return String(text || '').replace(/\[emoji=[A-Za-z0-9+/=]+\]/g, '[表情]');
  }
  function isEmojiOnlyText(text){
    var s = String(text || '');
    if (!/\[emoji=[A-Za-z0-9+/=]+\]/.test(s)) return false;
    return s.replace(/\[emoji=[A-Za-z0-9+/=]+\]/g, '').trim() === '';
  }
  function messageInnerHtml(m, nodeId){
    if (m.file){
      if (isVoiceName(m.file.name)){
        return voiceBubbleHtml(m.file, m.direction, nodeId)+timeHtml(m.ts_ms, m, true);
      }
      return fileCardHtml(m.file, m.direction, nodeId)+timeHtml(m.ts_ms, m, true);
    }
    var sender = (isGroupConv(nodeId) && m.direction === 'in' && m.sender_alias)
      ? '<div class="msender">'+escapeHtml(m.sender_alias)+'</div>' : '';
    var delivery = '';
    if (isGroupConv(nodeId) && m.direction === 'out' && m.delivery && m.delivery.total){
      delivery = '<button type="button" class="gdelivery" data-peer="'+
        escapeAttr(nodeId)+'" data-msg="'+escapeAttr(m.msg_id||'')+
        '" title="查看已送达/未送达名单">'+m.delivery.delivered+'/'+m.delivery.total+'</button>';
    }
    return sender + emojiTextToHtml(m.body||'')+timeHtml(m.ts_ms, m, false)+delivery;
  }
  // ---- 语音条（8kHz / 16-bit / 单声道 WAV，最长 60 秒）------------------
  var VOICE_MAX_SEC = 60, VOICE_MIN_SEC = 1, VOICE_RATE = 8000;
  var AUDIO_EXTS = {wav:1, mp3:1, m4a:1, aac:1, opus:1, amr:1, flac:1};
  var ICON_PLAY = '<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M8 5.4v13.2l11-6.6z"></path></svg>';
  var ICON_PAUSE = '<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M8 5.4h3.2v13.2H8zM12.8 5.4H16v13.2h-3.2z"></path></svg>';
  var ICON_VOICE_WAIT = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="8.4" stroke-dasharray="30 22"></circle></svg>';
  var ICON_MIC = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3.2a2.8 2.8 0 0 0-2.8 2.8v5a2.8 2.8 0 0 0 5.6 0v-5A2.8 2.8 0 0 0 12 3.2Z"/><path d="M5.8 11.4a6.2 6.2 0 0 0 12.4 0M12 17.6V21M9.2 21h5.6"/></svg>';
  var ICON_KEYBOARD = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2.6" y="6.4" width="18.8" height="11.2" rx="2.6"/><path d="M6.4 10.2h.01M9.6 10.2h.01M12.8 10.2h.01M16 10.2h.01M6.4 13.4h.01M9.6 13.4h.01M12.8 13.4h.01M16 13.4h.01M8.2 16.2h7.6"/></svg>';
  var ICON_SEND_PLANE = '<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M3.4 20.4l17.45-7.48a1 1 0 000-1.84L3.4 3.6a1 1 0 00-1.4.92v5.06a1 1 0 00.76.97L15 12 2.76 13.45a1 1 0 00-.76.97v5.06a1 1 0 001.4.92z"></path></svg>';
  function isVoiceName(name){
    var m = /\.([a-z0-9]+)\s*$/i.exec(String(name || ''));
    return !!(m && AUDIO_EXTS[m[1].toLowerCase()]);
  }
  function fmtVoiceSec(sec){
    sec = Math.max(0, Math.round(Number(sec) || 0));
    if (sec < 60) return sec + '″';
    return Math.floor(sec / 60) + '′' + (sec % 60) + '″';
  }
  /** 时长优先取消息里的 seconds，其次从 voice-<n>s-xxxx.wav 文件名解析。 */
  function voiceSecs(f){
    f = f || {};
    var n = Number(f.seconds);
    if (n > 0) return Math.min(VOICE_MAX_SEC, Math.round(n));
    var m = /^voice-(\d{1,2})s/i.exec(String(f.name || ''));
    return m ? Math.min(VOICE_MAX_SEC, parseInt(m[1], 10)) : 0;
  }
  function voiceWidth(sec){
    sec = Math.max(1, Math.min(VOICE_MAX_SEC, Number(sec) || 1));
    return Math.round(92 + (sec / VOICE_MAX_SEC) * 132);      // 92 ~ 224 px
  }
  function voiceWaveBars(sec){
    var n = 16, seed = Math.max(1, Math.round(Number(sec) || 1)) * 7919, out = [], i, h;
    for (i = 0; i < n; i++){
      seed = (seed * 9301 + 49297) % 233280;
      h = 4 + Math.round((seed / 233280) * 17);
      out.push('<i style="height:' + h + 'px"></i>');
    }
    return out.join('');
  }
  function voiceBubbleHtml(f, direction, nodeId){
    f = f || {};
    var sec = voiceSecs(f);
    var done = f.status === 'complete' || f.status === 'index_only';
    var canPlay = done && (direction === 'in' || !!f.preview);
    var total = Number(f.chunks_total) || 0;
    var progress = '';
    if (f.status !== 'complete' && f.status !== 'failed' && f.status !== 'index_only' && total > 0){
      progress = '<div class="fprogress"><i style="width:' + filePercent(f) + '%"></i></div>';
    }
    var src = canPlay
      ? ' data-src="' + escapeAttr(fileDownloadUrl(f, nodeId, true, direction)) + '"'
      : '';
    // 语音条不提供「取消」：文件小、很快传完，留着按钮反而像卡住
    var icon = canPlay ? ICON_PLAY : (f.status === 'failed' ? ICON_FAIL : ICON_VOICE_WAIT);
    var spin = (canPlay || f.status === 'failed') ? '' : ' spin';
    return '<div class="voice-bubble" data-file-id="' + escapeAttr(f.file_id || '') + '"' +
      ' style="width:' + voiceWidth(sec) + 'px"' + src + '>' +
      '<button type="button" class="vb-play' + spin + '" aria-label="播放语音">' +
      icon +
      '</button>' +
      '<span class="vb-wave">' + voiceWaveBars(sec) + '</span>' +
      '<span class="vb-sec">' + (sec ? fmtVoiceSec(sec) : '语音') + '</span>' +
      '</div>' + progress;
  }
  var voiceAudio = null, voicePlaying = null;
  function voiceStop(){
    var audio = voiceAudio;
    // 先摘掉引用：后面若触发 error，回调里能据此判断「已经停了」，不会误报
    voiceAudio = null;
    if (audio){
      try { audio.pause(); } catch (e) {}
      try { audio.currentTime = 0; } catch (e) {}
      // 不要把 src 置空：<audio src=""> 会派发 error，正常播完正是在这里被误报成失败
    }
    if (voicePlaying){
      voicePlaying.classList.remove('playing');
      var w = voicePlaying.querySelector('.vb-wave');
      if (w) for (var i = 0; i < w.children.length; i++) w.children[i].classList.remove('on');
      var b = voicePlaying.querySelector('.vb-play');
      if (b) b.innerHTML = ICON_PLAY;
      voicePlaying = null;
    }
  }
  /** 同一时刻只播一条；再次点击同一条即暂停。 */
  function voicePlay(el){
    if (!el) return;
    var src = el.getAttribute('data-src');
    if (!src){
      toast('语音还在发送中，请稍候', true);
      return;
    }
    if (voicePlaying === el){ voiceStop(); return; }
    voiceStop();
    var audio = new Audio(src);
    audio.preload = 'auto';
    voiceAudio = audio;
    voicePlaying = el;
    el.classList.add('playing');
    var btn = el.querySelector('.vb-play');
    if (btn) btn.innerHTML = ICON_PAUSE;
    var wave = el.querySelector('.vb-wave');
    audio.addEventListener('timeupdate', function(){
      if (!wave || !audio.duration || !isFinite(audio.duration)) return;
      var n = Math.round(wave.children.length * Math.min(1, audio.currentTime / audio.duration));
      for (var i = 0; i < wave.children.length; i++){
        wave.children[i].classList.toggle('on', i < n);
      }
    });
    audio.addEventListener('ended', voiceStop);
    audio.addEventListener('error', function(){
      // 停播/切歌后可能因为清理动作触发 error，此时不该提示
      if (voiceAudio !== audio) return;
      voiceStop();
      toast('语音播放失败', true);
    });
    var p = audio.play();
    if (p && p.catch) p.catch(function(){ voiceStop(); });
  }
  function hookVoicePlayback(){
    var box = $('messages');
    if (!box || box.__voicePlayHooked) return;
    box.addEventListener('click', function(e){
      var el = e.target && e.target.closest ? e.target.closest('.voice-bubble') : null;
      if (!el) return;
      e.preventDefault();
      voicePlay(el);
    });
    box.__voicePlayHooked = true;
  }
  function isMediaFileName(name){
    return isImageName(name) || isVideoName(name);
  }
  // 图片/视频为独立媒体消息（无气泡背景）；其它文件仍用气泡承载
  function fileRowHtml(f, direction, nodeId, ts, m){
    var inner = (isVoiceName(f && f.name)
      ? voiceBubbleHtml(f, direction, nodeId)
      : fileCardHtml(f, direction, nodeId))
      + timeHtml(ts, m || {direction: direction}, true);
    var cls = isMediaFileName(f && f.name) ? 'media-msg' : 'bubble';
    return '<div class="'+cls+'">'+inner+'</div>';
  }
  function messageRowHtml(m, nodeId){
    var recovered = m.recovered
      ? '<span style="font-size:10px;color:var(--muted);border:1px solid var(--border);border-radius:999px;padding:0 6px;margin-right:6px;vertical-align:middle">已恢复</span>'
      : '';
    if (m.file && isMediaFileName(m.file.name)){
      return '<div class="media-msg">'+recovered+messageInnerHtml(m, nodeId)+'</div>';
    }
    return '<div class="bubble'+(isEmojiOnlyText(m.body) ? ' emoji-only' : '')+'">'+recovered+messageInnerHtml(m, nodeId)+'</div>';
  }

  function chatLoaderText(){
    return chatLoadingOlder ? '正在加载更早消息…' : '上滑加载更早消息';
  }

  function createDayDivider(ms){
    var day = document.createElement('div');
    day.className = 'day';
    day.textContent = fmtDate(ms);
    return day;
  }
  function createMessageRow(m, nodeId){
    var row = document.createElement('div');
    row.className = 'row '+(m.direction==='out'?'out':'in');
    row.id = 'msg-'+nodeId+'-'+m.msg_id;
    row.dataset.ts = String(m.ts_ms);
    row.dataset.msgId = m.msg_id;
    row.dataset.peerId = nodeId;
    row.innerHTML = messageRowHtml(m, nodeId);
    return row;
  }
  function renderChat(nodeId, opts){
    opts = opts || {};
    nodeId = nodeId || currentPeer;
    var box = $('messages');
    var fromBottom = box.scrollHeight - box.scrollTop;
    if (msgScrollAnim){ cancelAnimationFrame(msgScrollAnim); msgScrollAnim = 0; }
    box.innerHTML = '';
    if (opts.animate){
      box.classList.remove('chat-in'); void box.offsetWidth; box.classList.add('chat-in');
    }
    if (chatHasMore || chatLoadingOlder){
      var hint = document.createElement('div');
      hint.className = 'older-hint';
      hint.textContent = chatLoaderText();
      box.appendChild(hint);
    }
    var lastDay = '';
    chatMessages.forEach(function(m){
      var d = fmtDate(m.ts_ms);
      if (d !== lastDay){ lastDay = d; box.appendChild(createDayDivider(m.ts_ms)); }
      box.appendChild(createMessageRow(m, nodeId));
    });
    if (opts.scrollBottom){
      box.scrollTop = box.scrollHeight;
    } else if (opts.preserve){
      // 向上翻页时保持“距底部距离”不变，视口停在原消息处
      box.scrollTop = Math.max(0, box.scrollHeight - fromBottom);
    }
  }

  function prependOlderMessages(fresh, nodeId){
    var box = $('messages');
    var prevHeight = box.scrollHeight;
    var prevTop = box.scrollTop;
    var hint = box.querySelector('.older-hint');
    var anchor = hint ? hint.nextSibling : box.firstChild;
    var firstDay = null;
    var node = anchor;
    while (node){
      if (node.nodeType === 1 && node.classList.contains('day')){ firstDay = node; break; }
      if (node.nodeType === 1 && node.classList.contains('row')) break;
      node = node.nextSibling;
    }
    var firstDayText = firstDay ? firstDay.textContent : '';
    var lastFreshDay = '';
    if (fresh.length){
      var frag = document.createDocumentFragment();
      fresh.forEach(function(m){
        var d = fmtDate(m.ts_ms);
        if (d !== lastFreshDay){
          lastFreshDay = d;
          frag.appendChild(createDayDivider(m.ts_ms));
        }
        frag.appendChild(createMessageRow(m, nodeId));
      });
      box.insertBefore(frag, anchor);
      // 新页和原有内容在同一天时，去掉重复的日期分隔线
      if (firstDay && lastFreshDay === firstDayText){
        firstDay.remove();
      }
    }
    hint = box.querySelector('.older-hint');
    if (chatHasMore || chatLoadingOlder){
      if (!hint){
        hint = document.createElement('div');
        hint.className = 'older-hint';
        box.insertBefore(hint, box.firstChild);
      }
      hint.textContent = chatLoaderText();
    } else if (hint){
      hint.remove();
    }
    // 新消息只加在上方：保持原视口内容的位置不变
    box.scrollTop = Math.max(0, prevTop + (box.scrollHeight - prevHeight));
  }

  function ensureChatScrollable(nodeId, seq){
    if (seq !== chatLoadSeq || currentPeer !== nodeId) return;
    var box = $('messages');
    if (!chatHasMore || chatLoadingOlder) return;
    // 首屏不足一屏时继续加载，保证用户有内容可以向上滚
    if (box.scrollHeight <= box.clientHeight + 24){
      loadOlderMessages(nodeId, seq);
    }
  }

  function loadOlderMessages(nodeId, seq){
    if (!currentPeer || currentPeer !== nodeId) return;
    if (chatLoadingOlder || !chatHasMore || !chatMessages.length) return;
    var oldest = chatMessages[0];
    if (!oldest || oldest.ts_ms === undefined || !oldest.msg_id) return;
    chatLoadingOlder = true;
    var hint = $('messages').querySelector('.older-hint');
    if (hint) hint.textContent = chatLoaderText();
    var url = '/api/messages/'+encodeURIComponent(nodeId)+
      '?limit='+CHAT_PAGE_SIZE+
      '&before_ts='+encodeURIComponent(oldest.ts_ms)+
      '&before_id='+encodeURIComponent(oldest.msg_id);
    apiGet(url).then(function(r){
      if (seq !== chatLoadSeq || currentPeer !== nodeId){ chatLoadingOlder = false; return; }
      chatLoadingOlder = false;
      if (!r.ok){
        if (hint) hint.textContent = chatLoaderText();
        toast(r.error || '加载更早消息失败', true);
        return;
      }
      var rows = Array.isArray(r.data) ? r.data : [];
      chatHasMore = rows.length >= CHAT_PAGE_SIZE;
      var fresh = [];
      if (rows.length){
        var seen = {};
        chatMessages.forEach(function(m){ seen[chatMsgKey(m)] = 1; });
        rows.forEach(function(m){
          if (!seen[chatMsgKey(m)]){ seen[chatMsgKey(m)] = 1; fresh.push(m); }
        });
        if (!fresh.length){ chatHasMore = false; }
        if (fresh.length){ chatMessages = fresh.concat(chatMessages); }
      }
      prependOlderMessages(fresh, nodeId);
      ensureChatScrollable(nodeId, seq);
    });
  }

  function escapeHtml(s){ var d = document.createElement('div'); d.textContent = s; return d.innerHTML; }
  function escapeAttr(s){
    return String(s).replace(/[&<>"']/g, function(c){
      return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];
    });
  }
  function setAvatarBox(el, avatar, fallback){
    if (!el) return;
    var key = String(avatar || '') + '\u0001' + String(fallback || '');
    if (el._dchatAvatarKey === key) return;
    el._dchatAvatarKey = key;
    el.innerHTML = '';
    if (avatar){
      var img = document.createElement('img');
      img.alt = '';
      img.src = avatar;
      el.appendChild(img);
    } else {
      el.textContent = fallback || '?';
    }
  }

  function smoothScrollToBottom(box){
    var target = box.scrollHeight - box.clientHeight;
    var start = box.scrollTop;
    if (msgScrollAnim){ cancelAnimationFrame(msgScrollAnim); msgScrollAnim = 0; }
    if (target <= start + 1){ box.scrollTop = target; return; }
    if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches){
      box.scrollTop = target; return;
    }
    var duration = 360, t0 = performance.now();
    function ease(t){ return 1 - Math.pow(1 - t, 3); }
    function step(now){
      var t = Math.min(1, (now - t0) / duration);
      box.scrollTop = start + (target - start) * ease(t);
      msgScrollAnim = t < 1 ? requestAnimationFrame(step) : 0;
    }
    msgScrollAnim = requestAnimationFrame(step);
  }

  function chatMsgKey(m){
    return String(m && m.msg_id || '') + '|' + String(m && m.sender_id || '');
  }
  function findChatMessage(msgId, senderId){
    for (var i = 0; i < chatMessages.length; i++){
      var item = chatMessages[i];
      if (item.msg_id !== msgId) continue;
      // 群消息 ID 可能跨发送者撞车：带 senderId 时只匹配同一发送者的那条
      if (senderId && item.sender_id && item.sender_id !== senderId) continue;
      return item;
    }
    return null;
  }

  function appendMessage(ev){
    if (currentPeer !== ev.node_id) return;
    if (deletedMsgs[ev.node_id+':'+ev.msg_id]) return;
    if (findChatMessage(ev.msg_id, ev.sender_id)) return;
    var box = $('messages');
    var nearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 120;
    var direction = ev.direction === 'out' ? 'out' : 'in';
    var msg = {
      msg_id: ev.msg_id, sender_id: ev.sender_id || '',
      direction: direction, ts_ms: ev.ts_ms || Date.now(),
      body: ev.text, content_type: ev.content_type || 'text/plain',
      status: ev.status || (direction === 'out' ? 'pending' : 'received'),
      sender_alias: ev.sender_alias || '', delivery: ev.delivery || null,
      file: ev.file
    };
    var prev = chatMessages[chatMessages.length - 1];
    var addDay = !prev || fmtDate(prev.ts_ms) !== fmtDate(msg.ts_ms);
    chatMessages.push(msg);
    if (addDay){
      var day = document.createElement('div');
      day.className = 'day'; day.textContent = fmtDate(msg.ts_ms);
      box.appendChild(day);
    }
    var row = document.createElement('div'); row.className = 'row '+direction; row.id = 'msg-'+ev.node_id+'-'+ev.msg_id;
    row.dataset.ts = String(msg.ts_ms);
    row.dataset.msgId = ev.msg_id;
    row.dataset.peerId = ev.node_id;
    row.innerHTML = messageRowHtml(msg, ev.node_id);
    box.appendChild(row);
    // 用户停留在更早消息处时不强制拉回底部
    if (nearBottom) smoothScrollToBottom(box);
  }

  function updateFileCard(ev){
    if (!ev || currentPeer !== ev.node_id || !ev.msg_id) return;
    if (deletedMsgs[ev.node_id+':'+ev.msg_id]) return;
    var direction = ev.direction || 'in';
    var f = {
      file_id: ev.file_id,
      name: ev.name,
      size: ev.size,
      status: ev.status,
      chunks_done: ev.chunks_done,
      chunks_total: ev.chunks_total,
      error: ev.error,
      preview: !!ev.preview
    };
    var msg = findChatMessage(ev.msg_id);
    if (msg){ msg.file = Object.assign(msg.file || {}, f); }
    var row = document.getElementById('msg-'+ev.node_id+'-'+ev.msg_id);
    if (!row){
      // 事件可能先于发送接口的 HTTP 响应到达：先插入卡片，稍后接口返回时不再重复插入
      if (direction !== 'out') return;
      var ts = ev.ts_ms || Date.now();
      if (!msg){
        msg = {
          msg_id: ev.msg_id, direction: 'out', ts_ms: ts,
          body: isVoiceName(ev.name)
          ? ('[语音] ' + fmtVoiceSec(voiceSecs({name: ev.name})))
          : ('[文件] ' + (ev.name || '')), content_type: 'text/plain',
          status: 'pending', file: f
        };
        chatMessages.push(msg);
      }
      row = document.createElement('div'); row.className = 'row out';
      row.id = 'msg-'+ev.node_id+'-'+ev.msg_id;
      row.dataset.ts = String(ts);
      row.dataset.msgId = ev.msg_id;
      row.dataset.peerId = ev.node_id;
      var st = ev.status === 'complete' ? 'delivered' : 'pending';
      row.innerHTML = fileRowHtml(f, 'out', ev.node_id, ts, {direction:'out', status:st});
      $('messages').appendChild(row); smoothScrollToBottom($('messages'));
      return;
    }
    if (row.querySelector('.voice-bubble')){
      // 语音条不是 .filecard：原先这里直接 return，导致状态永远停在「发送中」
      // （取消按钮不消失、加载圈卡住、无法播放）。整块重绘即可。
      var vs = f.status === 'complete' ? 'delivered'
        : (f.status === 'failed' ? 'failed' : 'pending');
      row.innerHTML = fileRowHtml(f, direction, ev.node_id,
        Number(row.dataset.ts) || Date.now(), { direction: direction, status: vs });
      return;
    }
    var card = row.querySelector('.filecard');
    if (!card) return;
    var bar = card.querySelector('.fprogress i');
    if (bar && f.status !== 'complete' && f.status !== 'failed'){
      bar.style.width = filePercent(f) + '%';
      var metaEl = card.querySelector('.fmeta');
      if (metaEl) metaEl.textContent = fmtSize(f.size) + ' · ' + fileStatusText(f, direction);
      return;
    }
    card.outerHTML = fileCardHtml(f, direction, ev.node_id);
  }

  var earlyAckStatus = Object.create(null);
  var earlyGroupDelivery = Object.create(null);

  function updateMsgStatus(nodeId, msgId, status, deliveredMs){
    var msg = findChatMessage(msgId);
    if (!msg){
      // 发送接口返回真实 msg_id 前，ACK 可能先到：先缓存，等临时消息换号后再应用
      if (status === 'delivered' || status === 'failed'){
        if (!earlyAckStatus[msgId] && Object.keys(earlyAckStatus).length > 500){
          earlyAckStatus = Object.create(null);
        }
        earlyAckStatus[msgId] = {status: status, delivered_ms: deliveredMs};
      }
      return;
    }
    msg.status = status;
    if (deliveredMs) msg.delivered_ms = deliveredMs;
    var el = document.getElementById('msg-'+nodeId+'-'+msgId); if (!el) return;
    var time = el.querySelector('.time'); if (!time) return;
    // 历史消息也带 dataset.ts，避免 ACK 后时间被改成当前时间
    var ts = parseInt(el.dataset.ts || '', 10) || Date.now();
    time.innerHTML = fmtTime(ts) +
      statusIcon({direction:'out', status:status, delivered_ms:deliveredMs});
  }

  var sendingSeq = 0;
  function newSendingId(){
    sendingSeq += 1;
    return 'sending-' + Date.now().toString(36) + '-' + sendingSeq;
  }

  function appendSendingMessage(peerId, text){
    var now = Date.now();
    var tempId = newSendingId();
    var msg = {
      msg_id: tempId, sender_id: '', direction: 'out', ts_ms: now, body: text,
      content_type: 'text/plain', status: 'sending', delivery: null
    };
    var box = $('messages');
    var nearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 120;
    var prev = chatMessages.length ? chatMessages[chatMessages.length - 1] : null;
    chatMessages.push(msg);
    if (!prev || fmtDate(prev.ts_ms) !== fmtDate(now)){
      var day = document.createElement('div');
      day.className = 'day'; day.textContent = fmtDate(now);
      box.appendChild(day);
    }
    var row = document.createElement('div');
    row.className = 'row out';
    row.id = 'msg-'+peerId+'-'+tempId;
    row.dataset.ts = String(now);
    row.dataset.msgId = tempId;
    row.dataset.peerId = peerId;
    row.innerHTML = messageRowHtml(msg, peerId);
    box.appendChild(row);
    if (nearBottom) smoothScrollToBottom(box);
    return tempId;
  }

  function takeEarlyState(actualId, msg){
    var early = earlyAckStatus[actualId];
    if (early){
      msg.status = early.status;
      if (early.delivered_ms) msg.delivered_ms = early.delivered_ms;
      delete earlyAckStatus[actualId];
    }
    if (earlyGroupDelivery[actualId]){
      msg.delivery = earlyGroupDelivery[actualId];
      delete earlyGroupDelivery[actualId];
    }
  }

  function finalizeSendingMessage(peerId, tempId, actualId, status, delivery, tsMs){
    var idx = -1, msg = null;
    for (var i = 0; i < chatMessages.length; i++){
      if (chatMessages[i].msg_id === tempId){ idx = i; msg = chatMessages[i]; break; }
    }
    if (!msg) return;  // 会话已切换或消息已被处理
    var existing = findChatMessage(actualId);
    if (existing && existing !== msg){
      // 群消息的 SSE 事件可能先于 HTTP 响应到达：保留真实消息，移除临时占位
      chatMessages.splice(idx, 1);
      var tmpRow = document.getElementById('msg-'+peerId+'-'+tempId);
      if (tmpRow && tmpRow.parentNode) tmpRow.parentNode.removeChild(tmpRow);
      takeEarlyState(actualId, existing);
      if (!existing.status) existing.status = status || 'pending';
      if (delivery) existing.delivery = delivery;
      if (tsMs) existing.ts_ms = tsMs;
      var row = document.getElementById('msg-'+peerId+'-'+actualId);
      if (row) row.innerHTML = messageRowHtml(existing, peerId);
      return;
    }
    msg.msg_id = actualId;
    msg.status = status || 'pending';
    if (delivery) msg.delivery = delivery;
    if (tsMs) msg.ts_ms = tsMs;
    takeEarlyState(actualId, msg);
    var row = document.getElementById('msg-'+peerId+'-'+tempId);
    if (row){
      row.id = 'msg-'+peerId+'-'+actualId;
      row.dataset.msgId = actualId;
      row.dataset.ts = String(msg.ts_ms);
      row.innerHTML = messageRowHtml(msg, peerId);
    }
  }

  function failSendingMessage(peerId, tempId){
    var msg = null;
    for (var i = 0; i < chatMessages.length; i++){
      if (chatMessages[i].msg_id === tempId){ msg = chatMessages[i]; break; }
    }
    if (!msg) return;
    msg.status = 'failed';
    var row = document.getElementById('msg-'+peerId+'-'+tempId);
    if (row) row.innerHTML = messageRowHtml(msg, peerId);
  }

  function clearComposerText(text){
    if ($('input').value === text){
      $('input').value = '';
      $('input').style.height = 'auto';
      refreshSendBtn();     // 清空后发送键回到话筒态
    }
  }

  function send(){
    var text = $('input').value; if (!text.trim()) return;
    if (statusSnap && statusSnap.preempted){ showPreempted(); return; }
    if (!currentPeer){ toast('请先选择联系人', true); return; }
    if (isGroupConv(currentPeer)){ sendGroupMessage(text); return; }
    sendDirectMessage(text);
  }

  function sendDirectMessage(text){
    if (!currentPeer){ toast('请先选择联系人', true); return false; }
    var c = contacts.filter(function(x){ return x.node_id===currentPeer; })[0];
    if (!c || c.has_identity===false){ toast('尚未获取对方身份，无法发送', true); return false; }
    var peerAtSend = currentPeer;
    var btn = $('sendBtn'); btn.disabled = true;
    var tempId = appendSendingMessage(peerAtSend, text);
    clearComposerText(text);
    apiPost('/api/send', {peer: peerAtSend, text: text}).then(function(r){
      btn.disabled = false;
      if (!r.ok){
        failSendingMessage(peerAtSend, tempId);
        toast(r.error||'发送失败', true);
        return;
      }
      if (currentPeer === peerAtSend && typeof r.data === 'string' && r.data){
        finalizeSendingMessage(peerAtSend, tempId, r.data, 'pending', null, null);
      } else if (currentPeer === peerAtSend){
        failSendingMessage(peerAtSend, tempId);
        toast('发送失败：服务器未返回消息 ID', true);
      }
      refreshContacts();
    });
    return true;
  }

  function sendGroupMessage(text){
    var conv = currentPeer;
    if (!conv || !isGroupConv(conv)) return;
    var groupId = conv.slice(3);
    var btn = $('sendBtn'); btn.disabled = true;
    var tempId = appendSendingMessage(conv, text);
    clearComposerText(text);
    apiPost('/api/groups2/'+encodeURIComponent(groupId)+'/send', {text: text}).then(function(r){
      btn.disabled = false;
      if (!r.ok){
        failSendingMessage(conv, tempId);
        toast(r.error||'发送失败', true);
        return;
      }
      var d = r.data || {};
      if (currentPeer === conv && d.msg_id){
        finalizeSendingMessage(conv, tempId, d.msg_id, d.status || 'pending', d.delivery || null, d.ts_ms || null);
      } else if (currentPeer === conv){
        failSendingMessage(conv, tempId);
        toast('发送失败：服务器未返回消息 ID', true);
      }
      refreshGroups();
    });
  }

  function updateGroupDelivery(msgId, delivery){
    var msg = findChatMessage(msgId);
    if (!msg){
      if (!earlyGroupDelivery[msgId] && Object.keys(earlyGroupDelivery).length > 500){
        earlyGroupDelivery = Object.create(null);
      }
      earlyGroupDelivery[msgId] = delivery;
      return;
    }
    msg.delivery = delivery;
    var buttons = document.querySelectorAll('#messages .gdelivery');
    for (var i = 0; i < buttons.length; i++){
      if (buttons[i].getAttribute('data-msg') === msgId){
        buttons[i].textContent = delivery.delivered + '/' + delivery.total;
        break;
      }
    }
  }

  var UPLOAD_CHUNK = 512 * 1024;
  var MAX_SEND_FILE = 50 * 1024 * 1024;

  // ---- 语音录制：Web Audio 采集 PCM → 8kHz/16bit/单声道 WAV ------------
  var voiceState = null;
  function voiceSupported(){
    return !!(navigator.mediaDevices && navigator.mediaDevices.getUserMedia &&
      (window.AudioContext || window.webkitAudioContext));
  }
  /** Android 端需先拿到系统麦克风权限；WebView 的权限回调只管网页侧授权。 */
  function ensureMicPermission(){
    return new Promise(function(resolve){
      var bridge = window.FocAndroid;
      if (!bridge || !bridge.requestMicPermission){ resolve(true); return; }
      var done = false;
      window.FocMicPermission = function(ok){
        if (done) return;
        done = true;
        resolve(!!ok);
      };
      try { bridge.requestMicPermission(); } catch (e){ resolve(true); return; }
      setTimeout(function(){ if (!done){ done = true; resolve(false); } }, 20000);
    });
  }
  /**
   * 用设备默认采样率建上下文。
   * 指定 8kHz 会让部分机型进入特殊音频模式，麦克风反而读不到（NotReadableError），
   * 因此统一按设备原生采样率采集，停止时再重采样到 8kHz，输出规格不变。
   */
  function createVoiceContext(){
    var AC = window.AudioContext || window.webkitAudioContext;
    if (!AC) return null;
    var ctx = null;
    try { ctx = new AC(); } catch (e) { return null; }
    try { if (ctx.state === 'suspended' && ctx.resume) ctx.resume(); } catch (e2) {}
    return ctx;
  }
  /** 给 Promise 加超时；超时后迟到的值交给 onLate 处理（例如释放麦克风流）。 */
  function withTimeout(promise, ms, onLate){
    return new Promise(function(resolve, reject){
      var done = false;
      var timer = setTimeout(function(){
        if (done) return;
        done = true;
        var e = new Error('等待麦克风授权超时');
        e.name = 'TimeoutError';
        reject(e);
      }, ms);
      promise.then(function(value){
        if (!done){ done = true; clearTimeout(timer); resolve(value); return; }
        if (onLate){ try { onLate(value); } catch (e2) {} }
      }, function(err){
        if (!done){ done = true; clearTimeout(timer); reject(err); }
      });
    });
  }
  /**
   * 取麦克风流：只用最宽松的 audio:true（单声道在 Web Audio 侧下混即可），
   * 避免某些平台的音频处理通道把设备卡住；NotReadableError 稍等重试一次。
   * 再加 9 秒超时：Chrome 在权限弹窗未被处理时会一直 pending，界面会卡在「正在准备」。
   */
  function getMicStream(){
    var md = navigator.mediaDevices;
    function attempt(){ return md.getUserMedia({ audio: true }); }
    var chain = attempt().catch(function(err){
      if (err && err.name === 'NotReadableError'){
        return new Promise(function(resolve, reject){
          setTimeout(function(){
            attempt().then(resolve, reject);
          }, 320);
        });
      }
      throw err;
    });
    return withTimeout(chain, 9000, function(stream){
      try { stream.getTracks().forEach(function(t){ t.stop(); }); } catch (e) {}
    });
  }
  function concatVoiceChunks(chunks){
    var n = 0, i;
    for (i = 0; i < chunks.length; i++) n += chunks[i].length;
    var out = new Float32Array(n), off = 0;
    for (i = 0; i < chunks.length; i++){
      out.set(chunks[i], off);
      off += chunks[i].length;
    }
    return out;
  }
  /** 线性插值重采样，保证最终写进 WAV 的采样率恒为 8kHz。 */
  function resampleLinear(samples, fromRate, toRate){
    if (!fromRate || fromRate === toRate || !samples.length) return samples;
    var ratio = fromRate / toRate;
    var outLen = Math.max(1, Math.floor(samples.length / ratio));
    var out = new Float32Array(outLen);
    for (var i = 0; i < outLen; i++){
      var pos = i * ratio;
      var i0 = Math.floor(pos), frac = pos - i0;
      var a = samples[i0] || 0, b = samples[i0 + 1] || 0;
      out[i] = a + (b - a) * frac;
    }
    return out;
  }
  /** Float32 采样 → 44 字节头 + 16-bit 小端 PCM 的 WAV Blob。 */
  function encodeWav(chunks, sampleRate){
    var frames = 0, i, j;
    for (i = 0; i < chunks.length; i++) frames += chunks[i].length;
    var bytes = frames * 2;                       // 16-bit × 单声道
    var view = new DataView(new ArrayBuffer(44 + bytes));
    function tag(off, s){ for (var k = 0; k < s.length; k++) view.setUint8(off + k, s.charCodeAt(k)); }
    tag(0, 'RIFF');
    view.setUint32(4, 36 + bytes, true);
    tag(8, 'WAVE');
    tag(12, 'fmt ');
    view.setUint32(16, 16, true);                 // fmt 块长度
    view.setUint16(20, 1, true);                  // PCM
    view.setUint16(22, 1, true);                  // 单声道
    view.setUint32(24, sampleRate, true);         // 采样率
    view.setUint32(28, sampleRate * 2, true);     // 字节率
    view.setUint16(32, 2, true);                  // 块对齐
    view.setUint16(34, 16, true);                 // 位深
    tag(36, 'data');
    view.setUint32(40, bytes, true);
    var off = 44;
    for (i = 0; i < chunks.length; i++){
      var c = chunks[i];
      for (j = 0; j < c.length; j++){
        var s = c[j] < -1 ? -1 : (c[j] > 1 ? 1 : c[j]);
        view.setInt16(off, s < 0 ? s * 0x8000 : s * 0x7fff, true);
        off += 2;
      }
    }
    return new Blob([view.buffer], { type: 'audio/wav' });
  }
  function fmtVoiceClock(sec){
    sec = Math.max(0, Math.floor(Number(sec) || 0));
    return Math.floor(sec / 60) + ':' + ('0' + (sec % 60)).slice(-2);
  }
  function showVoiceHud(){
    var hud = $('voiceHud');
    if (!hud) return;
    var wave = $('vhWave');
    if (wave && !wave.children.length){
      var html = '';
      for (var i = 0; i < 22; i++) html += '<i></i>';
      wave.innerHTML = html;
    }
    hud.style.display = 'flex';
    hud.classList.remove('cancel');
    hud.setAttribute('aria-hidden', 'false');
    var hint = $('vhHint');
    // 取流/授权完成前先给「准备中」状态，避免用户看到 0:00 不动而以为卡死
    if (hint) hint.textContent = '正在准备麦克风…';
    // 先以 opacity:0 的初始态完成布局，下一帧再加 on，过渡才有起点
    void hud.offsetWidth;
    hud.classList.add('on');
  }
  function hideVoiceHud(){
    var hud = $('voiceHud');
    if (!hud) return;
    hud.classList.remove('on', 'cancel');
    hud.setAttribute('aria-hidden', 'true');
    // 等淡出播完再撤掉 display：留着会占布局，把输入框顶起来
    setTimeout(function(){
      if (!hud.classList.contains('on')) hud.style.display = 'none';
    }, 200);
  }
  function paintVoiceHud(sec, level){
    var t = $('vhTime');
    if (t) t.textContent = fmtVoiceClock(sec);
    var wave = $('vhWave');
    if (!wave) return;
    var lvl = Math.max(0.06, Math.min(1, (Number(level) || 0) * 3.2));
    for (var i = 0; i < wave.children.length; i++){
      wave.children[i].style.height =
        Math.round(5 + 22 * lvl * (0.5 + 0.5 * Math.random())) + 'px';
    }
  }
  function tickVoice(){
    var st = voiceState;
    if (!st) return;
    var sec = (Date.now() - st.startedAt) / 1000;
    // 原生电平约 128ms 回传一次，tick 间隔更密：用衰减让波形自然回落，不打随机数
    if (st.native) st.level = Math.max(0.04, (st.level || 0) * 0.72);
    paintVoiceHud(sec, st.level);
    if (sec >= VOICE_MAX_SEC) stopVoiceRecord(false);
  }
  function releaseVoiceStream(st){
    try { if (st.node){ st.node.onaudioprocess = null; st.node.disconnect(); } } catch (e) {}
    try { if (st.gain) st.gain.disconnect(); } catch (e) {}
    try { if (st.src) st.src.disconnect(); } catch (e) {}
    try {
      if (st.stream) st.stream.getTracks().forEach(function(t){ t.stop(); });
    } catch (e) {}
    var ctx = st.ctx;
    setTimeout(function(){
      try { if (ctx && ctx.state !== 'closed') ctx.close(); } catch (e) {}
    }, 0);
  }
  function flushVoiceBuffer(st){
    if (st.fill > 0){
      st.chunks.push(new Float32Array(st.acc.slice(0, st.fill)));
      st.fill = 0;
    }
  }
  function nativeVoice(){
    var bridge = window.FocAndroid;
    if (!bridge) return null;
    try { return (bridge.startVoice && bridge.stopVoice) ? bridge : null; }
    catch (e) { return null; }
  }
  /** Android 原生 AudioRecord：8kHz/16bit/单声道，停止后由 FocVoiceResult 回传 WAV。 */
  function startNativeVoice(bridge){
    var st = {
      chunks: [], acc: null, fill: 0, level: 0, cancelled: false,
      stream: null, ctx: null, src: null, node: null, gain: null,
      startedAt: Date.now(), timer: 0, sampleRate: VOICE_RATE,
      native: true, started: false
    };
    voiceState = st;
    showVoiceHud();
    paintVoiceHud(0, 0);
    window.FocVoiceResult = onNativeVoiceResult;
    // 原生录音回传的实时电平，驱动真实波形（与桌面端 Web Audio 一致）
    window.FocVoiceLevel = function(level){
      if (voiceState === st){
        st.level = Math.max(0, Math.min(1, Number(level) || 0));
      }
    };
    ensureMicPermission().then(function(ok){
      if (voiceState !== st){
        if (ok) toast('麦克风已授权，请再按住说话');
        return;
      }
      if (!ok){
        stopVoiceRecord(true);
        toast('需要麦克风权限才能发送语音', true);
        return;
      }
      var started = false;
      try { started = !!bridge.startVoice(); } catch (e) { started = false; }
      if (!started){
        stopVoiceRecord(true);
        toast('无法打开麦克风（可能被其他应用占用）', true);
        return;
      }
      st.started = true;
      st.startedAt = Date.now();
      st.timer = setInterval(tickVoice, 120);
      var hint = $('vhHint');
      if (hint) hint.textContent = '松开发送 · 上滑取消';
    });
  }
  /** 原生录音结果：base64 WAV → File → 复用现有分片上传。 */
  function onNativeVoiceResult(res){
    if (!res || !res.ok){
      toast((res && res.error) || '录音失败', true);
      return;
    }
    try {
      var bin = atob(String(res.data || ''));
      var bytes = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      var blob = new Blob([bytes], { type: 'audio/wav' });
      var name = res.name || ('voice-' + (res.seconds || 1) + 's-' + randomHex(8) + '.wav');
      var file;
      try { file = new File([blob], name, { type: 'audio/wav' }); }
      catch (e) { blob.name = name; file = blob; }
      sendFile(file);
    } catch (e) {
      toast('录音数据解析失败', true);
    }
  }
  function startVoiceRecord(){
    if (voiceState) return;
    if (!currentPeer){ toast('请先选择联系人', true); return; }
    if (isGroupConv(currentPeer)){ toast('群语音暂未支持', true); return; }
    var c = contacts.filter(function(x){ return x.node_id === currentPeer; })[0];
    if (!c || c.has_identity === false){ toast('尚未获取对方身份，无法发送', true); return; }
    if (uploading){ toast('请等待当前文件发送完成', true); return; }
    // Android 优先用原生 AudioRecord：WebView 的 getUserMedia 在部分机型会 NotReadableError
    var bridge = nativeVoice();
    if (bridge){ startNativeVoice(bridge); return; }
    if (!voiceSupported()){
      toast(navigator.mediaDevices && navigator.mediaDevices.getUserMedia
        ? '当前环境不支持录音'
        : '录音需要安全上下文（localhost 或 https）', true);
      return;
    }
    var st = {
      chunks: [], acc: new Float32Array(4096), fill: 0, level: 0,
      cancelled: false, stream: null, ctx: null, src: null, node: null, gain: null,
      startedAt: Date.now(), timer: 0, sampleRate: VOICE_RATE
    };
    // 必须在手指按下的同步手势里创建 AudioContext：放到 getUserMedia 的 then 里
    // 会被自动播放策略挂起，ScriptProcessor 就永远收不到数据。
    st.ctx = createVoiceContext();
    if (st.ctx) st.sampleRate = st.ctx.sampleRate || VOICE_RATE;
    voiceState = st;
    showVoiceHud();
    paintVoiceHud(0, 0);
    ensureMicPermission().then(function(ok){
      if (voiceState !== st){
        if (ok && !st.node) toast('麦克风已授权，请再按住说话');
        return;
      }
      if (!ok){
        stopVoiceRecord(true);
        toast('需要麦克风权限才能发送语音', true);
        return;
      }
      getMicStream().then(function(stream){
        if (voiceState !== st){
          stream.getTracks().forEach(function(t){ t.stop(); });
          return;
        }
        var ctx = st.ctx;
        if (!ctx){
          try { stream.getTracks().forEach(function(t){ t.stop(); }); } catch (e) {}
          stopVoiceRecord(true);
          toast('无法初始化音频引擎', true);
          return;
        }
        st.stream = stream;
        if (ctx.state === 'suspended' && ctx.resume) ctx.resume();
        st.src = ctx.createMediaStreamSource(stream);
        st.node = ctx.createScriptProcessor(4096, 1, 1);
        st.node.onaudioprocess = function(ev){
          if (voiceState !== st) return;
          var input = ev.inputBuffer.getChannelData(0);
          var peak = 0, i, a;
          for (i = 0; i < input.length; i++){
            st.acc[st.fill++] = input[i];
            a = input[i] < 0 ? -input[i] : input[i];
            if (a > peak) peak = a;
            if (st.fill === st.acc.length){
              st.chunks.push(new Float32Array(st.acc));
              st.fill = 0;
            }
          }
          st.level = peak;
        };
        // 经 0 增益节点再连到 destination：既触发 onaudioprocess，又不会把麦克风回放出去
        st.gain = ctx.createGain();
        st.gain.gain.value = 0;
        st.src.connect(st.node);
        st.node.connect(st.gain);
        st.gain.connect(ctx.destination);
        st.startedAt = Date.now();
        st.timer = setInterval(tickVoice, 120);
        var hint = $('vhHint');
        if (hint) hint.textContent = '松开发送 · 上滑取消';
      }).catch(function(err){
        stopVoiceRecord(true);
        var name = (err && err.name) || '';
        var msg = name === 'NotAllowedError'
          ? '麦克风权限被拒绝，请在系统设置里允许录音'
          : name === 'TimeoutError'
            ? '等待麦克风授权超时：请点击地址栏的麦克风图标允许录音后重试'
            : name === 'NotReadableError'
              ? '麦克风被占用或系统限制，请断开其他录音/通话后重试'
              : ('无法启动录音' + (name ? '（' + name + '）' : ''));
        toast(msg, true);
      });
    }).catch(function(err){
      // then 内的同步异常（如浏览器不提供 mediaDevices）原本会被静默吞掉，HUD 停在 0:00
      stopVoiceRecord(true);
      toast('无法启动录音（' + ((err && err.name) || '未知') + '）', true);
    });
  }
  function stopVoiceRecord(cancel){
    var btn = $('voiceHoldBtn');
    if (btn) btn.classList.remove('recording');
    var st = voiceState;
    if (!st) return;
    voiceState = null;
    clearInterval(st.timer);
    hideVoiceHud();
    if (st.native){
      var bridge = nativeVoice();
      var nsec = st.started ? (Date.now() - st.startedAt) / 1000 : 0;
      if (cancel || !st.started || nsec < VOICE_MIN_SEC){
        if (!cancel && st.started) toast('说话时间太短', true);
        try { if (bridge) bridge.cancelVoice(); } catch (e) {}
        return;
      }
      try { if (bridge) bridge.stopVoice(); } catch (e) { toast('结束录音失败', true); }
      return;
    }
    var sec = st.node ? (Date.now() - st.startedAt) / 1000 : 0;
    releaseVoiceStream(st);
    if (cancel) return;
    if (!st.node){
      // 采集尚未就绪（仍在等授权或取流失败）：明确提示，避免"按了没反应"
      toast('麦克风尚未就绪，请重试', true);
      return;
    }
    if (sec < VOICE_MIN_SEC || !st.chunks.length){
      toast('说话时间太短', true);
      return;
    }
    flushVoiceBuffer(st);
    var pcm = concatVoiceChunks(st.chunks);
    var fromRate = st.sampleRate || VOICE_RATE;
    if (fromRate !== VOICE_RATE) pcm = resampleLinear(pcm, fromRate, VOICE_RATE);
    var blob = encodeWav([pcm], VOICE_RATE);
    var secs = Math.max(1, Math.min(VOICE_MAX_SEC, Math.round(sec)));
    var name = 'voice-' + secs + 's-' + randomHex(8) + '.wav';
    var file;
    try {
      file = new File([blob], name, { type: 'audio/wav', lastModified: Date.now() });
    } catch (e) {
      blob.name = name;
      file = blob;
    }
    sendFile(file);
  }
  /** 发送键三态：语音模式→键盘，空输入→话筒，有内容→纸飞机。 */
  var voiceMode = false;
  /** 切换发送键图标：淡出 → 换图 → 淡入，只在状态真正变化时才动画。 */
  function applySendIcon(btn, mode){
    if (btn.__sendMode === mode) return;
    btn.__sendMode = mode;
    var token = (btn.__sendSwapToken || 0) + 1;
    btn.__sendSwapToken = token;
    btn.classList.add('swapping');
    setTimeout(function(){
      if (btn.__sendSwapToken !== token) return;
      btn.innerHTML = mode === 'kbd' ? ICON_KEYBOARD
        : (mode === 'mic' ? ICON_MIC : ICON_SEND_PLANE);
      // 新图标要先以淡出态渲染一帧，再移除 swapping，才会淡入而不是直接跳出
      void btn.offsetWidth;
      requestAnimationFrame(function(){
        if (btn.__sendSwapToken !== token) return;
        btn.classList.remove('swapping');
      });
    }, 130);
  }
  function refreshSendBtn(){
    var btn = $('sendBtn');
    if (!btn) return;
    var composer = $('composer');
    if (voiceMode){
      if (composer) composer.classList.add('voice-mode');
      btn.classList.add('is-kbd');
      btn.classList.remove('is-mic');
      btn.title = '切换到键盘输入';
      btn.setAttribute('aria-label', '切换到键盘输入');
      btn.disabled = false;
      applySendIcon(btn, 'kbd');
      return;
    }
    if (composer) composer.classList.remove('voice-mode');
    var input = $('input');
    var hasText = !!(input && input.value.trim());
    btn.classList.toggle('is-mic', !hasText);
    btn.classList.remove('is-kbd');
    btn.title = hasText ? '发送' : '按住说话';
    btn.setAttribute('aria-label', hasText ? '发送' : '按住说话');
    btn.disabled = false;
    applySendIcon(btn, hasText ? 'send' : 'mic');
  }
  function setVoiceMode(on){
    voiceMode = !!on;
    if (voiceMode) hideEmojiPopover(true);
    refreshSendBtn();
    // 切回文字模式时不主动聚焦输入框：桌面/移动端都会因此直接弹出输入法
  }
  /** 按住说话：按下开始，松开发送，上滑超过 50px 取消。 */
  function bindVoiceButton(){
    var btn = $('voiceHoldBtn');
    if (!btn || btn.__voiceHooked) return;
    btn.__voiceHooked = true;
    var active = false, startY = 0, pid = null;
    function onDown(e){
      if (e.button !== undefined && e.button > 0) return;
      e.preventDefault();
      if (voiceState){
        // 上次没有正常收尾（指针在按钮外抬起等），先清掉再重新开始
        stopVoiceRecord(true);
      }
      // 把焦点收到按钮本身（而不是 blur 到页面外）：输入框失焦后输入法会正常收起，
      // 同时 WebView 仍持有焦点，IME insets 能同步归零，输入框不会卡在被顶起的位置。
      try {
        if (btn.focus) btn.focus({ preventScroll: true });
      } catch (err) {}
      active = true;
      startY = e.clientY;
      pid = e.pointerId;
      try { if (btn.setPointerCapture && pid !== null) btn.setPointerCapture(pid); } catch (err) {}
      btn.classList.add('recording');
      startVoiceRecord();
    }
    function onMove(e){
      if (!active || !voiceState) return;
      var cancel = (e.clientY - startY) < -50;
      voiceState.cancelled = cancel;
      var hud = $('voiceHud');
      if (hud) hud.classList.toggle('cancel', cancel);
      var hint = $('vhHint');
      if (hint) hint.textContent = cancel ? '松开手指，取消发送' : '松开发送 · 上滑取消';
    }
    function onUp(){
      if (!active) return;
      active = false;
      try { if (pid !== null) btn.releasePointerCapture(pid); } catch (err) {}
      var st = voiceState;
      stopVoiceRecord(!!(st && st.cancelled));
    }
    btn.addEventListener('pointerdown', onDown);
    btn.addEventListener('pointermove', onMove);
    btn.addEventListener('pointerup', onUp);
    btn.addEventListener('pointercancel', onUp);
    btn.addEventListener('contextmenu', function(e){ e.preventDefault(); });
    btn.addEventListener('dragstart', function(e){ e.preventDefault(); });
    // 兜底：指针在按钮外抬起（未捕获或捕获失败）时也要收尾，避免 HUD 卡在 0:00
    document.addEventListener('pointerup', function(e){
      if (active) onUp(e);
    }, true);
  }

  var uploading = false;
  function randomHex(n){
    var chars = '0123456789abcdef', out = '';
    if (window.crypto && crypto.getRandomValues){
      var arr = new Uint8Array(n); crypto.getRandomValues(arr);
      for (var i = 0; i < n; i++) out += chars[arr[i] % 16];
    } else {
      for (var j = 0; j < n; j++) out += chars[Math.floor(Math.random() * 16)];
    }
    return out;
  }

  function sendFile(file){
    if (!file) return;
    if (!currentPeer){ toast('请先选择联系人', true); return; }
    if (isGroupConv(currentPeer)){ toast('群文件暂未支持', true); return; }
    var c = contacts.filter(function(x){ return x.node_id===currentPeer; })[0];
    if (!c || c.has_identity===false){ toast('尚未获取对方身份，无法发送', true); return; }
    if (!file.size){ toast('不能发送空文件', true); return; }
    if (file.size > MAX_SEND_FILE){ toast('文件过大（上限 50 MiB）', true); return; }
    if (uploading){ toast('请等待当前文件发送完成', true); return; }
    uploading = true;
    var btn = $('fileBtn'); btn.disabled = true;
    var statusEl = $('fileStatus'); statusEl.style.display = 'block';
    var uploadId = randomHex(32);
    var total = Math.ceil(file.size / UPLOAD_CHUNK);
    var peerAtStart = currentPeer;
    function setStatus(t, pct){
      $('fileStatusText').textContent = t;
      $('fileStatusBar').style.width =
        (typeof pct === 'number' ? Math.max(0, Math.min(100, pct)) : 0) + '%';
    }
    function finish(){
      uploading = false; btn.disabled = false; statusEl.style.display = 'none';
      refreshContacts();
    }
    function fail(msg){
      finish(); toast(msg, true);
    }
    function uploadNext(index){
      if (index >= total){ sendNow(); return; }
      var start = index * UPLOAD_CHUNK;
      var blob = file.slice(start, Math.min(file.size, start + UPLOAD_CHUNK));
      var reader = new FileReader();
      reader.onload = function(){
        var b64 = String(reader.result).split(',')[1] || '';
        apiPost('/api/files/upload', {
          upload_id: uploadId, name: file.name, index: index,
          total: total, size: file.size, data: b64
        }).then(function(r){
          if (!r.ok){ fail(r.error || '上传失败'); return; }
          setStatus('正在上传 '+file.name+'：'+Math.round((index+1)*100/total)+'%',
            (index+1)*100/total);
          uploadNext(index + 1);
        });
      };
      reader.onerror = function(){ fail('读取文件失败'); };
      reader.readAsDataURL(blob);
    }
    function sendNow(){
      setStatus('正在发送 '+file.name+'…', 100);
      apiPost('/api/files/send', {peer: peerAtStart, upload_id: uploadId}).then(function(r){
        finish();
        if (!r.ok){ toast(r.error || '发送失败', true); return; }
        var d = r.data || {};
        if (currentPeer !== peerAtStart){ toast('文件已发送到原会话'); return; }
        var now = Date.now();
        var f = {
          file_id: d.file_id, name: d.name, size: d.size,
          status: 'sending', chunks_done: 0, chunks_total: d.chunks_total,
          preview: !!d.preview
        };
        if (!findChatMessage(d.msg_id)){
          chatMessages.push({
            msg_id: d.msg_id, direction: 'out', ts_ms: now,
            body: isVoiceName(d.name)
              ? ('[语音] ' + fmtVoiceSec(voiceSecs({name: d.name})))
              : ('[文件] ' + (d.name || '')), content_type: 'text/plain',
            status: 'pending', file: f
          });
        }
        if (document.getElementById('msg-'+peerAtStart+'-'+d.msg_id)) return;
        var box = $('messages');
        var prev = chatMessages.length > 1 ? chatMessages[chatMessages.length-2] : null;
        if (!prev || fmtDate(prev.ts_ms) !== fmtDate(now)){
          var day = document.createElement('div');
          day.className = 'day'; day.textContent = fmtDate(now);
          box.appendChild(day);
        }
        var row = document.createElement('div'); row.className = 'row out';
        row.id = 'msg-'+peerAtStart+'-'+d.msg_id; row.dataset.ts = String(now);
        row.dataset.msgId = d.msg_id;
        row.dataset.peerId = peerAtStart;
        row.innerHTML = fileRowHtml(f, 'out', peerAtStart, now, {direction:'out', status:'pending'});
        box.appendChild(row); smoothScrollToBottom(box);
        refreshContacts();
      });
    }
    setStatus('准备上传 '+file.name+'…', 0);
    uploadNext(0);
  }

  function addPeer(){
    var ep = $('addPeerInput').value.trim(); if (!ep) return;
    var btn = $('addPeerBtn'); btn.disabled = true;
    apiPost('/api/peers', {endpoint: ep}).then(function(r){
      btn.disabled = false;
      if (r.ok){ $('addPeerInput').value=''; /* “已连接”气泡已按需求隐藏 */ refreshAll(); }
      else toast(r.error||'连接失败', true);
    });
  }

  function deleteContact(nodeId){
    if (!nodeId) return;
    uiConfirm('删除联系人并清空与该联系人的全部聊天记录？此操作不可恢复。', {
      title: '删除联系人', okText: '删除'
    }).then(function(ok){
      if (!ok) return;
      apiPost('/api/contacts/'+encodeURIComponent(nodeId)+'/delete', {}).then(function(r){
        if (!r.ok){ toast(r.error||'删除失败', true); return; }
        toast('联系人已删除');
        if (currentPeer === nodeId){ resetChatView(nodeId); }
        else { delete unread[nodeId]; refreshTitle(); }
        closeDrawer();
        refreshAll();
      });
    });
  }

  function deletePeer(nodeId){
    if (!nodeId) return;
    uiConfirm('从节点列表删除该节点？如当前已连接将断开。', {
      title: '删除节点', okText: '删除'
    }).then(function(ok){
      if (!ok) return;
      apiPost('/api/peers/'+encodeURIComponent(nodeId)+'/delete', {}).then(function(r){
        if (!r.ok){ toast(r.error||'删除失败', true); return; }
        toast('节点已删除');
        refreshAll();
      });
    });
  }

  // 消息右键菜单与删除
  var msgMenuRow = null;
  var msgMenuSelection = '';
  var msgMenuEmojiB64 = '';
  function emojiSrcToB64(src){
    var s = String(src || '');
    var i = s.indexOf(';base64,');
    if (s.slice(0, 5) !== 'data:' || i < 0) return '';
    return s.slice(i + 8);
  }
  function hideMsgMenu(){
    $('msgMenu').classList.remove('open');
    msgMenuRow = null;
    msgMenuSelection = '';
  }
  function rowSelectionText(row){
    var sel = window.getSelection ? window.getSelection() : null;
    if (!sel || sel.isCollapsed || !sel.rangeCount) return '';
    var text = String(sel.toString() || '');
    if (!text.trim()) return '';
    var anchor = sel.anchorNode, focus = sel.focusNode;
    if (!anchor || !focus || !row.contains(anchor) || !row.contains(focus)) return '';
    return text;
  }
  function showMsgMenu(x, y, row){
    var menu = $('msgMenu');
    msgMenuRow = row;
    msgMenuSelection = rowSelectionText(row);
    var msg = row.dataset.msgId ? findChatMessage(row.dataset.msgId) : null;
    var isFile = !!(msg && msg.file);
    var hasText = !!(msg && !msg.file && String(msg.body || ''));
    var copyFile = $('msgMenuCopyFile');
    $('msgMenuAddEmoji').style.display = msgMenuEmojiB64 ? '' : 'none';
    $('msgMenuCopyText').style.display = hasText ? '' : 'none';
    copyFile.style.display = isFile ? '' : 'none';
    $('msgMenuCopyName').style.display = isFile ? '' : 'none';
    $('msgMenuSep').style.display = (isFile || hasText) ? '' : 'none';
    if (isFile){
      copyFile.querySelector('span').textContent =
        isImageName(msg.file.name) ? '复制图片文件' : '复制文件';
    }
    menu.classList.add('open');
    menu.style.left = '0px'; menu.style.top = '0px';
    var rect = menu.getBoundingClientRect();
    var left = Math.max(8, Math.min(x, window.innerWidth - rect.width - 8));
    var top = Math.max(8, Math.min(y, window.innerHeight - rect.height - 8));
    menu.style.left = left + 'px';
    menu.style.top = top + 'px';
  }
  function removeMessageUi(peer, msgId, animate){
    if (!peer || !msgId) return;
    deletedMsgs[peer+':'+msgId] = 1;
    if (currentPeer === peer){
      chatMessages = chatMessages.filter(function(m){ return m.msg_id !== msgId; });
    }
    var row = document.getElementById('msg-'+peer+'-'+msgId);
    if (!row || row.dataset.removing === '1') return;
    row.dataset.removing = '1';
    var reduce = window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (!animate || reduce || !row.animate){ row.remove(); return; }
    // 记录可见消息位置，删除后用 FLIP 平滑补位（只做 transform，避免布局抖动）
    var box = $('messages');
    var boxRect = box.getBoundingClientRect();
    var before = [], after = [];
    var prev = row.previousElementSibling;
    while (prev){
      if (prev.classList && prev.classList.contains('row')){
        var pr = prev.getBoundingClientRect();
        if (pr.bottom > boxRect.top - 60) before.push({ el: prev, top: pr.top });
      }
      prev = prev.previousElementSibling;
    }
    var next = row.nextElementSibling;
    while (next){
      if (next.classList && next.classList.contains('row')){
        var nr = next.getBoundingClientRect();
        if (nr.top < boxRect.bottom + 80) after.push({ el: next, top: nr.top });
      }
      next = next.nextElementSibling;
    }
    var nearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 120;
    function flipRows(items){
      items.forEach(function(item){
        if (!item.el.isConnected) return;
        var nowTop = item.el.getBoundingClientRect().top;
        var dy = item.top - nowTop;
        if (!dy) return;
        item.el.style.willChange = 'transform';
        var move = item.el.animate(
          [
            { transform: 'translateY(' + dy + 'px)' },
            { transform: 'translateY(0)' }
          ],
          { duration: 210, easing: 'cubic-bezier(.2,.8,.2,1)' }
        );
        move.onfinish = function(){ item.el.style.willChange = ''; };
      });
    }
    row.style.pointerEvents = 'none';
    row.style.willChange = 'transform, opacity';
    document.dispatchEvent(new Event('foc-bg-pause'));
    var anim = row.animate(
      [
        { opacity: 1, transform: 'translateY(0) scale(1)' },
        { opacity: 0, transform: 'translateY(-8px) scale(.97)' }
      ],
      { duration: 150, easing: 'cubic-bezier(.2,.8,.2,1)', fill: 'forwards' }
    );
    anim.onfinish = function(){
      row.remove();
      if (nearBottom){
        // 接近底部时保持贴底：所有可见消息平滑下移补位
        box.scrollTop = Math.max(0, box.scrollHeight - box.clientHeight);
        flipRows(before.concat(after));
      } else {
        flipRows(after);
      }
    };
  }
  function deleteMessage(peer, msgId){
    if (!peer || !msgId) return;
    apiPost('/api/messages/delete', {peer: peer, msg_id: msgId}).then(function(r){
      if (!r.ok){ toast(r.error || '删除失败', true); return; }
      removeMessageUi(peer, msgId, true);
      toast('消息已删除');
      if (isGroupConv(peer)) refreshGroups(); else refreshContacts();
    });
  }

  var preemptPrompt = false;
  function showPreempted(){
    if (preemptPrompt) return;
    preemptPrompt = true;
    uiConfirm('账号已在其他设备登录，本机已断开。是否在此设备重新登录？',
      {title:'登录状态', okText:'重新登录'}).then(function(ok){
        preemptPrompt = false;
        if (!ok) return;
        apiPost('/api/session/relogin', {}).then(function(r){
          if (!r.ok){ toast(r.error||'重新登录失败', true); return; }
          setNetworkToggle(true);
          toast('正在本机重新登录');
          refreshAll();
        });
      });
  }

  function handleEvent(ev){
    if (!ev || !ev.kind) return;
    if (ev.kind === 'snapshot'){
      if (ev.status){ renderTop(ev.status); markSync('ok'); }
      if (ev.status && ev.status.preempted) showPreempted();
      return;
    }
    if (ev.kind === 'session_preempted'){ setNetworkToggle(false); refreshAll(); showPreempted(); return; }
    if (ev.kind === 'network_changed'){ setNetworkToggle(!!ev.online); refreshAll(); return; }
    if (ev.kind === 'contact_presence'){ refreshContacts(); return; }
    if (ev.kind === 'offline_restored'){
      if (currentPeer === ev.node_id){ openChat(currentPeer); }
      else { refreshContacts(); }
      return;
    }
    if (ev.kind === 'offline_sync_progress'){ setSyncProgress(ev.tasks); return; }
    if (ev.kind === 'offline_sync'){
      // 离线同步失败气泡已按需求隐藏（同步面板仍会刷新状态）
      // if (ev.phase === 'error' && ev.notify && ev.error){ toast('离线同步失败：' + ev.error, true); }
      if ($('offlineModal').classList.contains('open')){ loadOfflineStatus(); }
      if ($('syncStatusModal').classList.contains('open')){ loadSyncStatus(); }
      return;
    }
    if (ev.kind === 'offline_usage' || ev.kind === 'offline_settings'){
      if ($('offlineModal').classList.contains('open')){ loadOfflineStatus(); }
      if ($('syncStatusModal').classList.contains('open')){ loadSyncStatus(); }
      return;
    }
    if (ev.kind === 'contact_deleted'){
      if (currentPeer === ev.node_id){ resetChatView(ev.node_id); }
      else { delete unread[ev.node_id]; refreshTitle(); }
      refreshAll(); return;
    }
    if (ev.kind === 'message_deleted'){
      removeMessageUi(ev.node_id, ev.msg_id, true);
      if (isGroupConv(ev.node_id)) refreshGroups(); else refreshContacts();
      return;
    }
    if (ev.kind === 'message'){
      if (currentPeer === ev.node_id){
        appendMessage(ev);
        // 会话打开时收到的新消息立即清零未读
        if (typeof ev.unread === 'number' && ev.unread > 0) clearUnread(ev.node_id);
      }
      else if (ev.direction !== 'out') {
        unread[ev.node_id] = (typeof ev.unread === 'number')
          ? ev.unread
          : ((unread[ev.node_id]||0)+1);
        refreshTitle();
        // 新消息气泡已按需求隐藏（未读数与标题仍会更新）
        // if (!ev.muted && !notifyMuted) toast('新消息：'+(ev.alias||short(ev.node_id)));
      }
      // 列表预览就地更新，避免每条消息都全量拉 /api/contacts 或 /api/groups2
      if (ev.group_id){
        var g = null;
        for (var gi = 0; gi < groups.length; gi++){
          if (groups[gi].group_id === ev.group_id){ g = groups[gi]; break; }
        }
        if (g && typeof ev.text === 'string' && ev.text){
          g.last_message = emojiPreviewText(ev.text);
          g.last_message_ts = ev.ts_ms || g.last_message_ts || 0;
          scheduleRenderList();
        } else {
          refreshGroups();
        }
      } else {
        var c = null;
        for (var ci = 0; ci < contacts.length; ci++){
          if (contacts[ci].node_id === ev.node_id){ c = contacts[ci]; break; }
        }
        if (c){
          if (typeof ev.text === 'string' && ev.text) c.last_message = emojiPreviewText(ev.text);
          c.last_message_ts = ev.ts_ms || c.last_message_ts || 0;
          if (typeof ev.alias === 'string') c.alias = ev.alias;
          if (typeof ev.avatar === 'string') c.avatar = ev.avatar;
          if (typeof ev.muted === 'boolean') c.muted = ev.muted;
          scheduleRenderList();
        } else {
          refreshContacts();
        }
      }
      return;
    }
    if (ev.kind === 'group2_invite'){
      refreshGroups();
      uiConfirm(groupInviteText(ev),
        {title:'群聊邀请', okText:'加入'}).then(function(ok){
          if (!ok){
            apiPost('/api/groups2/'+encodeURIComponent(ev.group_id)+'/decline', {}).then(function(){
              refreshGroups();
            });
            return;
          }
          apiPost('/api/groups2/'+encodeURIComponent(ev.group_id)+'/join', {}).then(function(r){
            if (!r.ok) toast(r.error||'加入失败', true);
            else toast('已发送加入申请，等待群主确认');
            refreshGroups();
          });
        });
      return;
    }
    if (ev.kind === 'group2_updated'){ refreshGroups(); return; }
    if (ev.kind === 'group2_removed' || ev.kind === 'group2_dissolved'){
      if (currentPeer === 'g2_'+ev.group_id) resetChatView(currentPeer);
      refreshGroups(); return;
    }
    if (ev.kind === 'file_progress' || ev.kind === 'file'){
      updateFileCard(ev);
      if (ev.kind === 'file'){
        var fc = contacts.filter(function(x){ return x.node_id===ev.node_id; })[0];
        var silenced = notifyMuted || (fc && fc.muted);
        if (!silenced){
          if (ev.status === 'failed' && ev.direction === 'in') toast('文件接收失败：'+(ev.name||''), true);
          else if (ev.status === 'complete' && ev.direction === 'in') toast('文件已接收：'+(ev.name||''));
        }
        refreshContacts();
      }
      return;
    }
    if (ev.kind === 'ack' || ev.kind === 'send_failed'){
      if (ev.kind === 'ack' && ev.delivery){
        updateGroupDelivery(ev.msg_id, ev.delivery);
      }
      updateMsgStatus(ev.node_id, ev.msg_id, ev.kind==='ack'?'delivered':'failed');
      return;
    }
    if (ev.kind === 'peer_online' || ev.kind === 'peer_offline' || ev.kind === 'new_contact'
        || ev.kind === 'peers_changed' || ev.kind === 'started' || ev.kind === 'stopped'
        || ev.kind === 'contact_updated' || ev.kind === 'avatar_changed'
        || ev.kind === 'notify_settings'){
      refreshAll(); return;
    }
    if (ev.kind === 'notice'){
      if (!ev.silent) toast(ev.message || '提示');
      return;
    }
    if (ev.kind === 'unsupported'){ toast('收到不支持的内容类型：'+(ev.content_type||''), true); return; }
    if (ev.kind === 'warning'){ toast(ev.message||'警告', true); return; }
  }

  document.addEventListener('click', function(e){
    if (!bridgeMode) return;
    var a = e.target && e.target.closest ? e.target.closest('a[href^="dchat-file://"]') : null;
    if (!a) return;
    e.preventDefault();
    if (window.dchatBridge && window.dchatBridge.downloadFile){
      window.dchatBridge.downloadFile(a.getAttribute('href'));
    }
  });

  function connectSSE(){
    if (bridgeMode){
      bridgeReady.then(function(){ markSync('ok'); refreshAll(); });
      return;
    }
    var es = new EventSource('/api/events?token='+encodeURIComponent(token));
    // 断线重连成功后立刻补一次全量同步，避免界面长期停留在旧数据
    es.onopen = function(){ markSync('ok'); refreshAll(); };
    es.onmessage = function(e){ try { handleEvent(JSON.parse(e.data)); } catch(err){} };
    es.onerror = function(){ markSync('warn'); };
  }

  function openDrawer(){
    if (!currentPeer) return;
    if (isGroupConv(currentPeer)){ openGroupModal(); return; }
    var c = contacts.filter(function(x){ return x.node_id===currentPeer; })[0] || {};
    $('dName').textContent = c.alias || short(currentPeer);
    $('dNodeId').textContent = currentPeer;
    $('dFp').textContent = c.fingerprint_formatted || '—';
    $('dVerified').textContent = c.verified ? '已核对' : '未核对';
    var muted = !!c.muted;
    var muteBtn = $('dMute');
    muteBtn.textContent = muted ? '已免打扰 · 点击恢复' : '正常通知 · 点击免打扰';
    muteBtn.classList.toggle('on', muted);
    $('dAlias').value = c.alias || '';
    $('drawer').classList.add('open'); $('mask').classList.add('open');
  }
  function closeDrawer(){ $('drawer').classList.remove('open'); $('mask').classList.remove('open'); }

  // 我的表情包
  var emojiHideTimer = 0, emojiCloseTimer = 0, emojiHoverTimer = 0;
  var emojiFetchPromise = null, emojiDataVersion = 0, emojiFetchSeq = 0;
  var emojiPopoverVersion = -1, emojiGridVersion = -1;
  var emojiPreloadCache = Object.create(null);
  function runWhenIdle(fn){
    if (window.requestIdleCallback){
      window.requestIdleCallback(fn, {timeout: 2000});
    } else {
      setTimeout(fn, 80);
    }
  }
  function cancelEmojiHover(){
    if (emojiHoverTimer){ clearTimeout(emojiHoverTimer); emojiHoverTimer = 0; }
  }
  function showEmojiPopover(){
    if (!currentPeer) return;
    cancelEmojiHover();
    if (emojiHideTimer){ clearTimeout(emojiHideTimer); emojiHideTimer = 0; }
    var pop = $('emojiPopover');
    if (emojiCloseTimer){ clearTimeout(emojiCloseTimer); emojiCloseTimer = 0; }
    pop.classList.remove('closing');
    pop.classList.add('open');
    loadEmojis(false);
    renderEmojiPopover();
  }
  function closeEmojiPopover(){
    var pop = $('emojiPopover');
    if (!pop.classList.contains('open') && !pop.classList.contains('closing')) return;
    pop.classList.remove('open');
    pop.classList.add('closing');
    if (emojiCloseTimer) clearTimeout(emojiCloseTimer);
    emojiCloseTimer = setTimeout(function(){
      emojiCloseTimer = 0;
      pop.classList.remove('closing');
    }, 200);
  }
  function hideEmojiPopover(immediate){
    if (emojiHideTimer){ clearTimeout(emojiHideTimer); emojiHideTimer = 0; }
    if (immediate){ closeEmojiPopover(); return; }
    emojiHideTimer = setTimeout(function(){
      emojiHideTimer = 0;
      closeEmojiPopover();
    }, 400);
  }
  function openEmojiModal(){
    if (!currentPeer){ toast('请先选择一个联系人', true); return; }
    hideEmojiPopover(true);
    prepareModal('emojiModal');
    $('emojiModal').classList.add('open');
    loadEmojis(false);
    renderEmojiGrid();
  }
  function closeEmojiModal(){ $('emojiModal').classList.remove('open'); }
  function renderVisibleEmojiViews(){
    var pop = $('emojiPopover');
    if (pop && pop.classList.contains('open')) renderEmojiPopover();
    var modal = $('emojiModal');
    if (modal && modal.classList.contains('open')) renderEmojiGrid();
  }
  function loadEmojis(force){
    if (emojisLoaded && !force){
      renderVisibleEmojiViews();
      return Promise.resolve();
    }
    if (emojiFetchPromise && !force) return emojiFetchPromise;
    var seq = ++emojiFetchSeq;
    emojiFetchPromise = apiGet('/api/emojis').then(function(r){
      if (seq !== emojiFetchSeq) return;
      emojiFetchPromise = null;
      if (!r.ok){ toast(r.error||'加载表情包失败', true); return; }
      emojis = r.data || [];
      emojisLoaded = true;
      emojiDataVersion++;
      emojiPopoverVersion = -1;
      emojiGridVersion = -1;
      emojiPreloadCache = Object.create(null);
      renderVisibleEmojiViews();
      preloadEmojiImages();
    }, function(){
      if (seq === emojiFetchSeq) emojiFetchPromise = null;
    });
    return emojiFetchPromise;
  }
  function preloadEmojis(){
    if (!emojisLoaded){ loadEmojis(false); return; }
    preloadEmojiImages();
  }
  function preloadEmojiImages(){
    var limit = (window.matchMedia && window.matchMedia('(max-width: 839px)').matches) ? 60 : 120;
    var queue = emojis.filter(function(item){
      return item && item.id && !emojiPreloadCache[item.id];
    }).slice(0, limit);
    function next(){
      if (!queue.length) return;
      queue.splice(0, 8).forEach(function(item){
        var img = new Image();
        img.decoding = 'async';
        emojiPreloadCache[item.id] = img;
        img.src = 'data:'+item.mime+';base64,'+item.data;
        if (img.decode) img.decode().catch(function(){});
      });
      runWhenIdle(next);
    }
    runWhenIdle(next);
  }
  var emojiOrderBusy = false, emojiOrderPending = false;
  function persistEmojiOrder(){
    if (emojiOrderBusy){ emojiOrderPending = true; return; }
    emojiOrderBusy = true;
    var ids = emojis.map(function(x){ return x.id; });
    apiPost('/api/emojis/reorder', {ids: ids}).then(function(r){
      emojiOrderBusy = false;
      if (!r.ok){
        emojiOrderPending = false;
        toast(r.error||'保存表情顺序失败', true);
        emojisLoaded = false;
        loadEmojis(true);
        return;
      }
      if (emojiOrderPending){ emojiOrderPending = false; persistEmojiOrder(); }
    });
  }
  function emojiIndexMap(){
    var map = {};
    for (var i = 0; i < emojis.length; i++) map[emojis[i].id] = i;
    return map;
  }
  function refreshEmojiMoveState(box){
    if (!box) return;
    var indexMap = emojiIndexMap();
    var cells = box.querySelectorAll('.emoji-cell[data-emoji-id]');
    for (var i = 0; i < cells.length; i++){
      var cell = cells[i];
      var idx = indexMap[cell.dataset.emojiId];
      var left = cell.querySelector('.emoji-move.left');
      var right = cell.querySelector('.emoji-move.right');
      if (left) left.disabled = idx === undefined || idx <= 0;
      if (right) right.disabled = idx === undefined || idx >= emojis.length - 1;
    }
  }
  function syncEmojiOrder(box){
    if (!box) return;
    var cells = {};
    var nodes = box.querySelectorAll('.emoji-cell[data-emoji-id]');
    for (var i = 0; i < nodes.length; i++){
      cells[nodes[i].dataset.emojiId] = nodes[i];
    }
    var moved = 0;
    emojis.forEach(function(item){
      var cell = cells[item.id];
      if (!cell) return;
      box.appendChild(cell);
      moved++;
    });
    if (moved && box.id === 'emojiGrid') refreshEmojiMoveState(box);
  }
  function moveEmoji(index, delta){
    var target = index + delta;
    if (index < 0 || target < 0 || target >= emojis.length) return;
    var item = emojis.splice(index, 1)[0];
    emojis.splice(target, 0, item);
    syncEmojiOrder($('emojiGrid'));
    syncEmojiOrder($('emojiPopoverGrid'));
    persistEmojiOrder();
  }
  function emojiCell(item, allowDelete){
    var cell = document.createElement('div');
    cell.className = 'emoji-cell';
    cell.dataset.emojiId = item.id;
    cell.title = item.name || '表情';
    var img = document.createElement('img');
    img.alt = item.name || '表情';
    img.loading = 'lazy';
    img.decoding = 'async';
    img.src = 'data:'+item.mime+';base64,'+item.data;
    cell.appendChild(img);
    if (allowDelete){
      var del = document.createElement('button');
      del.type = 'button';
      del.className = 'emoji-del';
      del.textContent = '×';
      del.title = '删除表情';
      del.onclick = function(e){
        e.stopPropagation();
        uiConfirm('删除表情「'+(item.name||'')+'」？', {title:'删除表情', okText:'删除'}).then(function(ok){
          if (!ok) return;
          apiPost('/api/emojis/delete', {id:item.id}).then(function(r){
            if (!r.ok){ toast(r.error||'删除失败', true); return; }
            emojis = emojis.filter(function(x){ return x.id !== item.id; });
            delete emojiPreloadCache[item.id];
            removeEmojiCells(item.id);
            if (emojis.length === 1){ emojiGridVersion = -1; renderEmojiGrid(true); }
            renderEmojiEmptyStates();
            refreshEmojiMoveState($('emojiGrid'));
          });
        });
      };
      cell.appendChild(del);
      if (emojis.length > 1){
        var left = document.createElement('button');
        left.type = 'button';
        left.className = 'emoji-move left';
        left.title = '前移';
        left.setAttribute('aria-label', '前移');
        left.innerHTML = '<svg viewBox="0 0 12 12" aria-hidden="true"><path d="M7.5 2.5L4 6l3.5 3.5"></path></svg>';
        left.onclick = function(e){ e.stopPropagation(); moveEmoji(currentEmojiIndex(item.id), -1); };
        cell.appendChild(left);
        var right = document.createElement('button');
        right.type = 'button';
        right.className = 'emoji-move right';
        right.title = '后移';
        right.setAttribute('aria-label', '后移');
        right.innerHTML = '<svg viewBox="0 0 12 12" aria-hidden="true"><path d="M4.5 2.5L8 6l-3.5 3.5"></path></svg>';
        right.onclick = function(e){ e.stopPropagation(); moveEmoji(currentEmojiIndex(item.id), 1); };
        cell.appendChild(right);
      }
    }
    cell.onclick = function(){ sendEmoji(item, allowDelete); };
    return cell;
  }
  function currentEmojiIndex(emojiId){
    for (var i = 0; i < emojis.length; i++){
      if (emojis[i].id === emojiId) return i;
    }
    return -1;
  }
  function removeEmojiCells(emojiId){
    var boxes = [$('emojiGrid'), $('emojiPopoverGrid')];
    boxes.forEach(function(box){
      if (!box) return;
      var cell = box.querySelector('.emoji-cell[data-emoji-id="'+emojiId+'"]');
      if (cell) cell.remove();
    });
  }
  function renderEmojiEmptyStates(){
    var grid = $('emojiGrid');
    if (grid && emojiGridVersion === emojiDataVersion &&
        !emojis.length && !grid.querySelector('.emoji-cell')){
      grid.innerHTML = '<div class="emoji-empty">还没有表情，点击下方按钮添加</div>';
    }
    var pop = $('emojiPopoverGrid');
    if (pop && emojiPopoverVersion === emojiDataVersion &&
        !emojis.length && !pop.querySelector('.emoji-cell')){
      pop.innerHTML = '<div class="emoji-empty">还没有表情，点“管理”添加</div>';
    }
  }
  function prependEmojiCell(item){
    var grid = $('emojiGrid');
    if (grid && emojiGridVersion === emojiDataVersion){
      if (emojis.length === 2){
        // 1→2 需要让旧表情也出现排序按钮：只有两个节点，重建很便宜
        emojiGridVersion = -1;
        renderEmojiGrid(true);
      } else {
        var empty = grid.querySelector('.emoji-empty');
        if (empty) empty.remove();
        grid.insertBefore(emojiCell(item, true), grid.firstChild);
        refreshEmojiMoveState(grid);
      }
    }
    var pop = $('emojiPopoverGrid');
    if (pop && emojiPopoverVersion === emojiDataVersion){
      var empty2 = pop.querySelector('.emoji-empty');
      if (empty2) empty2.remove();
      pop.insertBefore(emojiCell(item, false), pop.firstChild);
    }
  }
  function renderEmojiGrid(keepScroll){
    var box = $('emojiGrid');
    if (!box) return;
    if (emojiGridVersion === emojiDataVersion && box.querySelector('.emoji-cell')){
      if (!keepScroll) refreshEmojiMoveState(box);
      return;
    }
    var top = keepScroll ? box.scrollTop : 0;
    box.innerHTML = '';
    if (!emojis.length){
      var empty = document.createElement('div');
      empty.className = 'emoji-empty';
      empty.textContent = emojisLoaded ? '还没有表情，点击下方按钮添加' : '加载中…';
      box.appendChild(empty);
      box.scrollTop = top;
      emojiGridVersion = emojiDataVersion;
      return;
    }
    var frag = document.createDocumentFragment();
    emojis.forEach(function(item){ frag.appendChild(emojiCell(item, true)); });
    box.appendChild(frag);
    refreshEmojiMoveState(box);
    emojiGridVersion = emojiDataVersion;
    box.scrollTop = top;
  }
  function renderEmojiPopover(){
    var box = $('emojiPopoverGrid');
    if (!box) return;
    if (emojiPopoverVersion === emojiDataVersion &&
        (box.querySelector('.emoji-cell') || box.querySelector('.emoji-empty'))) return;
    box.innerHTML = '';
    if (!emojis.length){
      var empty = document.createElement('div');
      empty.className = 'emoji-empty';
      empty.textContent = emojisLoaded ? '还没有表情，点“管理”添加' : '加载中…';
      box.appendChild(empty);
      emojiPopoverVersion = emojiDataVersion;
      return;
    }
    var frag = document.createDocumentFragment();
    emojis.forEach(function(item){ frag.appendChild(emojiCell(item, false)); });
    box.appendChild(frag);
    emojiPopoverVersion = emojiDataVersion;
  }
  function sendEmoji(item, fromModal){
    if (!currentPeer){ toast('请先选择一个联系人', true); return; }
    if (!item || !item.data) return;
    var tag = '[emoji='+item.data+']';
    if (isGroupConv(currentPeer)){
      sendGroupMessage(tag);
    } else if (!sendDirectMessage(tag)){
      return;
    }
    hideEmojiPopover(true);
    if (fromModal) closeEmojiModal();
    var input = $('input');
    if (input) input.focus();
  }
  function addEmojiFiles(files){
    var list = Array.prototype.slice.call(files || []);
    if (!list.length) return;
    var remaining = EMOJI_LIBRARY_MAX - emojis.length;
    if (remaining <= 0){
      toast('表情包库已满（最多 '+EMOJI_LIBRARY_MAX+' 个）', true);
      return;
    }
    var skipped = 0;
    if (list.length > remaining){
      skipped = list.length - remaining;
      list = list.slice(0, remaining);
    }
    var index = 0, errors = [], added = 0;
    if (skipped) errors.push('超出上限，已跳过 '+skipped+' 个（最多 '+EMOJI_LIBRARY_MAX+' 个）');
    function next(){
      if (index >= list.length){
        if (!emojisLoaded && !emojiFetchPromise) loadEmojis(true);
        if (errors.length) toast(errors[0], true);
        else if (added) toast('已添加 '+added+' 个表情');
        return;
      }
      var file = list[index++];
      if (file.size <= 0){ errors.push(file.name+'：空文件'); return next(); }
      // 超过项目限制（32 KiB）时自动压缩为符合大小要求的文件；未超限的原样保留
      compressImageToLimit(file, EMOJI_MAX_BYTES, 80, false, false, function(err, out){
        if (err){ errors.push(file.name+'：'+err); return next(); }
        apiPost('/api/emojis', {
          name: file.name.replace(/\.[^.]+$/, ''),
          data: out.base64
        }).then(function(r){
          if (!r.ok){
            errors.push(file.name+'：'+(r.error||'添加失败'));
          } else {
            added++;
            if (r.data && r.data.id){
              emojis.unshift(r.data);
              prependEmojiCell(r.data);
            } else {
              emojisLoaded = false;
            }
          }
          next();
        }, function(){
          errors.push(file.name+'：添加失败');
          next();
        });
      });
    }
    next();
  }

  // 群聊成员管理
  function groupModalSignature(g){
    return JSON.stringify([
      g.name || '', g.owner_id || '', g.member_count || 0, !!g.is_owner,
      g.version || 0, g.status || '', !!g.muted,
      (g.members || []).map(function(m){
        return [m.node_id, m.alias || '', !!m.is_owner];
      })
    ]);
  }
  function openGroupModal(){
    if (!isGroupConv(currentPeer)) return;
    var g = groups.filter(function(x){ return x.node_id===currentPeer; })[0];
    if (!g){ closeGroupModal(); return; }
    groupModalId = g.group_id;
    var prevSelected = groupAddSelected;
    $('groupModalTitle').textContent = g.name || '群聊';
    $('groupModalMeta').textContent = g.member_count + ' 人 · v' + (g.version || 1) + ' · ' +
      (g.is_owner ? '我是群主' : '群主 ' + short(g.owner_id));
    var muteBtn = $('groupMuteBtn');
    muteBtn.textContent = g.muted ? '已免打扰 · 点击恢复' : '正常通知 · 点击免打扰';
    muteBtn.classList.toggle('on', !!g.muted);
    var box = $('groupMembers'); box.innerHTML = '';
    (g.members || []).forEach(function(m){
      var row = document.createElement('div'); row.className = 'gmember';
      row.innerHTML = '<div class="gname">'+escapeHtml(m.alias || short(m.node_id))+'</div>'+
        (m.is_owner ? '<span class="role">群主</span>' : '')+
        (g.is_owner && !m.is_owner
          ? '<button class="iconbtn" data-mid="'+escapeAttr(m.node_id)+'">移出</button>' : '');
      var btn = row.querySelector('[data-mid]');
      if (btn) btn.onclick = function(){ removeGroupMember(g.group_id, m.node_id); };
      box.appendChild(row);
    });
    groupInviteChoices = [];
    if (g.is_owner){
      var ids = {}; (g.members || []).forEach(function(m){ ids[m.node_id] = 1; });
      groupInviteChoices = contacts.filter(function(c){
        return !ids[c.node_id] && c.group2_capable === true;
      });
    }
    var chosen = null;
    if (prevSelected){
      chosen = groupInviteChoices.filter(function(c){ return c.node_id === prevSelected; })[0] || null;
    }
    if (!chosen && groupInviteChoices.length) chosen = groupInviteChoices[0];
    groupAddSelected = chosen ? chosen.node_id : null;
    var pickerText = $('groupAddPickerText');
    if (pickerText){
      pickerText.textContent = chosen
        ? (chosen.alias || short(chosen.node_id))
        : (groupInviteChoices.length ? '选择联系人' : '暂无可邀请的新版本联系人');
    }
    var picker = $('groupAddPicker');
    if (picker) picker.disabled = !groupInviteChoices.length;
    $('groupAddRow').style.display = g.is_owner ? 'flex' : 'none';
    $('groupAddBtn').disabled = !groupAddSelected;
    $('groupAddBtnText').textContent = '邀请成员';
    var leaveBtn = $('groupLeaveBtn');
    leaveBtn.textContent = g.is_owner ? '解散群聊' : '退出群聊';
    leaveBtn.onclick = function(){ leaveGroup(g.group_id, g.is_owner); };
    prepareModal('groupModal');
    $('groupModal').classList.add('open');
    modalSig = groupModalSignature(g);
  }
  function closeGroupModal(){ groupModalId = null; modalSig = ''; $('groupModal').classList.remove('open'); closeGroupPicker(); }
  function openGroupPicker(){
    if (!groupInviteChoices.length){ toast('暂无可邀请的新版本联系人', true); return; }
    var list = $('groupPickerList'); list.innerHTML = '';
    groupInviteChoices.forEach(function(c){
      var row = document.createElement('button');
      row.type = 'button';
      row.className = 'group-picker-item' + (c.node_id === groupAddSelected ? ' selected' : '');
      var av = document.createElement('div'); av.className = 'avatar';
      setAvatarBox(av, c.avatar || '',
        (c.alias ? c.alias[0] : (c.node_id[0] || '?')).toUpperCase());
      var info = document.createElement('div'); info.className = 'group-picker-info';
      var nm = document.createElement('div'); nm.className = 'name';
      nm.textContent = c.alias || short(c.node_id);
      var sub = document.createElement('div'); sub.className = 'sub';
      sub.textContent = short(c.node_id);
      info.appendChild(nm); info.appendChild(sub);
      var check = document.createElement('span'); check.className = 'group-picker-check';
      check.textContent = '✓';
      row.appendChild(av); row.appendChild(info); row.appendChild(check);
      row.onclick = function(){
        groupAddSelected = c.node_id;
        $('groupAddPickerText').textContent = c.alias || short(c.node_id);
        $('groupAddBtn').disabled = false;
        closeGroupPicker();
      };
      list.appendChild(row);
    });
    prepareModal('groupPickerModal');
    $('groupPickerModal').classList.add('open');
  }
  function closeGroupPicker(){ $('groupPickerModal').classList.remove('open'); }
  function addGroupMember(){
    var g = groups.filter(function(x){ return x.group_id===groupModalId; })[0];
    if (!g) return;
    var mid = groupAddSelected;
    if (!mid){ toast('请先选择联系人', true); return; }
    var btn = $('groupAddBtn');
    btn.disabled = true;
    $('groupAddBtnText').textContent = '发送中…';
    apiPost('/api/groups2/'+encodeURIComponent(g.group_id)+'/invite', {member:mid}).then(function(r){
      btn.disabled = false;
      $('groupAddBtnText').textContent = '邀请成员';
      if (!r.ok){ toast(r.error||'邀请失败', true); refreshGroups().then(openGroupModal); return; }
      toast('邀请已发送，等待对方同意');
      refreshGroups().then(openGroupModal);
    }, function(){
      btn.disabled = false;
      $('groupAddBtnText').textContent = '邀请成员';
      toast('邀请失败', true);
      refreshGroups().then(openGroupModal);
    });
  }
  function removeGroupMember(groupId, memberId){
    uiConfirm('确定把该成员移出群聊？', {title:'移出成员', okText:'移出'}).then(function(ok){
      if (!ok) return;
      apiPost('/api/groups2/'+encodeURIComponent(groupId)+'/remove', {member:memberId}).then(function(r){
        if (!r.ok){ toast(r.error||'操作失败', true); return; }
        toast('已移出成员');
        refreshGroups().then(openGroupModal);
      });
    });
  }
  function leaveGroup(groupId, isOwner){
    uiConfirm(isOwner ? '解散群聊后所有成员都会被移出，且本地群记录会被删除。'
                      : '确定退出这个群聊？',
      {title: isOwner ? '解散群聊' : '退出群聊', okText: isOwner ? '解散' : '退出'}).then(function(ok){
      if (!ok) return;
      apiPost('/api/groups2/'+encodeURIComponent(groupId)+'/leave', {}).then(function(r){
        if (!r.ok){ toast(r.error||'操作失败', true); return; }
        closeGroupModal();
        if (currentPeer === 'g2_'+groupId) resetChatView(currentPeer);
        refreshGroups();
      });
    });
  }
  function createGroup(){
    uiPrompt('输入群名称', '', {title:'创建群聊', placeholder:'例如：项目讨论'}).then(function(name){
      name = (name || '').trim();
      if (!name) return;
      apiPost('/api/groups2', {name:name}).then(function(r){
        if (!r.ok){ toast(r.error||'创建失败', true); return; }
        toast('群聊已创建，请邀请成员');
        tab = 'contacts';
        $('tabContacts').classList.add('active');
        $('tabPeers').classList.remove('active');
        $('addContactBox').style.display = '';
        $('addPeerBox').style.display = 'none';
        refreshGroups().then(function(){
          if (r.data && r.data.node_id){
            openChat(r.data.node_id);
            openGroupModal();
          }
        });
      });
    });
  }
  function groupInviteText(ev){
    var owner = ev.owner_alias || '对方';
    var fp = (ev.owner_fingerprint || '').match(/.{1,4}/g);
    var mc = Number(ev.member_count || 0);
    var lines = [owner + ' 邀请你加入群聊「' + (ev.name || '') + '」'];
    lines.push('群主：' + owner + (fp ? '（指纹 ' + fp.join('-') + '）' : ''));
    if (mc > 0) lines.push('当前成员：' + mc + ' 人');
    lines.push('是否加入？');
    return lines.join('\n');
  }
  function promptGroupInvite(g){
    if (g.status === 'joining'){ toast('已提交加入申请，等待群主确认'); return; }
    uiConfirm(groupInviteText(g),
      {title:'群聊邀请', okText:'加入'}).then(function(ok){
      if (!ok){
        apiPost('/api/groups2/'+encodeURIComponent(g.group_id)+'/decline', {}).then(function(){
          refreshGroups();
        });
        return;
      }
      apiPost('/api/groups2/'+encodeURIComponent(g.group_id)+'/join', {}).then(function(r){
        if (!r.ok){ toast(r.error||'加入失败', true); return; }
        toast('已发送加入申请，等待群主确认');
        refreshGroups();
      });
    });
  }

  // 添加联系人弹窗（仅支持粘贴身份卡）
  function openAddModal(){
    $('mIdentity').value=''; $('mNodeIdKey').value=''; $('mAliasKey').value='';
    $('mErrKey').textContent='';
    prepareModal('addModal');
    $('addModal').classList.add('open');
  }
  function closeAddModal(){ $('addModal').classList.remove('open'); }
  function submitAddByKey(){
    var idy = $('mIdentity').value.trim(); var nid = $('mNodeIdKey').value.trim(); var al = $('mAliasKey').value.trim();
    if (!idy){ $('mErrKey').textContent='请粘贴身份卡'; return; }
    $('mErrKey').textContent=''; var btn = $('mSubmitKey'); btn.disabled = true;
    apiPost('/api/contacts/by-key', {identity: idy, node_id: nid, alias: al}).then(function(r){
      btn.disabled = false;
      if (r.ok){ toast('已添加联系人（离线，可立即发消息）'); refreshContacts(); closeAddModal(); }
      else { $('mErrKey').textContent = r.error||'添加失败'; }
    });
  }
  function openCard(){
    if (!statusSnap){ toast('状态未加载', true); return; }
    $('cardNodeId').textContent = statusSnap.node_id;
    $('cardFp').textContent = statusSnap.fingerprint_formatted;
    setAvatarBox($('cardAvatar'), statusSnap.avatar || '', 'ID');
    $('avatarPickLabel').textContent = statusSnap.avatar ? '更换头像' : '设置头像';
    $('cardClearAvatar').style.display = statusSnap.avatar ? '' : 'none';
    // 内容不展示，仅把紧凑原文写入隐藏载体，供二维码生成/复制取用
    $('cardText').textContent = myCard;
    $('cardText').setAttribute('data-raw', myCard);
    prepareModal('cardModal');
    $('cardModal').classList.add('open');
  }
  function closeCard(){ $('cardModal').classList.remove('open'); }
  // 离线数据与在线状态
  function closeOfflineModal(){ $('offlineModal').classList.remove('open'); }
  function openOfflineModal(){
    prepareModal('offlineModal');
    $('offlineModal').classList.add('open');
    loadOfflineStatus();
  }
  function loadOfflineStatus(){
    apiGet('/api/offline').then(function(r){
      if (!r || !r.ok) return;
      var d = r.data || {}, s = d.settings || {}, u = d.usage || {};
      $('offLimit').value = s.limit_mb || 200;
      $('offRetention').value = s.retention_hours || 24;
      $('offInterval').value = s.interval_hours || 6;
      $('offRound').value = s.round_max_mb || 32;
      $('offUsage').textContent = '当前占用 ' + fmtSize(u.bytes || 0) + ' · ' +
        (u.packets || 0) + ' 个数据包';
    });
  }
  function closeSyncStatusModal(){ $('syncStatusModal').classList.remove('open'); }
  function openSyncStatusModal(){
    prepareModal('syncStatusModal');
    $('syncStatusModal').classList.add('open');
    loadSyncStatus();
  }
  function syncStatusRowHtml(c){
    var name = c.alias || short(c.node_id);
    var state = c.phase === 'error'
      ? ('失败：' + (c.last_error || '未知错误'))
      : (c.phase || '空闲');
    var lastOk = c.last_ok_ms
      ? new Date(c.last_ok_ms).toLocaleString('zh-CN', {hour12:false})
      : '从未';
    var meta = [
      c.capable ? '支持同步' : '旧客户端不支持',
      state,
      '归档 ' + (c.packets || 0) + ' 包',
      '上次成功 ' + lastOk,
      '收 ' + fmtSize(c.bytes_in || 0) + ' / 发 ' + fmtSize(c.bytes_out || 0)
    ];
    if (c.last_error && c.phase !== 'error') meta.push('错误：' + c.last_error);
    return '<div class="sync-row" data-peer="'+escapeAttr(c.node_id)+'">'+
      '<div class="sync-main">'+
        '<div class="sync-name">'+escapeHtml(name)+'</div>'+
        '<div class="sync-meta">'+escapeHtml(meta.join(' · '))+'</div>'+
      '</div>'+
      '<div class="sync-actions">'+
        '<button type="button" class="sync-now"'+(c.capable ? '' : ' disabled')+'>立即同步</button>'+
        '<button type="button" class="sync-clear">清空</button>'+
      '</div>'+
    '</div>';
  }
  function loadSyncStatus(){
    apiGet('/api/offline').then(function(r){
      if (!r || !r.ok) return;
      var d = r.data || {}, u = d.usage || {}, s = d.settings || {};
      $('syncStatusUsage').textContent = '归档占用 ' + fmtSize(u.bytes || 0) +
        ' · ' + (u.packets || 0) + ' 个数据包 · 保留 ' +
        (s.retention_hours || 24) + ' 小时';
      var rows = (d.contacts || []).map(syncStatusRowHtml);
      $('syncStatusList').innerHTML = rows.length ? rows.join('')
        : '<div class="hint">暂无联系人</div>';
    });
  }
  function syncStatusAction(e){
    var btn = e.target && e.target.closest ? e.target.closest('button') : null;
    var row = btn && btn.closest('.sync-row');
    if (!btn || !row) return;
    var peer = row.getAttribute('data-peer') || '';
    if (!peer) return;
    if (btn.classList.contains('sync-now')){
      btn.disabled = true;
      apiPost('/api/offline/sync', {peer: peer}).then(function(r){
        btn.disabled = false;
        if (!r || !r.ok){ toast((r && r.error) || '同步启动失败', true); return; }
        toast('已启动与该联系人的同步');
        loadSyncStatus();
      });
      return;
    }
    if (btn.classList.contains('sync-clear')){
      uiConfirm('清空与该联系人的离线数据归档？同步墓碑不受影响。',
        {title:'清空离线归档', okText:'清空'}).then(function(ok){
        if (!ok) return;
        apiPost('/api/offline/purge', {peer: peer}).then(function(r){
          if (!r || !r.ok){ toast((r && r.error) || '清空失败', true); return; }
          toast('已清空该联系人的离线归档');
          loadSyncStatus();
        });
      });
    }
  }
  function saveOfflineSettings(){
    apiPost('/api/offline/settings', {
      limit_mb: Number($('offLimit').value || 0),
      retention_hours: Number($('offRetention').value || 0),
      interval_hours: Number($('offInterval').value || 0),
      round_max_mb: Number($('offRound').value || 0)
    }).then(function(r){
      if (!r || !r.ok){ toast((r && r.error) || '保存失败', true); return; }
      toast('离线数据设置已保存');
      loadOfflineStatus();
      refreshContacts();
    });
  }
  // 修改身份密码
  function openPwdModal(){
    $('pwdOld').value = ''; $('pwdNew').value = ''; $('pwdNew2').value = '';
    $('pwdErr').textContent = '';
    prepareModal('pwdModal');
    $('pwdModal').classList.add('open');
    setTimeout(function(){ $('pwdOld').focus(); }, 30);
  }
  function closePwdModal(){ $('pwdModal').classList.remove('open'); }
  function submitPwdChange(){
    var oldPwd = $('pwdOld').value, newPwd = $('pwdNew').value, new2 = $('pwdNew2').value;
    var err = $('pwdErr');
    if (!oldPwd){ err.textContent = '请输入当前密码'; return; }
    if (newPwd.length < 8){ err.textContent = '新密码至少需要 8 个字符'; return; }
    if (newPwd !== new2){ err.textContent = '两次输入的新密码不一致'; return; }
    if (newPwd === oldPwd){ err.textContent = '新密码不能与当前密码相同'; return; }
    err.textContent = '';
    var btn = $('pwdSubmit'); btn.disabled = true;
    apiPost('/api/identity/password', {old_password: oldPwd, new_password: newPwd}).then(function(r){
      btn.disabled = false;
      if (!r.ok){ err.textContent = r.error || '修改失败'; return; }
      closePwdModal(); toast('身份密码已修改');
    });
  }
  // 图片大图预览
  function openImageViewer(src, dl, name){
    var img = $('imgViewerImg');
    img.decoding = 'async';
    img.src = src;
    $('imgViewerName').textContent = name || '图片';
    var link = $('imgViewerDl');
    link.href = dl;
    if (name) link.setAttribute('download', name); else link.removeAttribute('download');
    $('imgViewer').classList.add('open');
  }
  function closeImageViewer(){
    $('imgViewer').classList.remove('open');
    $('imgViewerImg').removeAttribute('src');
  }
  function copyText(text, okMsg){
    // 桌面窗口内嵌 QtWebEngine：navigator.clipboard 可能一直 pending，
    // 优先通过 QWebChannel 交给 Qt 主线程写系统剪贴板
    if (window.dchatBridge && window.dchatBridge.copyText){
      try {
        window.dchatBridge.copyText(text);
        toast(okMsg);
        return;
      } catch(e) {}
    }
    function fallback(){
      if (window.dchatBridge && window.dchatBridge.copyText){
        try { window.dchatBridge.copyText(text); toast(okMsg); return; } catch(e) {}
      }
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed'; ta.style.top = '-1000px'; ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      var ok = false;
      try { ok = document.execCommand('copy'); } catch(e) { ok = false; }
      document.body.removeChild(ta);
      if (ok) toast(okMsg); else toast('复制失败，请手动选择文本', true);
    }
    if (navigator.clipboard && navigator.clipboard.writeText){
      var settled = false;
      var timer = setTimeout(function(){ if (!settled){ settled = true; fallback(); } }, 800);
      try {
        navigator.clipboard.writeText(text).then(
          function(){ if (!settled){ settled = true; clearTimeout(timer); toast(okMsg); } },
          function(){ if (!settled){ settled = true; clearTimeout(timer); fallback(); } }
        );
      } catch(e) {
        if (!settled){ settled = true; clearTimeout(timer); fallback(); }
      }
    } else { fallback(); }
  }
  function copyCard(){ copyText(myCard, '身份卡已复制'); }
  function copyNodeId(){
    if (!statusSnap){ toast('状态未加载', true); return; }
    copyText(statusSnap.node_id, '节点 ID 已复制');
  }
  function copyFingerprint(){
    if (!statusSnap){ toast('状态未加载', true); return; }
    copyText(statusSnap.fingerprint_formatted, '指纹已复制');
  }
  var AVATAR_MAX_BYTES = 8 * 1024;  // 与后端 MAX_AVATAR_BYTES 保持一致
  function pickAvatar(ev){
    var input = ev.target;
    var file = input.files && input.files[0];
    input.value = '';
    if (!file) return;
    if (file.type.indexOf('image/') !== 0){ toast('请选择图片文件', true); return; }
    if (file.size > 5 * 1024 * 1024){ toast('图片过大（最大 5MB）', true); return; }
    // 自动压缩为 80×80、不超过 8 KiB 的头像文件（符合项目限制）
    compressImageToLimit(file, AVATAR_MAX_BYTES, 80, true, true, function(err, out){
      if (err){ toast('头像压缩失败：'+err, true); return; }
      apiPost('/api/avatar', {avatar: out.dataUrl}).then(function(r){
        if (!r.ok){ toast(r.error || '头像设置失败', true); return; }
        toast('头像已更新');
        refreshStatus().then(function(){ openCard(); });
      });
    });
  }
  function clearAvatar(){
    apiPost('/api/avatar', {avatar: ''}).then(function(r){
      if (!r.ok){ toast(r.error || '清除头像失败', true); return; }
      toast('头像已清除');
      refreshStatus().then(function(){ openCard(); });
    });
  }

  // 事件绑定
  $('tabContacts').onclick = function(){ tab='contacts'; $('tabContacts').classList.add('active'); $('tabPeers').classList.remove('active'); $('addContactBox').style.display=''; $('addPeerBox').style.display='none'; renderList(); };
  $('tabPeers').onclick = function(){ tab='peers'; $('tabPeers').classList.add('active'); $('tabContacts').classList.remove('active'); $('addPeerBox').style.display=''; $('addContactBox').style.display='none'; renderList(); refreshPeers(); };
  $('addPeerBtn').onclick = addPeer;
  $('addPeerInput').addEventListener('keydown', function(e){ if (e.key==='Enter'){ e.preventDefault(); addPeer(); } });
  $('sendBtn').onclick = function(){
    if (voiceMode){ setVoiceMode(false); return; }
    var input = $('input');
    if (!input || !input.value.trim()){ setVoiceMode(true); return; }
    send();
  };
  $('input').addEventListener('input', refreshSendBtn);
  $('messages').addEventListener('scroll', function(){
    if (!currentPeer || chatLoadingOlder || !chatHasMore) return;
    if (this.scrollTop <= 80){
      loadOlderMessages(currentPeer, chatLoadSeq);
    }
  });
  // 用户主动滚轮时立刻停止自动滚底动画，避免两股滚动互相拉扯
  $('messages').addEventListener('wheel', function(){
    if (msgScrollAnim){ cancelAnimationFrame(msgScrollAnim); msgScrollAnim = 0; }
  }, {passive:true});
  $('fileBtn').onclick = function(){
    if (!currentPeer){ toast('请先选择联系人', true); return; }
    $('fileInput').click();
  };
  $('fileInput').onchange = function(){
    var f = this.files && this.files[0];
    this.value = '';
    if (f) sendFile(f);
  };
  bindVoiceButton();
  hookVoicePlayback();
  refreshSendBtn();
  function sendPastedPaths(paths){
    if (!currentPeer){ toast('请先选择联系人', true); return; }
    if (isGroupConv(currentPeer)){ toast('群文件暂未支持', true); return; }
    var peerAtStart = currentPeer;
    paths.forEach(function(p){
      apiPost('/api/files/paste', {peer: peerAtStart, path: p}).then(function(r){
        if (!r.ok){ toast(r.error || '发送文件失败', true); return; }
        toast('正在发送 ' + ((r.data && r.data.name) || '文件'));
      });
    });
  }
  $('input').addEventListener('paste', function(e){
    var cd = e.clipboardData;
    var files = cd && cd.files ? Array.prototype.slice.call(cd.files) : [];
    if (files.length){
      e.preventDefault();
      sendFile(files[0]);
      if (files.length > 1) toast('一次只粘贴一个文件，已发送第一个');
      return;
    }
    // 桌面端：网页剪贴板拿不到资源管理器复制的文件，交给 Qt 桥读取系统剪贴板
    var bridge = window.dchatBridge;
    if (!bridge || !bridge.pasteClipboardFiles) return;
    bridge.pasteClipboardFiles(function(raw){
      var paths = [];
      try { paths = JSON.parse(raw || '[]'); } catch(err) { paths = []; }
      if (paths.length) sendPastedPaths(paths);
    });
  });
  $('input').addEventListener('keydown', function(e){ if (e.key==='Enter' && !e.shiftKey){ e.preventDefault(); send(); } });
  $('input').addEventListener('input', function(){
    // 单行起步，Shift+Enter 换行时自动长高，最高 84px
    this.style.height = 'auto';
    this.style.height = Math.min(this.scrollHeight, 84) + 'px';
  });
  $('btnDetail').onclick = openDrawer;
  $('btnTheme').onclick = function(){
    var next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    serverTheme = next;
    applyTheme(next);
    apiPost('/api/theme', {theme: next}).then(function(r){
      if (!r || !r.ok) toast((r && r.error) || '保存主题失败', true);
    });
  };
  $('btnMuteAll').onclick = function(){
    var next = !notifyMuted;
    apiPost('/api/notifications/mute', {muted: next}).then(function(r){
      if (r.ok){
        notifyMuted = !!(r.data && r.data.muted);
        toast(notifyMuted ? '已静音所有消息通知' : '已恢复消息通知');
        refreshStatus(); renderList();
      } else toast(r.error||'操作失败', true);
    });
  };
  $('btnNetwork').onclick = function(){
    var btn = this;
    var next = !btn.classList.contains('on');
    if (next && preemptPrompt) uiDialogFinish(false);
    btn.disabled = true;
    setNetworkToggle(next);
    apiPost('/api/network', {online: next}).then(function(r){
      btn.disabled = false;
      if (!r.ok){
        setNetworkToggle(!next);
        toast(r.error || (next ? '联网失败' : '断网失败'), true);
        return;
      }
      toast(next ? '正在联网…' : '已断开联网');
      refreshAll();
    });
  };
  $('offOwnDataOnly').onclick = function(){
    var el = $('offOwnDataOnly');
    var enabled = !el.classList.contains('on');
    el.classList.toggle('on', enabled);
    el.setAttribute('aria-checked', enabled ? 'true' : 'false');
    apiPost('/api/settings/own-data', {enabled: enabled}).then(function(r){
      if (!r.ok){
        el.classList.toggle('on', !enabled);
        el.setAttribute('aria-checked', enabled ? 'false' : 'true');
        toast(r.error || '设置失败', true);
        return;
      }
      toast(enabled ? '已开启：不中继其他人的数据' : '已关闭：恢复中继其他人的数据');
      refreshStatus();
    });
  };
  $('dMute').onclick = function(){
    if (!currentPeer) return;
    var c = contacts.filter(function(x){ return x.node_id===currentPeer; })[0];
    var next = !(c && c.muted);
    apiPost('/api/contacts/'+encodeURIComponent(currentPeer)+'/mute', {muted: next}).then(function(r){
      if (r.ok){ toast(next ? '已开启消息免打扰' : '已关闭消息免打扰'); refreshAll().then(openDrawer); }
      else toast(r.error||'操作失败', true);
    });
  };
  $('drawerClose').onclick = closeDrawer; $('mask').onclick = closeDrawer;
  $('dAliasSave').onclick = function(){
    var v = $('dAlias').value.trim();
    apiPost('/api/contacts/'+encodeURIComponent(currentPeer)+'/alias', {alias: v}).then(function(r){
      if (r.ok){ toast('别名已保存'); refreshAll(); refreshChatHeader(); } else toast(r.error||'失败', true);
    });
  };
  $('dVerify').onclick = function(){
    var v = $('dFpInput').value.trim(); if (!v){ toast('请输入指纹', true); return; }
    apiPost('/api/contacts/'+encodeURIComponent(currentPeer)+'/verify', {fingerprint: v}).then(function(r){
      if (r.ok){ toast('指纹已核对'); refreshAll(); openDrawer(); } else toast(r.error||'核对失败', true);
    });
  };
  $('dDelete').onclick = function(){ if (currentPeer) deleteContact(currentPeer); };
  // 添加联系人弹窗
  $('addContactBtn').onclick = openAddModal;
  $('addGroupBtn').onclick = createGroup;
  $('groupModalClose').onclick = closeGroupModal;
  $('groupAddPicker').onclick = openGroupPicker;
  $('groupAddBtn').onclick = addGroupMember;
  $('groupPickerClose').onclick = closeGroupPicker;
  $('groupPickerModal').addEventListener('click', function(e){ if (e.target === this) closeGroupPicker(); });
  $('groupMuteBtn').onclick = function(){
    var g = groups.filter(function(x){ return x.group_id===groupModalId; })[0];
    if (!g) return;
    var next = !g.muted;
    apiPost('/api/groups2/'+encodeURIComponent(g.group_id)+'/mute', {muted: next}).then(function(r){
      if (!r.ok){ toast(r.error||'操作失败', true); return; }
      toast(next ? '已开启群消息免打扰' : '已关闭群消息免打扰');
      refreshGroups().then(openGroupModal);
    });
  };
  $('groupModal').addEventListener('click', function(e){ if (e.target === this) closeGroupModal(); });
  $('emojiBtn').onclick = showEmojiPopover;
  $('emojiBtn').addEventListener('mouseenter', function(){
    cancelEmojiHover();
    emojiHoverTimer = setTimeout(function(){
      emojiHoverTimer = 0;
      showEmojiPopover();
    }, 120);
  });
  $('emojiBtn').addEventListener('mouseleave', function(){
    cancelEmojiHover();
    hideEmojiPopover(false);
  });
  $('emojiPopover').addEventListener('mouseenter', function(){
    if (emojiHideTimer){ clearTimeout(emojiHideTimer); emojiHideTimer = 0; }
  });
  $('emojiPopover').addEventListener('mouseleave', function(){ hideEmojiPopover(false); });
  $('emojiManageBtn').onclick = function(e){ e.stopPropagation(); openEmojiModal(); };
  $('emojiModalClose').onclick = closeEmojiModal;
  $('emojiAddBtn').onclick = function(){ $('emojiFileInput').click(); };
  $('emojiFileInput').onchange = function(){
    addEmojiFiles(this.files || []);
    this.value = '';
  };
  $('emojiModal').addEventListener('click', function(e){ if (e.target === this) closeEmojiModal(); });
  document.addEventListener('mousedown', function(e){
    var pop = $('emojiPopover'), btn = $('emojiBtn');
    if (!pop || !pop.classList.contains('open')) return;
    if (pop.contains(e.target) || (btn && btn.contains(e.target))) return;
    hideEmojiPopover(true);
  });
  $('contactSearch').addEventListener('input', function(){
    contactQuery = this.value.trim();
    renderList();
  });
  $('addModalClose').onclick = closeAddModal;
  $('mSubmitKey').onclick = submitAddByKey;
  $('mNodeIdKey').addEventListener('keydown', function(e){ if (e.key==='Enter'){ e.preventDefault(); submitAddByKey(); } });
  // 我的身份卡
  $('btnMyCard').onclick = openCard;
  $('cardModalClose').onclick = closeCard;
  $('cardCopy').onclick = copyCard;
  $('cardCopyId').onclick = copyNodeId;
  $('cardCopyFp').onclick = copyFingerprint;
  $('avatarFile').onchange = pickAvatar;
  $('cardClearAvatar').onclick = clearAvatar;
  $('cardAvatar').onclick = function(){ $('avatarFile').click(); };
  // 点击遮罩关闭弹窗
  $('addModal').addEventListener('click', function(e){ if (e.target===this) closeAddModal(); });
  $('cardModal').addEventListener('click', function(e){ if (e.target===this) closeCard(); });
  // 修改身份密码
  $('btnChangePwd').onclick = openPwdModal;
  $('pwdModalClose').onclick = closePwdModal;
  $('pwdSubmit').onclick = submitPwdChange;
  $('pwdModal').addEventListener('click', function(e){ if (e.target===this) closePwdModal(); });
  $('pwdModal').addEventListener('keydown', function(e){
    if (e.key === 'Escape'){ closePwdModal(); return; }
    if (e.key === 'Enter' && e.target.tagName === 'INPUT'){ e.preventDefault(); submitPwdChange(); }
  });
  // 离线数据与在线状态
  $('btnOfflineSettings').onclick = openOfflineModal;
  $('offlineModalClose').onclick = closeOfflineModal;
  $('offlineModal').addEventListener('click', function(e){ if (e.target===this) closeOfflineModal(); });
  $('offSave').onclick = saveOfflineSettings;
  $('offStatusBtn').onclick = openSyncStatusModal;
  $('syncStatusClose').onclick = closeSyncStatusModal;
  $('syncStatusModal').addEventListener('click', function(e){
    if (e.target===this) closeSyncStatusModal();
  });
  $('syncStatusList').addEventListener('click', syncStatusAction);
  $('offSyncNow').onclick = function(){
    apiPost('/api/offline/sync', {}).then(function(r){
      if (!r || !r.ok){ toast((r && r.error) || '同步启动失败', true); return; }
      toast('已启动离线数据同步');
      loadOfflineStatus();
      if ($('syncStatusModal').classList.contains('open')) loadSyncStatus();
    });
  };
  $('offPurge').onclick = function(){
    uiConfirm('清空全部离线数据归档？已删除消息的墓碑会保留，不会被重新同步。',
      {title:'清空离线数据', okText:'清空'}).then(function(ok){
      if (!ok) return;
      apiPost('/api/offline/purge', {}).then(function(r){
        if (!r || !r.ok){ toast((r && r.error) || '清空失败', true); return; }
        toast('离线数据已清空');
        loadOfflineStatus();
        if ($('syncStatusModal').classList.contains('open')) loadSyncStatus();
      });
    });
  };
  // 图片预览
  $('messages').addEventListener('click', function(e){
    var btn = e.target.closest ? e.target.closest('.imgthumb') : null;
    if (!btn) return;
    e.preventDefault();
    openImageViewer(btn.getAttribute('data-src'), btn.getAttribute('data-dl'),
      btn.getAttribute('data-name'));
  });
  // 取消正在发送的文件
  $('messages').addEventListener('click', function(e){
    var btn = e.target.closest ? e.target.closest('.fcancel') : null;
    if (!btn) return;
    var row = btn.closest('.row'), card = btn.closest('.filecard');
    if (!row || !card) return;
    var peer = row.dataset.peerId || '';
    var fileId = card.getAttribute('data-file-id') || '';
    if (!peer || !fileId) return;
    btn.disabled = true;
    apiPost('/api/files/cancel', {peer: peer, file_id: fileId}).then(function(r){
      if (!r.ok){ btn.disabled = false; toast(r.error || '取消失败', true); }
      else toast('已取消发送');
    });
  });
  $('imgViewer').addEventListener('click', function(e){ if (e.target===this) closeImageViewer(); });
  $('imgViewerClose').onclick = closeImageViewer;
  document.addEventListener('keydown', function(e){
    if (e.key === 'Escape' && $('imgViewer').classList.contains('open')) closeImageViewer();
  });
  // 消息右键菜单（移动端长按由注入层派发 contextmenu）
  $('messages').addEventListener('contextmenu', function(e){
    var row = e.target.closest ? e.target.closest('.row') : null;
    if (!row || !row.dataset.msgId) return;
    // 对方发来的表情包：取被长按的那张表情数据，供「添加表情」使用
    var emojiImg = e.target.closest ? e.target.closest('.emoji-img') : null;
    if (!emojiImg && row.classList.contains('in')){
      var imgs = row.querySelectorAll('.emoji-img');
      if (imgs.length === 1) emojiImg = imgs[0];   // 纯表情消息长按任意位置也可添加
    }
    msgMenuEmojiB64 = (emojiImg && row.classList.contains('in'))
      ? emojiSrcToB64(emojiImg.getAttribute('src')) : '';
    e.preventDefault();
    showMsgMenu(e.clientX, e.clientY, row);
  });
  $('messages').addEventListener('click', function(e){
    var btn = e.target.closest ? e.target.closest('.gdelivery') : null;
    if (!btn) return;
    var peer = btn.getAttribute('data-peer') || '';
    var msgId = btn.getAttribute('data-msg') || '';
    if (!isGroupConv(peer) || !msgId) return;
    var gid = peer.slice(3);
    apiGet('/api/groups2/'+encodeURIComponent(gid)+'/messages/'+
      encodeURIComponent(msgId)+'/deliveries').then(function(r){
      if (!r.ok){ toast(r.error||'加载送达详情失败', true); return; }
      var d = r.data || {};
      var delivered = [], pending = [], failed = [], skipped = [];
      (d.members || []).forEach(function(m){
        var name = m.alias || short(m.node_id);
        if (m.status === 'delivered') delivered.push(name);
        else if (m.status === 'failed') failed.push(name);
        else if (m.status === 'skipped') skipped.push(name);
        else pending.push(name);
      });
      var lines = [
        '已送达 '+d.delivered+' 人，共 '+d.total+' 人',
        '',
        '已送达（'+delivered.length+' 人）：'+(delivered.join('、') || '无'),
        '等待中（'+pending.length+' 人）：'+(pending.join('、') || '无'),
        '发送失败（'+failed.length+' 人）：'+(failed.join('、') || '无')
      ];
      if (skipped.length) lines.push('无法发送（'+skipped.length+' 人）：'+skipped.join('、'));
      uiAlert(lines.join('\n'), '群消息送达详情');
    });
  });
  $('msgMenuAddEmoji').onclick = function(){
    var data = msgMenuEmojiB64;
    hideMsgMenu();
    if (!data) return;
    apiPost('/api/emojis', {name: '收到的表情', data: data}).then(function(r){
      if (!r.ok){ toast(r.error || '添加失败', true); return; }
      emojisLoaded = false;
      loadEmojis(true);
      toast('已添加到我的表情');
    }, function(){ toast('添加失败', true); });
  };
  $('msgMenuCopyText').onclick = function(){
    var row = msgMenuRow, selected = msgMenuSelection;
    hideMsgMenu();
    if (!row) return;
    var msg = row.dataset.msgId ? findChatMessage(row.dataset.msgId) : null;
    var text = selected || (msg ? emojiPreviewText(String(msg.body || '')) : '');
    if (!text){ toast('没有可复制的文字', true); return; }
    copyText(text, '消息文字已复制');
  };
  $('msgMenuCopyFile').onclick = function(){
    var row = msgMenuRow;
    hideMsgMenu();
    if (!row) return;
    var msg = row.dataset.msgId ? findChatMessage(row.dataset.msgId) : null;
    if (!msg || !msg.file) return;
    var file = msg.file;
    var bridge = window.dchatBridge;
    if (bridge && bridge.copyFile){
      try {
        bridge.copyFile(String(file.file_id || ''), row.dataset.peerId || '',
          String(msg.direction || file.direction || 'in'));
        return;
      } catch(e) {}
    }
    // 浏览器模式无法把文件写入系统剪贴板，降级复制文件名
    copyText(String(file.name || '文件'), '当前模式不支持复制文件，已复制文件名');
  };
  $('msgMenuCopyName').onclick = function(){
    var row = msgMenuRow;
    hideMsgMenu();
    if (!row) return;
    var msg = row.dataset.msgId ? findChatMessage(row.dataset.msgId) : null;
    if (!msg || !msg.file) return;
    copyText(String(msg.file.name || '文件'), '文件名已复制');
  };
  $('msgMenuDelete').onclick = function(){
    var row = msgMenuRow;
    hideMsgMenu();
    if (row) deleteMessage(row.dataset.peerId, row.dataset.msgId);
  };
  document.addEventListener('click', function(e){
    if (!e.target.closest || !e.target.closest('.msg-menu')) hideMsgMenu();
  });
  $('messages').addEventListener('scroll', hideMsgMenu);
  window.addEventListener('resize', hideMsgMenu);
  document.addEventListener('keydown', function(e){
    if (e.key === 'Escape') hideMsgMenu();
  });
  // 拖拽文件到聊天页直接发送
  (function initChatFileDrop(){
    var chat = $('chat');
    if (!chat) return;
    var depth = 0;
    function hasFiles(e){
      return !!(e.dataTransfer && Array.prototype.indexOf.call(e.dataTransfer.types || [], 'Files') >= 0);
    }
    function clearDrop(){ depth = 0; chat.classList.remove('dragover'); }
    chat.addEventListener('dragenter', function(e){
      if (!hasFiles(e)) return;
      e.preventDefault(); depth++; chat.classList.add('dragover');
    });
    chat.addEventListener('dragover', function(e){
      if (!hasFiles(e)) return;
      e.preventDefault(); e.dataTransfer.dropEffect = 'copy';
    });
    chat.addEventListener('dragleave', function(e){
      if (!hasFiles(e)) return;
      depth = Math.max(0, depth - 1);
      if (!depth) chat.classList.remove('dragover');
    });
    chat.addEventListener('drop', function(e){
      if (!hasFiles(e)) return;
      e.preventDefault(); clearDrop();
      var files = e.dataTransfer.files;
      if (!files || !files.length) return;
      if (!currentPeer){ toast('请先选择一个联系人', true); return; }
      if (isGroupConv(currentPeer)){ toast('群文件暂未支持', true); return; }
      var c = contacts.filter(function(x){ return x.node_id===currentPeer; })[0];
      if (!c || c.has_identity===false){ toast('尚未获取对方身份，无法发送', true); return; }
      if (files.length > 1) toast('一次拖入一个文件，先发送第一个');
      sendFile(files[0]);
    });
    ['dragenter','dragover','drop'].forEach(function(name){
      window.addEventListener(name, function(e){ if (hasFiles(e)) e.preventDefault(); });
    });
    window.addEventListener('drop', function(e){ if (hasFiles(e)) clearDrop(); });
  })();

  // 桌面窗口顶栏：窗口按钮 + 拖动区域（原理同 Electron 的 renderer titlebar）
  (function initDesktopTitlebar(){
    var controls = document.getElementById('winControls');
    var topbar = document.getElementById('topbar');
    if (!controls || !topbar) return;
    var tries = 0;
    function setup(bridge){
      document.documentElement.dataset.desktop = 'true';
      var maxBtn = controls.querySelector('[data-window-action="maximize"]');
      function applyMaximized(value){
        var maximized = !!value;
        maxBtn.dataset.maximized = String(maximized);
        var label = maximized ? '还原' : '最大化';
        maxBtn.title = label;
        maxBtn.setAttribute('aria-label', label);
      }
      controls.querySelectorAll('[data-window-action]').forEach(function(btn){
        btn.addEventListener('click', function(){
          var action = btn.dataset.windowAction;
          if (action === 'minimize' && bridge.windowMinimize) bridge.windowMinimize();
          else if (action === 'maximize' && bridge.windowToggleMaximize) bridge.windowToggleMaximize();
          else if (action === 'close' && bridge.windowClose) bridge.windowClose();
        });
      });
      if (bridge.windowMaximizedChanged && bridge.windowMaximizedChanged.connect){
        bridge.windowMaximizedChanged.connect(applyMaximized);
      }
      if (bridge.windowIsMaximized){
        bridge.windowIsMaximized(function(value){ applyMaximized(value); });
      }
      function isInteractive(target){
        return !!(target && target.closest &&
          target.closest('button, a, input, textarea, select, label, .win-controls'));
      }
      topbar.addEventListener('mousedown', function(e){
        if (e.button !== 0 || isInteractive(e.target)) return;
        if (bridge.windowStartMove) bridge.windowStartMove();
        e.preventDefault();
      });
      topbar.addEventListener('dblclick', function(e){
        if (isInteractive(e.target)) return;
        if (bridge.windowToggleMaximize) bridge.windowToggleMaximize();
        e.preventDefault();
      });
    }
    var timer = setInterval(function(){
      if (window.dchatBridge){
        clearInterval(timer);
        setup(window.dchatBridge);
      } else if (++tries > 80){
        clearInterval(timer);
      }
    }, 100);
  })();

  // 聊天背景：慢速随机缓动移动的几何图形
  (function initChatBackground(){
    var canvas = document.getElementById('bgShapes');
    var chat = document.getElementById('chat');
    if (!canvas || !chat) return;
    var ctx = canvas.getContext('2d');
    if (!ctx) return;
    var dpr = Math.min(window.devicePixelRatio || 1, 1.5);
    var width = 1, height = 1, shapes = [], raf = 0, lastTs = 0;
    var isSmallScreen = !!(window.matchMedia && window.matchMedia('(max-width: 839px)').matches);
    var frameInterval = isSmallScreen ? 33 : 16;   // 窄屏约 30fps，桌面最多 60fps
    var speedScale = isSmallScreen ? 0.5 : 0.7;    // 放慢移动速度，降低持续绘制压力
    var active = false, overlayOpen = false, lastOverlayCheck = 0;
    var reduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    // 滚动或删除动画期间暂停背景绘制，避免抢占滚动合成
    var pausedUntil = 0;
    function pauseBgMotion(){ pausedUntil = performance.now() + 280; }
    document.addEventListener('scroll', pauseBgMotion, true);
    document.addEventListener('foc-bg-pause', function(){
      pausedUntil = performance.now() + 520;
    });
    // 鼠标视差：整个背景画布跟随鼠标做小幅缓动，形成动态壁纸感
    var bgX = 0, bgY = 0, lastBgX = null, lastBgY = null;
    var pointerX = 0, pointerY = 0, ampX = 14, ampY = 10;
    function resetBgTarget(){ pointerX = 0; pointerY = 0; }
    chat.addEventListener('mousemove', function(e){
      if (isSmallScreen) return;
      var rect = chat.getBoundingClientRect();
      if (!rect.width || !rect.height) return;
      pointerX = Math.max(-1, Math.min(1,
        ((e.clientX - rect.left) / rect.width) * 2 - 1));
      pointerY = Math.max(-1, Math.min(1,
        ((e.clientY - rect.top) / rect.height) * 2 - 1));
    });
    chat.addEventListener('mouseleave', resetBgTarget);
    window.addEventListener('blur', resetBgTarget);
    // 背景图形颜色随主题变化；浅色模式线条略微加深，深色模式保持轻盈
    var shapeColor = '#181a1e';
    var shapeAlphaScale = 1.55;
    function syncShapeColor(){
      var dark = document.documentElement.dataset.theme === 'dark';
      shapeColor = dark ? '#c9ced6' : '#181a1e';
      shapeAlphaScale = dark ? 1 : 1.55;
    }
    syncShapeColor();
    document.addEventListener('foc-theme', syncShapeColor);
    var KINDS = ['circle','ring','square','triangle','hexagon','plus',
      // 计算机技术
      'monitor','laptop','code','chip','terminal','wifi','cloud','gear','cursor',
      // 日常生活
      'coffee','home','clock','umbrella','heart','music','sun','bag',
      // 教育教学
      'book','cap','pencil','ruler','bulb'];
    function rand(a, b){ return a + Math.random() * (b - a); }
    // 统计某点附近的图形密集度：范围内图形越多、越大，分值越高
    function densityAt(px, py, self){
      var r2 = 220 * 220, d = 0;
      for (var i = 0; i < shapes.length; i++){
        var o = shapes[i];
        if (o === self) continue;
        var dx = o.x - px, dy = o.y - py;
        var dist2 = dx * dx + dy * dy;
        if (dist2 > r2) continue;
        d += (0.5 + o.size / 82) * (1 - dist2 / r2);
      }
      return d;
    }
    function pickTarget(s){
      var pad = Math.min(s.size, 90);
      var minX = pad, maxX = Math.max(pad + 1, width - pad);
      var minY = pad, maxY = Math.max(pad + 1, height - pad);
      var best = null, bestDens = Infinity;
      // 在当前点四周两圈取样，挑图形最稀疏的方向作为下一目标
      for (var ring = 0; ring < 2; ring++){
        var base = ring === 0 ? 110 : 210;
        for (var i = 0; i < 8; i++){
          var ang = Math.PI / 4 * i + rand(-0.3, 0.3);
          var dist = base * rand(0.75, 1.25);
          var cx = Math.max(minX, Math.min(maxX, s.x + Math.cos(ang) * dist));
          var cy = Math.max(minY, Math.min(maxY, s.y + Math.sin(ang) * dist));
          if (Math.abs(cx - s.x) + Math.abs(cy - s.y) < 24) continue;
          var dens = densityAt(cx, cy, s);
          if (dens < bestDens){ bestDens = dens; best = { x: cx, y: cy }; }
        }
      }
      if (!best){
        best = { x: rand(minX, maxX), y: rand(minY, maxY) };
      }
      s.tx = best.x;
      s.ty = best.y;
      s.until = performance.now() + rand(12000, 26000);
      s.ease = rand(0.0008, 0.0022);
      s.vrot = rand(-0.0007, 0.0007);
    }
    function makeShape(){
      var s = {
        kind: KINDS[Math.floor(Math.random() * KINDS.length)],
        x: rand(0, Math.max(1, width)),
        y: rand(0, Math.max(1, height)),
        size: rand(18, 82),
        rot: rand(0, Math.PI * 2),
        alpha: rand(0.05, 0.095)
      };
      pickTarget(s);
      return s;
    }
    // 矢量图标轮廓：计算机技术 / 日常生活 / 教育教学
    function drawIconPath(kind, h){
      var r = h * 0.92;
      if (kind === 'monitor'){
        ctx.rect(-r * 0.85, -r * 0.8, r * 1.7, r * 1.15);
        ctx.moveTo(0, r * 0.35); ctx.lineTo(0, r * 0.75);
        ctx.moveTo(-r * 0.5, r * 0.8); ctx.lineTo(r * 0.5, r * 0.8);
      } else if (kind === 'laptop'){
        ctx.rect(-r * 0.7, -r * 0.85, r * 1.4, r * 1.0);
        ctx.moveTo(-r * 0.7, r * 0.15); ctx.lineTo(r * 0.7, r * 0.15);
        ctx.lineTo(r * 0.95, r * 0.7); ctx.lineTo(-r * 0.95, r * 0.7);
        ctx.closePath();
      } else if (kind === 'code'){
        ctx.moveTo(-r * 0.22, -r * 0.38); ctx.lineTo(-r * 0.6, 0); ctx.lineTo(-r * 0.22, r * 0.38);
        ctx.moveTo(r * 0.22, -r * 0.38); ctx.lineTo(r * 0.6, 0); ctx.lineTo(r * 0.22, r * 0.38);
        ctx.moveTo(r * 0.12, -r * 0.62); ctx.lineTo(-r * 0.12, r * 0.62);
      } else if (kind === 'chip'){
        ctx.rect(-r * 0.45, -r * 0.45, r * 0.9, r * 0.9);
        ctx.rect(-r * 0.18, -r * 0.18, r * 0.36, r * 0.36);
        for (var ci = -1; ci <= 1; ci++){
          ctx.moveTo(r * ci * 0.28, -r * 0.45); ctx.lineTo(r * ci * 0.28, -r * 0.72);
          ctx.moveTo(r * ci * 0.28, r * 0.45); ctx.lineTo(r * ci * 0.28, r * 0.72);
          ctx.moveTo(-r * 0.45, r * ci * 0.28); ctx.lineTo(-r * 0.72, r * ci * 0.28);
          ctx.moveTo(r * 0.45, r * ci * 0.28); ctx.lineTo(r * 0.72, r * ci * 0.28);
        }
      } else if (kind === 'terminal'){
        ctx.rect(-r * 0.85, -r * 0.6, r * 1.7, r * 1.2);
        ctx.moveTo(-r * 0.5, -r * 0.2); ctx.lineTo(-r * 0.2, r * 0.05); ctx.lineTo(-r * 0.5, r * 0.3);
        ctx.moveTo(-r * 0.02, r * 0.3); ctx.lineTo(r * 0.4, r * 0.3);
      } else if (kind === 'wifi'){
        for (var wi = 1; wi <= 3; wi++){
          var wr = r * 0.24 * wi;
          ctx.moveTo(wr * Math.cos(Math.PI * 1.22), r * 0.5 + wr * Math.sin(Math.PI * 1.22));
          ctx.arc(0, r * 0.5, wr, Math.PI * 1.22, Math.PI * 1.78);
        }
        ctx.moveTo(r * 0.07, r * 0.5);
        ctx.arc(0, r * 0.5, r * 0.07, 0, Math.PI * 2);
      } else if (kind === 'cloud'){
        ctx.moveTo(-r * 0.6, r * 0.42);
        ctx.quadraticCurveTo(-r * 1.0, r * 0.4, -r * 0.92, -r * 0.05);
        ctx.quadraticCurveTo(-r * 0.85, -r * 0.45, -r * 0.45, -r * 0.4);
        ctx.quadraticCurveTo(-r * 0.3, -r * 0.85, r * 0.15, -r * 0.62);
        ctx.quadraticCurveTo(r * 0.7, -r * 0.9, r * 0.72, -r * 0.32);
        ctx.quadraticCurveTo(r * 1.02, r * 0.05, r * 0.78, r * 0.42);
        ctx.closePath();
      } else if (kind === 'gear'){
        ctx.moveTo(r * 0.52, 0);
        ctx.arc(0, 0, r * 0.52, 0, Math.PI * 2);
        for (var gi = 0; gi < 8; gi++){
          var ga = Math.PI / 4 * gi;
          ctx.moveTo(Math.cos(ga) * r * 0.55, Math.sin(ga) * r * 0.55);
          ctx.lineTo(Math.cos(ga) * r * 0.82, Math.sin(ga) * r * 0.82);
        }
        ctx.moveTo(r * 0.18, 0);
        ctx.arc(0, 0, r * 0.18, 0, Math.PI * 2);
      } else if (kind === 'cursor'){
        ctx.moveTo(-r * 0.42, -r * 0.8);
        ctx.lineTo(r * 0.5, r * 0.08);
        ctx.lineTo(r * 0.05, r * 0.14);
        ctx.lineTo(r * 0.32, r * 0.66);
        ctx.lineTo(r * 0.1, r * 0.76);
        ctx.lineTo(-r * 0.16, r * 0.24);
        ctx.lineTo(-r * 0.42, r * 0.52);
        ctx.closePath();
      } else if (kind === 'coffee'){
        ctx.moveTo(-r * 0.5, -r * 0.28); ctx.lineTo(r * 0.38, -r * 0.28);
        ctx.lineTo(r * 0.3, r * 0.5); ctx.lineTo(-r * 0.42, r * 0.5);
        ctx.closePath();
        ctx.moveTo(r * 0.38, -r * 0.1);
        ctx.arc(r * 0.38, r * 0.08, r * 0.18, -Math.PI / 2, Math.PI / 2);
        ctx.moveTo(-r * 0.62, r * 0.68); ctx.lineTo(r * 0.5, r * 0.68);
        ctx.moveTo(-r * 0.18, -r * 0.48); ctx.quadraticCurveTo(-r * 0.32, -r * 0.62, -r * 0.18, -r * 0.78);
        ctx.moveTo(r * 0.08, -r * 0.48); ctx.quadraticCurveTo(-r * 0.06, -r * 0.62, r * 0.08, -r * 0.78);
      } else if (kind === 'home'){
        ctx.moveTo(-r * 0.82, -r * 0.1); ctx.lineTo(0, -r * 0.8); ctx.lineTo(r * 0.82, -r * 0.1);
        ctx.moveTo(-r * 0.62, -r * 0.2); ctx.lineTo(-r * 0.62, r * 0.72);
        ctx.lineTo(r * 0.62, r * 0.72); ctx.lineTo(r * 0.62, -r * 0.2);
        ctx.moveTo(-r * 0.16, r * 0.72); ctx.lineTo(-r * 0.16, r * 0.28);
        ctx.lineTo(r * 0.16, r * 0.28); ctx.lineTo(r * 0.16, r * 0.72);
      } else if (kind === 'clock'){
        ctx.moveTo(r * 0.8, 0);
        ctx.arc(0, 0, r * 0.8, 0, Math.PI * 2);
        ctx.moveTo(0, 0); ctx.lineTo(0, -r * 0.42);
        ctx.moveTo(0, 0); ctx.lineTo(r * 0.3, r * 0.16);
      } else if (kind === 'umbrella'){
        ctx.moveTo(-r * 0.85, 0);
        ctx.arc(0, 0, r * 0.85, Math.PI, Math.PI * 2);
        ctx.closePath();
        ctx.moveTo(0, 0); ctx.lineTo(0, r * 0.62);
        ctx.arc(-r * 0.18, r * 0.62, r * 0.18, 0, Math.PI);
      } else if (kind === 'heart'){
        ctx.moveTo(0, r * 0.7);
        ctx.bezierCurveTo(-r * 0.95, r * 0.05, -r * 0.65, -r * 0.75, 0, -r * 0.3);
        ctx.bezierCurveTo(r * 0.65, -r * 0.75, r * 0.95, r * 0.05, 0, r * 0.7);
        ctx.closePath();
      } else if (kind === 'music'){
        ctx.moveTo(-r * 0.06, r * 0.42);
        ctx.ellipse(-r * 0.3, r * 0.42, r * 0.24, r * 0.17, -0.35, 0, Math.PI * 2);
        ctx.moveTo(-r * 0.06, r * 0.42); ctx.lineTo(-r * 0.06, -r * 0.62);
        ctx.quadraticCurveTo(r * 0.42, -r * 0.55, r * 0.34, -r * 0.08);
      } else if (kind === 'sun'){
        ctx.moveTo(r * 0.32, 0);
        ctx.arc(0, 0, r * 0.32, 0, Math.PI * 2);
        for (var si = 0; si < 8; si++){
          var sa = Math.PI / 4 * si;
          ctx.moveTo(Math.cos(sa) * r * 0.56, Math.sin(sa) * r * 0.56);
          ctx.lineTo(Math.cos(sa) * r * 0.85, Math.sin(sa) * r * 0.85);
        }
      } else if (kind === 'bag'){
        ctx.moveTo(-r * 0.62, -r * 0.18); ctx.lineTo(r * 0.62, -r * 0.18);
        ctx.lineTo(r * 0.46, r * 0.72); ctx.lineTo(-r * 0.46, r * 0.72);
        ctx.closePath();
        ctx.moveTo(-r * 0.3, -r * 0.18);
        ctx.arc(0, -r * 0.18, r * 0.3, Math.PI, Math.PI * 2);
      } else if (kind === 'book'){
        ctx.moveTo(0, -r * 0.45);
        ctx.quadraticCurveTo(-r * 0.45, -r * 0.7, -r * 0.9, -r * 0.5);
        ctx.lineTo(-r * 0.9, r * 0.55);
        ctx.quadraticCurveTo(-r * 0.45, r * 0.35, 0, r * 0.6);
        ctx.quadraticCurveTo(r * 0.45, r * 0.35, r * 0.9, r * 0.55);
        ctx.lineTo(r * 0.9, -r * 0.5);
        ctx.quadraticCurveTo(r * 0.45, -r * 0.7, 0, -r * 0.45);
        ctx.closePath();
        ctx.moveTo(0, -r * 0.45); ctx.lineTo(0, r * 0.6);
      } else if (kind === 'cap'){
        ctx.moveTo(-r * 0.9, -r * 0.18); ctx.lineTo(0, -r * 0.62); ctx.lineTo(r * 0.9, -r * 0.18);
        ctx.lineTo(0, r * 0.24); ctx.closePath();
        ctx.moveTo(-r * 0.52, r * 0.02); ctx.lineTo(-r * 0.52, r * 0.42);
        ctx.quadraticCurveTo(0, r * 0.78, r * 0.52, r * 0.42);
        ctx.lineTo(r * 0.52, r * 0.02);
        ctx.moveTo(r * 0.9, -r * 0.18); ctx.lineTo(r * 0.9, r * 0.36);
      } else if (kind === 'pencil'){
        ctx.moveTo(-r * 0.82, r * 0.82);
        ctx.lineTo(-r * 0.34, r * 0.32);
        ctx.lineTo(r * 0.42, -r * 0.44);
        ctx.lineTo(r * 0.72, -r * 0.14);
        ctx.lineTo(-r * 0.04, r * 0.62);
        ctx.closePath();
        ctx.moveTo(-r * 0.34, r * 0.32); ctx.lineTo(-r * 0.04, r * 0.62);
      } else if (kind === 'ruler'){
        ctx.rect(-r * 0.85, -r * 0.35, r * 1.7, r * 0.7);
        for (var ri = -2; ri <= 2; ri++){
          ctx.moveTo(r * ri * 0.3, r * 0.35);
          ctx.lineTo(r * ri * 0.3, ri % 2 ? r * 0.05 : r * 0.12);
        }
      } else if (kind === 'bulb'){
        ctx.moveTo(r * 0.5, -r * 0.15);
        ctx.arc(0, -r * 0.15, r * 0.5, 0, Math.PI * 2);
        ctx.moveTo(-r * 0.22, r * 0.3); ctx.lineTo(-r * 0.18, r * 0.6);
        ctx.lineTo(r * 0.18, r * 0.6); ctx.lineTo(r * 0.22, r * 0.3);
        ctx.moveTo(-r * 0.18, r * 0.6); ctx.lineTo(-r * 0.14, r * 0.74);
        ctx.lineTo(r * 0.14, r * 0.74); ctx.lineTo(r * 0.18, r * 0.6);
        for (var bi = 0; bi < 4; bi++){
          var ba = (-150 + bi * 40) * Math.PI / 180;
          ctx.moveTo(Math.cos(ba) * r * 0.62, -r * 0.15 + Math.sin(ba) * r * 0.62);
          ctx.lineTo(Math.cos(ba) * r * 0.88, -r * 0.15 + Math.sin(ba) * r * 0.88);
        }
      }
    }
    function drawShape(s){
      var half = s.size / 2;
      ctx.save();
      ctx.translate(s.x, s.y);
      ctx.rotate(s.rot);
      ctx.globalAlpha = Math.min(0.22, s.alpha * shapeAlphaScale);
      ctx.lineWidth = 1.1;
      ctx.strokeStyle = shapeColor;
      ctx.beginPath();
      if (s.kind === 'circle' || s.kind === 'ring'){
        ctx.arc(0, 0, half, 0, Math.PI * 2);
      } else if (s.kind === 'square'){
        ctx.rect(-half, -half, s.size, s.size);
      } else if (s.kind === 'triangle'){
        ctx.moveTo(0, -half);
        ctx.lineTo(half * 0.88, half * 0.55);
        ctx.lineTo(-half * 0.88, half * 0.55);
        ctx.closePath();
      } else if (s.kind === 'hexagon'){
        for (var i = 0; i < 6; i++){
          var angle = Math.PI / 3 * i - Math.PI / 2;
          var px = Math.cos(angle) * half, py = Math.sin(angle) * half;
          if (i === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
        }
        ctx.closePath();
      } else if (s.kind === 'plus'){
        var arm = Math.max(4, s.size * 0.18);
        ctx.moveTo(-arm, -half);
        ctx.lineTo(arm, -half);
        ctx.lineTo(arm, -arm);
        ctx.lineTo(half, -arm);
        ctx.lineTo(half, arm);
        ctx.lineTo(arm, arm);
        ctx.lineTo(arm, half);
        ctx.lineTo(-arm, half);
        ctx.lineTo(-arm, arm);
        ctx.lineTo(-half, arm);
        ctx.lineTo(-half, -arm);
        ctx.lineTo(-arm, -arm);
        ctx.closePath();
      } else {
        drawIconPath(s.kind, half);
      }
      ctx.stroke();
      ctx.restore();
    }
    function draw(){
      ctx.clearRect(0, 0, width, height);
      for (var i = 0; i < shapes.length; i++) drawShape(shapes[i]);
    }
    function updateParallax(dt){
      var k = Math.min(1, 0.11 * dt);
      bgX += (pointerX * ampX - bgX) * k;
      bgY += (pointerY * ampY - bgY) * k;
      if (lastBgX !== null
          && Math.abs(bgX - lastBgX) < 0.01
          && Math.abs(bgY - lastBgY) < 0.01) return;
      lastBgX = bgX;
      lastBgY = bgY;
      canvas.style.transform = 'translate3d(' + bgX.toFixed(2) + 'px,' +
        bgY.toFixed(2) + 'px,0) scale(1.04)';
    }
    function step(now){
      raf = 0;
      if (document.hidden){ raf = requestAnimationFrame(step); return; }
      if (!active){ lastTs = 0; return; }
      if (now - lastOverlayCheck > 500){
        lastOverlayCheck = now;
        overlayOpen = !!document.querySelector('.modal-mask.open, #drawer.open, #imgViewer.open');
      }
      if (overlayOpen || now < pausedUntil){
        lastTs = now; raf = requestAnimationFrame(step); return;
      }
      if (!lastTs) lastTs = now;
      var elapsed = now - lastTs;
      if (elapsed < frameInterval){ raf = requestAnimationFrame(step); return; }
      var dt = Math.min(60, elapsed) / 16.7 * speedScale;
      lastTs = now;
      for (var i = 0; i < shapes.length; i++){
        var s = shapes[i];
        var k = Math.min(1, s.ease * dt);
        var mx = (s.tx - s.x) * k, my = (s.ty - s.y) * k;
        // 限制单帧位移，保证最快速度也不超过约 36px/s
        var cap = 0.6 * dt;
        var len = Math.sqrt(mx * mx + my * my);
        if (len > cap){ mx *= cap / len; my *= cap / len; }
        s.x += mx;
        s.y += my;
        s.rot += s.vrot * dt;
        var dx = s.tx - s.x, dy = s.ty - s.y;
        if ((dx * dx + dy * dy) < 900 || now > s.until) pickTarget(s);
      }
      updateParallax(dt);
      draw();
      raf = requestAnimationFrame(step);
    }
    function rebuild(){
      isSmallScreen = !!(window.matchMedia && window.matchMedia('(max-width: 839px)').matches);
      frameInterval = isSmallScreen ? 33 : 16;
      speedScale = isSmallScreen ? 0.5 : 0.7;
      var prevWidth = width, prevHeight = height;
      var wasActive = active;
      var rect = chat.getBoundingClientRect();
      width = Math.max(1, rect.width);
      height = Math.max(1, rect.height);
      active = width > 40 && height > 40;
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      canvas.style.width = width + 'px';
      canvas.style.bottom = '';
      canvas.style.height = height + 'px';
      // 画布放大 4% 留出移动余量，避免视差移动时露出边缘
      ampX = isSmallScreen ? 0 : Math.min(14, width * 0.018);
      ampY = isSmallScreen ? 0 : Math.min(10, height * 0.018);
      bgX = Math.max(-ampX, Math.min(ampX, bgX));
      bgY = Math.max(-ampY, Math.min(ampY, bgY));
      lastBgX = bgX;
      lastBgY = bgY;
      canvas.style.transform = 'translate3d(' + bgX.toFixed(2) + 'px,' +
        bgY.toFixed(2) + 'px,0) scale(1.04)';
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      var count = Math.max(32, Math.min(56, Math.round(width * height / 16000)));
      if (!shapes.length || !wasActive || prevWidth <= 40 || prevHeight <= 40){
        shapes = [];
        for (var si = 0; si < count; si++) shapes.push(makeShape());
      } else {
        // 键盘弹出/收起只改变可用高度：保留现有图形，按新尺寸缩放位置，
        // 避免重建时随机换位造成背景“瞬移”。
        var sx = width / prevWidth;
        var sy = height / prevHeight;
        for (var sj = 0; sj < shapes.length; sj++){
          var s = shapes[sj];
          s.x *= sx; s.y *= sy;
          s.tx *= sx; s.ty *= sy;
          s.size = Math.max(14, Math.min(90, s.size * sx));
        }
        for (var sk = shapes.length; sk < count; sk++) shapes.push(makeShape());
      }
      lastTs = 0;
      draw();
      if (active && !reduced && !raf) raf = requestAnimationFrame(step);
    }
    var resizeTimer = 0;
    // 键盘弹出前把画布高度冻结在当前聊天区高度：adjustResize 只让底部被键盘
    // 覆盖，不再触发 canvas 尺寸变化和背景重绘。
    function freezeForIme(){
      if (!isSmallScreen || !active) return;
      var rect = chat.getBoundingClientRect();
      var keepHeight = Math.max(height, rect.height);
      if (keepHeight <= 40) return;
      canvas.style.height = keepHeight + 'px';
      canvas.style.bottom = 'auto';
    }
    var imeInput = document.getElementById('input');
    if (imeInput) imeInput.addEventListener('focus', freezeForIme);
    function scheduleResize(){
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(function(){
        if (isSmallScreen && imeInput && document.activeElement === imeInput){
          var rect = chat.getBoundingClientRect();
          // 宽度不变、仅高度变小：输入法造成的高度变化，保持背景静止
          if (Math.abs(rect.width - width) < 2 && rect.height < height - 40) return;
        }
        rebuild();
      }, 160);
    }
    if (window.ResizeObserver){
      new ResizeObserver(scheduleResize).observe(chat);
    } else {
      window.addEventListener('resize', scheduleResize);
    }
    document.addEventListener('visibilitychange', function(){
      if (document.hidden){
        if (raf){ cancelAnimationFrame(raf); raf = 0; }
      } else if (active && !reduced && !raf){
        lastTs = 0;
        raf = requestAnimationFrame(step);
      }
    });
    rebuild();
  })();

  refreshAll();
  connectSSE();
  // 表情包空闲预加载：先把数据和前若干张图片解码缓存好，首次打开不卡
  setTimeout(function(){
    if (!document.hidden) runWhenIdle(preloadEmojis);
  }, 1600);
  // 兜底定时同步：SSE 丢事件、页面休眠、代理断开时也能在 10 秒内自动纠正
  setInterval(function(){ if (!document.hidden) refreshAll(); }, 10000);
  document.addEventListener('visibilitychange', function(){ if (!document.hidden) refreshAll(); });
  window.addEventListener('focus', function(){ refreshAll(); });
})();
</script>
</body>
</html>
'''


class WebUI:
    """本地 HTTP + SSE 操作界面。HTTP 服务器在独立线程运行，所有节点操作通过主事件循环调度。"""

    def __init__(
        self,
        node: DchatNode,
        data_dir: Path,
        host: str = "127.0.0.1",
        port: int = DEFAULT_WEB_PORT,
    ) -> None:
        self.node = node
        self.data_dir = data_dir
        self.host = host
        self.port = port
        self.url = ""
        self.loop = asyncio.get_event_loop()
        self.token = secrets.token_urlsafe(16)
        self._sse_queues: set[queue.Queue] = set()
        self._local_events: "queue.Queue[str]" = queue.Queue(
            maxsize=MAX_SSE_QUEUE_ITEMS
        )
        self._local_handler_cls: Optional[type] = None
        self._lock = threading.Lock()
        self._upload_lock = threading.Lock()
        self._server: Optional[ThreadingHTTPServer] = None
        self._servers: list[ThreadingHTTPServer] = []
        self._thread: Optional[threading.Thread] = None
        node.on("*", self._on_event)

    # -- 事件转发 -------------------------------------------------------

    def _on_event(self, event: dict) -> None:
        """主循环线程调用：把事件广播给所有 SSE 连接。"""
        try:
            data = json.dumps(event, ensure_ascii=False, default=str)
        except Exception:
            return
        with self._lock:
            queues = list(self._sse_queues)
        for q in queues:
            try:
                q.put_nowait(data)
            except queue.Full:
                # 客户端读得慢时丢弃最旧事件，避免内存无限增长
                with contextlib.suppress(Exception):
                    q.get_nowait()
                with contextlib.suppress(Exception):
                    q.put_nowait(data)
        try:
            self._local_events.put_nowait(data)
        except queue.Full:
            with contextlib.suppress(Exception):
                self._local_events.get_nowait()
            with contextlib.suppress(Exception):
                self._local_events.put_nowait(data)

    # -- 主循环调度 -----------------------------------------------------

    async def _run_sync(self, func: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        return func(*args, **kwargs)

    def _call(self, func: Callable[..., Any], *args: Any, timeout: float = 45.0, **kwargs: Any) -> Any:
        """在主事件循环中执行同步或异步函数并返回结果（HTTP 线程调用）。"""
        if asyncio.iscoroutinefunction(func):
            coro = func(*args, **kwargs)
        else:
            coro = self._run_sync(func, *args, **kwargs)
        future = asyncio.run_coroutine_threadsafe(coro, self.loop)
        try:
            return future.result(timeout)
        except concurrent.futures.TimeoutError as exc:
            # 超时后取消，避免 HTTP 已返回错误但后台仍在发送，用户重试造成重复
            future.cancel()
            raise DchatError("操作超时") from exc

    # -- 数据快照（在主循环中执行，保证线程安全） -----------------------

    def _snapshot_status(self) -> dict:
        return {
            "node_id": self.node.node_id,
            "fingerprint": self.node.fingerprint,
            "fingerprint_formatted": format_fingerprint(self.node.fingerprint),
            "listen_host": self.node.listen_host,
            "listen_port": self.node.listen_port,
            "listen": f"{format_host_for_url(self.node.listen_host)}:{self.node.listen_port}",
            "advertise": self.node.advertise,
            "version": APP_VERSION,
            "connections": self.node._active_connection_count(),
            "preempted": self.node._preempted,
            "network_enabled": self.node.network_enabled(),
            "identity_card": json.dumps(self.node.identity, ensure_ascii=False),
            "avatar": self.node.avatar,
            "notification_muted": self.node.notification_muted(),
            "own_data_only": self.node.own_data_only(),
            "theme": self.node.theme_mode(),
            "offline_active": self.node._offline_active_snapshot(),
        }

    def _contact_view(self, row: dict) -> dict:
        identity = contact_identity(row)
        has_identity = identity is not None
        fp = fingerprint_from_sign_pub(identity["sign_pub"]) if identity else ""
        last = self.node.store.last_message(row["node_id"])
        last_body = (last or {}).get("body") or ""
        # 列表只展示预览：去掉表情 base64 并截断，避免 /api/contacts 变成大包
        last_preview = emoji_preview_text(last_body)
        if len(last_preview) > 240:
            last_preview = last_preview[:240] + "…"
        return {
            "node_id": row["node_id"],
            "alias": row.get("alias"),
            "fingerprint": fp,
            "fingerprint_formatted": format_fingerprint(fp) if fp else "",
            "verified": bool(row.get("verified")),
            "last_seen_ms": row.get("last_seen_ms") or 0,
            "last_active_ms": self.node._activity.get(row["node_id"], 0),
            "online": self.node.online_status(row["node_id"]),
            "has_identity": has_identity,
            "group2_capable": bool(identity and identity_has_cap(identity, CAP_GROUP2)),
            "avatar": row.get("avatar") or "",
            "muted": bool(row.get("muted")),
            "last_message": last_preview,
            "last_message_ts": int((last or {}).get("ts_ms") or 0),
        }

    def _snapshot_contacts(self) -> list[dict]:
        return [self._contact_view(row) for row in self.node.store.list_contacts()]

    def _snapshot_contact(self, node_id: str) -> Optional[dict]:
        row = self.node.store.get_contact(node_id)
        return self._contact_view(row) if row else None

    def _snapshot_emojis(self) -> list[dict]:
        return [
            {
                "id": item["emoji_id"],
                "name": item["name"],
                "mime": item["mime"],
                "data": item["data"],
                "size": int(item["size"]),
            }
            for item in self.node.store.list_emojis()
        ]

    def _add_emoji(self, name: Any, data_b64: Any) -> dict:
        if not isinstance(data_b64, str) or not data_b64:
            raise DchatError("表情数据为空")
        if len(data_b64) > MAX_EMOJI_B64_CHARS:
            raise DchatError(f"表情文件不能超过 {MAX_EMOJI_BYTES // 1024} KiB")
        try:
            raw = b64d(data_b64)
        except Exception as exc:
            raise DchatError("表情数据不是有效 base64") from exc
        mime, error = validate_emoji_image(raw)
        if error:
            raise DchatError(error)
        clean_name = re.sub(r"[\x00-\x1f\x7f]", "", str(name or "")).strip()
        if not clean_name:
            clean_name = "表情"
        clean_name = clean_name[:32]
        return self.node.store.add_emoji(
            clean_name, mime or "", b64e(raw), len(raw)
        )

    def _delete_emoji(self, emoji_id: Any) -> dict:
        if not isinstance(emoji_id, str) or not re.fullmatch(
            r"[0-9a-f]{20}", emoji_id
        ):
            raise DchatError("表情 ID 无效")
        if not self.node.store.delete_emoji(emoji_id):
            raise DchatError("表情不存在")
        return {"id": emoji_id}

    def _reorder_emojis(self, ids: Any) -> dict:
        if not isinstance(ids, list) or len(ids) > MAX_EMOJI_LIBRARY:
            raise DchatError("表情排序数据无效")
        clean: list[str] = []
        for emoji_id in ids:
            if not isinstance(emoji_id, str) or not re.fullmatch(
                r"[0-9a-f]{20}", emoji_id
            ):
                raise DchatError("表情 ID 无效")
            clean.append(emoji_id)
        if len(set(clean)) != len(clean):
            raise DchatError("表情排序数据重复")
        return {"count": self.node.store.reorder_emojis(clean)}

    def _snapshot_groups2(self) -> list[dict]:
        result = []
        for group in self.node.store.list_group2():
            view = self.node._group2_view(group["group_id"])
            if view is not None:
                result.append(view)
        result.sort(key=lambda item: item.get("last_message_ts") or 0, reverse=True)
        return result

    def _snapshot_group2(self, group_id: str) -> Optional[dict]:
        return self.node._group2_view(group_id)

    def _snapshot_group2_messages(
        self,
        group_id: str,
        limit: int,
        before_ts: Optional[int] = None,
        before_msg_id: Optional[str] = None,
    ) -> list[dict]:
        rows = self.node.store.list_group2_messages(
            group_id, limit, before_ts=before_ts, before_msg_id=before_msg_id
        )
        result = []
        for row in rows:
            sender_id = row["sender_id"]
            contact = self.node.store.get_contact(sender_id)
            alias = (contact or {}).get("alias") or ""
            if row["direction"] == "in" and not alias:
                alias = short_node(sender_id)
            delivery = (
                self.node.store.group2_delivery_summary(row["msg_id"], group_id)
                if row["direction"] == "out"
                else None
            )
            result.append(
                {
                    "msg_id": row["msg_id"],
                    "direction": row["direction"],
                    "ts_ms": row["ts_ms"],
                    "content_type": CONTENT_TEXT,
                    "body": row["body"],
                    "status": row["status"],
                    "sender_id": sender_id,
                    "sender_alias": alias if row["direction"] == "in" else "",
                    "version": int(row.get("version") or 0),
                    "delivery": delivery,
                }
            )
        return result

    def _group2_deliveries(self, group_id: str, msg_id: str) -> dict:
        rows = self.node.store.list_group2_deliveries(msg_id, group_id)
        members = []
        for row in rows:
            contact = self.node.store.get_contact(row["member_id"])
            alias = (contact or {}).get("alias") or short_node(row["member_id"])
            members.append(
                {
                    "node_id": row["member_id"],
                    "alias": alias,
                    "status": row["status"],
                    "updated_ms": row["updated_ms"],
                }
            )
        summary = self.node.store.group2_delivery_summary(msg_id, group_id)
        summary["members"] = members
        return summary

    def _snapshot_peers(self) -> list[dict]:
        result: list[dict] = []
        for peer in self.node.store.list_peers():
            if peer["node_id"] == self.node.node_id:
                continue
            trusted = bool(peer.get("endpoint_trusted"))
            result.append(
                {
                    "node_id": peer["node_id"],
                    "endpoints": (peer.get("endpoints_list") or []) if trusted else [],
                    "trusted": trusted,
                    "last_seen_ms": peer.get("last_seen_ms") or 0,
                    "fail_count": peer.get("fail_count") or 0,
                    "source": peer.get("source") or "",
                    "online": peer["node_id"] in self.node.connections,
                }
            )
        return result

    def _snapshot_messages(
        self,
        node_id: str,
        limit: int,
        before_ts: Optional[int] = None,
        before_msg_id: Optional[str] = None,
    ) -> list[dict]:
        group2_id = group2_id_from_conv(node_id)
        if group2_id is not None:
            return self._snapshot_group2_messages(
                group2_id, limit, before_ts, before_msg_id
            )
        rows = self.node.store.list_messages(
            node_id, limit, before_ts=before_ts, before_msg_id=before_msg_id
        )
        keys = (
            "msg_id",
            "direction",
            "ts_ms",
            "recv_ms",
            "content_type",
            "body",
            "status",
            "delivered_ms",
            "recovered",
        )
        result = []
        for row in rows:
            item = {k: row.get(k) for k in keys}
            if row.get("file") is not None:
                file_info = row["file"]
                # 已发送的图片若本地保留了加密副本，可继续预览/下载
                if file_info.get("direction") == "out":
                    path = file_info.get("path")
                    files_root = str((self.data_dir / "files").resolve()) + os.sep
                    try:
                        in_files = bool(path) and str(Path(str(path)).resolve()).startswith(
                            files_root
                        )
                    except OSError:
                        in_files = False
                    file_info["preview"] = bool(
                        in_files
                        and os.path.isfile(path)
                        and Path(str(file_info.get("name") or "")).suffix.lower()
                        in INLINE_PREVIEW_SUFFIXES
                    )
                item["file"] = file_info
            result.append(item)
        return result

    def _set_alias(self, node_id: str, alias: str) -> None:
        self.node.store.set_alias(node_id, alias)

    def _delete_message(self, peer_id: str, msg_id: str) -> dict:
        peer_id = (peer_id or "").strip()
        msg_id = (msg_id or "").strip()
        if not msg_id or len(msg_id) > 128:
            raise DchatError("消息 ID 无效")
        group2_id = group2_id_from_conv(peer_id)
        if group2_id is not None:
            if not self.node.store.delete_group2_message(msg_id, group2_id):
                raise DchatError("消息不存在")
            self.node.emit("message_deleted", node_id=peer_id, msg_id=msg_id)
            return {"msg_id": msg_id}
        if NODE_ID_RE.match(peer_id) is None:
            raise DchatError("节点 ID 无效")
        removed = self.node.store.delete_message(msg_id, peer_id)
        if removed is None:
            raise DchatError("消息不存在")
        files_root = (self.data_dir / "files").resolve()
        for path in removed.get("paths") or []:
            try:
                target = Path(path).resolve()
                if str(target).startswith(str(files_root) + os.sep):
                    target.unlink(missing_ok=True)
            except OSError:
                continue
        self.node.emit("message_deleted", node_id=peer_id, msg_id=msg_id)
        return {"msg_id": msg_id}

    def _verify(self, node_id: str, given_fp: str) -> dict:
        contact = self.node.store.get_contact(node_id)
        if contact is None:
            raise DchatError("联系人不存在")
        identity = contact_identity(contact)
        if identity is None:
            raise DchatError("尚未获取该联系人的身份，无法核对指纹")
        actual = fingerprint_from_sign_pub(identity["sign_pub"])
        if normalize_fingerprint(given_fp) != actual:
            raise DchatError("指纹不匹配：可能存在中间人攻击")
        self.node.store.set_verified(node_id, True)
        return {
            "fingerprint": actual,
            "fingerprint_formatted": format_fingerprint(actual),
        }

    # -- 文件上传/下载 --------------------------------------------------

    def _upload_file_chunk(self, payload: dict) -> dict:
        """Web 端分片上传：每片 <= 512 KiB，全部写完后由 /api/files/send 触发发送。"""
        upload_id = str(payload.get("upload_id") or "")
        if re.fullmatch(r"[a-f0-9]{32}", upload_id) is None:
            raise DchatError("上传 ID 无效")
        try:
            index = int(payload.get("index"))
            total = int(payload.get("total"))
            size = int(payload.get("size"))
        except (TypeError, ValueError) as exc:
            raise DchatError("上传参数无效") from exc
        if total <= 0 or total > 4096 or index < 0 or index >= total:
            raise DchatError("上传分片序号无效")
        if size <= 0 or size > MAX_FILE_BYTES:
            raise DchatError("文件大小无效")
        name = sanitize_filename(str(payload.get("name") or "file"))
        try:
            data = b64d(str(payload.get("data") or ""))
        except Exception as exc:
            raise DchatError("上传分片编码无效") from exc
        expected = (
            FILE_UPLOAD_CHUNK_BYTES
            if index < total - 1
            else size - FILE_UPLOAD_CHUNK_BYTES * (total - 1)
        )
        if len(data) != expected:
            raise DchatError("上传分片长度不符")
        upload_dir = self.data_dir / "files" / ".uploads" / upload_id
        with self._upload_lock:
            try:
                upload_dir.mkdir(parents=True, exist_ok=True)
                meta_path = upload_dir / "meta.json"
                if meta_path.exists():
                    try:
                        meta = json.loads(meta_path.read_text(encoding="utf-8"))
                    except (OSError, json.JSONDecodeError) as exc:
                        raise DchatError("上传状态损坏，请重新选择文件") from exc
                    if (
                        meta.get("name") != name
                        or meta.get("size") != size
                        or meta.get("total") != total
                    ):
                        raise DchatError("上传参数与首次不一致")
                else:
                    meta_path.write_text(
                        json.dumps(
                            {"name": name, "size": size, "total": total},
                            ensure_ascii=False,
                        ),
                        encoding="utf-8",
                    )
                part_path = upload_dir / f"{index:04d}.part"
                tmp_path = upload_dir / f"{index:04d}.tmp"
                tmp_path.write_bytes(data)
                os.replace(tmp_path, part_path)
                parts = list(upload_dir.glob("*.part"))
                if sum(item.stat().st_size for item in parts) > MAX_FILE_BYTES:
                    with contextlib.suppress(OSError):
                        part_path.unlink()
                    raise DchatError("上传文件超过大小限制")
                received = len(parts)
            except OSError as exc:
                raise DchatError(f"写入上传分片失败：{exc}") from exc
        return {
            "upload_id": upload_id,
            "index": index,
            "received": received,
            "total": total,
        }

    def _assemble_upload(self, upload_id: str) -> tuple[Path, str]:
        """把 Web 上传的分片合并成一个临时文件，返回 (路径, 文件名)。"""
        if re.fullmatch(r"[a-f0-9]{32}", upload_id) is None:
            raise DchatError("上传 ID 无效")
        upload_dir = self.data_dir / "files" / ".uploads" / upload_id
        meta_path = upload_dir / "meta.json"
        if not meta_path.exists():
            raise DchatError("上传记录不存在或已过期")
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            total = int(meta["total"])
            size = int(meta["size"])
            name = sanitize_filename(str(meta["name"]))
        except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise DchatError("上传状态无效，请重新选择文件") from exc
        parts = [upload_dir / f"{index:04d}.part" for index in range(total)]
        if any(not item.exists() for item in parts):
            raise DchatError("文件尚未上传完成")
        staging = upload_dir.parent / f"{upload_id}.bin"
        written = 0
        try:
            with staging.open("wb") as out:
                for item in parts:
                    with item.open("rb") as src:
                        shutil.copyfileobj(src, out, 1024 * 1024)
                    written += item.stat().st_size
        except OSError as exc:
            with contextlib.suppress(OSError):
                staging.unlink()
            raise DchatError(f"合并上传文件失败：{exc}") from exc
        finally:
            shutil.rmtree(upload_dir, ignore_errors=True)
        if written != size:
            with contextlib.suppress(OSError):
                staging.unlink()
            raise DchatError("上传文件大小不符")
        return staging, name

    def _get_download_file(
        self, file_id: str, peer_id: str, direction: str = "in"
    ) -> Optional[dict]:
        if direction not in ("in", "out"):
            return None
        if re.fullmatch(r"[0-9a-f]{64}", file_id) is None:
            return None
        if NODE_ID_RE.match(peer_id or "") is None:
            return None
        row = self.node.store.get_file(
            file_id, peer_id, direction, status="complete"
        )
        if row is None and direction == "out":
            row = self.node.store.get_file(file_id, peer_id, direction)
        return row

    def _ensure_local_handler(self) -> type:
        if self._local_handler_cls is None:
            self._local_handler_cls = self._make_handler()
        return self._local_handler_cls

    def handle_local(self, method: str, path: str, body: bytes = b"") -> dict:
        """在进程内复用现有 HTTP 路由，供桌面 WebChannel 桥调用。"""
        if path.startswith("/api/events") or "/download" in path:
            return {"ok": False, "error": "本地模式不支持该接口"}
        handler_cls = self._ensure_local_handler()
        payload = body or b""
        headers = {
            "Content-Type": "application/json",
            "Content-Length": str(len(payload)),
        }

        class LocalRequest(handler_cls):
            def __init__(self) -> None:
                self.command = method.upper()
                self.path = path
                self.headers = headers
                self.rfile = io.BytesIO(payload)
                self.wfile = io.BytesIO()
                self.request_version = "HTTP/1.1"
                self.requestline = f"{self.command} {path} HTTP/1.1"
                self.client_address = ("127.0.0.1", 0)
                self.close_connection = True
                self.status_code = 200

            def _token_ok(self) -> bool:
                return True

            def send_response(
                self, code: int, message: Optional[str] = None
            ) -> None:
                self.status_code = code

            def send_header(self, keyword: str, value: str) -> None:
                pass

            def end_headers(self) -> None:
                pass

            def log_message(self, format: str, *args: Any) -> None:
                pass

        req = LocalRequest()
        try:
            if req.command == "POST":
                req.do_POST()
            else:
                req.do_GET()
        except Exception as exc:
            log.debug("本地请求处理失败：%r", exc)
            return {"ok": False, "error": f"本地请求失败：{exc}"}
        raw = req.wfile.getvalue()
        if not raw:
            return {"ok": False, "error": "空响应"}
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {"ok": False, "error": "响应格式错误"}

    def export_file_to(
        self, file_id: str, peer_id: str, direction: str, target_path: str
    ) -> dict:
        """把文件解密导出到用户选择的路径（桌面无端口模式下载）。"""
        row = self._get_download_file(file_id, peer_id, direction)
        if not row or not row.get("path"):
            raise DchatError("文件不存在")
        if row.get("status") != "complete" and direction != "out":
            raise DchatError("文件尚未接收完成")
        base = (self.data_dir / "files").resolve()
        source = Path(row["path"]).resolve()
        if not str(source).startswith(str(base) + os.sep) or not source.is_file():
            raise DchatError("文件不存在或路径无效")
        target = Path(target_path)
        with open(target, "wb") as fh:
            for block in iter_decrypted_file(source, self.node.storage_key):
                fh.write(block)
        return {
            "file_id": row.get("file_id"),
            "name": row.get("name") or target.name,
            "size": int(row.get("size") or 0),
            "path": str(target),
        }

    def prepare_clipboard_file(
        self, file_id: str, peer_id: str, direction: str, target_dir: str
    ) -> dict:
        """把文件准备成本地明文路径供系统剪贴板引用；明文文件直接返回原路径。"""
        row = self._get_download_file(file_id, peer_id, direction)
        if not row or not row.get("path"):
            raise DchatError("文件不存在")
        if row.get("status") != "complete" and direction != "out":
            raise DchatError("文件尚未接收完成")
        source = Path(str(row["path"]))
        if not source.is_file():
            raise DchatError("文件不存在或已被移动")
        name = sanitize_filename(str(row.get("name") or source.name))
        if not is_encrypted_file(source):
            return {
                "file_id": row.get("file_id"),
                "name": name,
                "path": str(source),
            }
        folder = Path(target_dir) / ("copy-" + secrets.token_hex(8))
        folder.mkdir(parents=True, exist_ok=True)
        target = folder / name
        try:
            with open(target, "wb") as fh:
                for block in iter_decrypted_file(source, self.node.storage_key):
                    fh.write(block)
        except Exception:
            with contextlib.suppress(OSError):
                target.unlink()
            raise
        return {
            "file_id": row.get("file_id"),
            "name": name,
            "path": str(target),
        }

    # -- HTTP 服务器 ----------------------------------------------------

    def _make_server(self, host: str, port: int, handler: type) -> ThreadingHTTPServer:
        family = socket.AF_INET6 if is_ipv6_host(host) else socket.AF_INET

        class _Server(ThreadingHTTPServer):
            address_family = family

            def handle_error(self, request: Any, client_address: Any) -> None:
                # 客户端中途断开（浏览器刷新、关页面、SSE 取消）不打印堆栈
                exc = sys.exc_info()[1]
                if isinstance(exc, (ConnectionError, TimeoutError)):
                    return
                super().handle_error(request, client_address)

        server = _Server((host, port), handler)
        server.daemon_threads = True
        return server

    def _open_server(self, handler: type) -> ThreadingHTTPServer:
        """绑定 Web 界面端口；端口被占用时随机切换端口重试，直到成功。"""
        port = self.port
        retries = 0
        while True:
            try:
                return self._make_server(self.host, port, handler)
            except OSError as exc:
                if port != 0 and is_port_unavailable_error(exc):
                    retries += 1
                    if retries > PORT_FALLBACK_RETRIES:
                        next_port = 0
                        hint = "改由系统分配"
                    else:
                        next_port = random_listen_port(exclude=port)
                        hint = f"随机切换为 {next_port}"
                    print(style(f"[Web] 端口 {port} 不可用，{hint}", "33"))
                    port = next_port
                    continue
                raise

    def start(self) -> str:
        # 安全限制：操作界面包含密码修改等敏感接口，禁止在局域网明文暴露
        if self.host not in ("127.0.0.1", "localhost", "::1"):
            print(
                style(
                    "安全限制：Web 操作界面仅允许本机访问，已强制监听 127.0.0.1",
                    "33",
                )
            )
            self.host = "127.0.0.1"
        handler = self._make_handler()
        self._server = self._open_server(handler)
        self._servers = [self._server]
        self.port = int(self._server.server_address[1])
        # 监听 :: 时补一个 IPv4 监听，否则 Windows 上 IPv4 浏览器打不开
        if self.host == "::":
            try:
                extra = self._make_server("0.0.0.0", self.port, handler)
                self._servers.append(extra)
            except OSError:
                pass
        self._thread = threading.Thread(
            target=self._server.serve_forever, name="dchat-webui", daemon=True
        )
        self._thread.start()
        for extra in self._servers[1:]:
            threading.Thread(
                target=extra.serve_forever, name="dchat-webui4", daemon=True
            ).start()
        display_host = "127.0.0.1" if self.host in ("0.0.0.0", "::", "") else self.host
        url = f"http://{format_host_for_url(display_host)}:{self.port}/?token={self.token}"
        self.url = url
        print(style(f"[Web] 操作界面：{url.split('?token=')[0]}（令牌已隐藏）", "36"))
        if self.host not in ("127.0.0.1", "localhost", "::1"):
            print(
                style(
                    f"[Web] 警告：监听 {format_host_for_url(self.host)}，局域网/公网可访问该操作界面",
                    "33",
                )
            )
        return url

    def stop(self) -> None:
        for server in list(self._servers):
            with contextlib.suppress(Exception):
                server.shutdown()
            with contextlib.suppress(Exception):
                server.server_close()
        self._servers = []
        self._server = None

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        webui = self

        class Handler(BaseHTTPRequestHandler):
            server_version = f"{APP_DISPLAY_NAME}/{APP_VERSION}"
            timeout = 60

            def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A002
                pass  # 静默访问日志

            def handle_one_request(self) -> None:
                """浏览器关闭空闲连接时不要打印 WinError 10053 之类的堆栈。"""
                try:
                    super().handle_one_request()
                except (ConnectionError, TimeoutError):
                    self.close_connection = True

            # -- 工具 --
            def _token_ok(self) -> bool:
                parsed = urlparse(self.path)
                qs = parse_qs(parsed.query)
                token = (qs.get("token") or [None])[0]
                if not token:
                    auth = self.headers.get("Authorization", "")
                    if auth.lower().startswith("bearer "):
                        parts = auth.split(None, 1)
                        token = parts[1].strip() if len(parts) > 1 else ""
                if not token:
                    return False
                try:
                    return secrets.compare_digest(token, webui.token)
                except TypeError:
                    # 非 ASCII token：compare_digest 会抛 TypeError，直接拒绝
                    return False

            def _send_json(self, obj: Any, status: int = 200) -> None:
                body = json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Content-Security-Policy", "frame-ancestors 'none'")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

            def _read_json(self) -> dict:
                try:
                    length = int(self.headers.get("Content-Length", 0) or 0)
                except (TypeError, ValueError) as exc:
                    raise DchatError("Content-Length 无效") from exc
                if length < 0:
                    raise DchatError("Content-Length 无效")
                if length > MAX_HTTP_BODY_BYTES:
                    raise DchatError("请求体过大")
                if length == 0:
                    return {}
                raw = self.rfile.read(length)
                try:
                    data = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise DchatError("请求体不是有效 JSON") from exc
                if not isinstance(data, dict):
                    raise DchatError("请求体必须是 JSON 对象")
                return data

            def _api(self, fn: Callable[[], Any]) -> None:
                try:
                    result = fn()
                except DchatError as exc:
                    self._send_json({"ok": False, "error": str(exc)}, 400)
                    return
                except Exception:  # noqa: BLE001
                    log.exception("Web API 异常")
                    self._send_json({"ok": False, "error": "服务器内部错误"}, 500)
                    return
                self._send_json({"ok": True, "data": result})

            # -- GET --
            def do_GET(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                path = parsed.path
                if path in ("/", "/index.html"):
                    return self._serve_html()
                if not self._token_ok():
                    return self._send_json({"ok": False, "error": "未授权"}, 401)
                qs = parse_qs(parsed.query)
                if path == "/api/events":
                    return self._serve_sse()
                if path == "/api/status":
                    return self._api(lambda: webui._call(webui._snapshot_status))
                if path == "/api/unread":
                    return self._api(lambda: webui._call(webui.node.unread_snapshot))
                if path == "/api/contacts":
                    return self._api(lambda: webui._call(webui._snapshot_contacts))
                if path == "/api/emojis":
                    return self._api(lambda: webui._call(webui._snapshot_emojis))
                if path == "/api/groups2":
                    return self._api(lambda: webui._call(webui._snapshot_groups2))
                if path.startswith("/api/groups2/"):
                    parts = [
                        part
                        for part in path[len("/api/groups2/") :].split("/")
                        if part
                    ]
                    if (
                        len(parts) == 4
                        and parts[1] == "messages"
                        and parts[3] == "deliveries"
                    ):
                        return self._api(
                            lambda: webui._call(
                                webui._group2_deliveries, parts[0], parts[2]
                            )
                        )
                    group_id = path[len("/api/groups2/") :]
                    return self._api(
                        lambda: webui._call(webui._snapshot_group2, group_id)
                    )
                if path.startswith("/api/contacts/"):
                    node_id = path[len("/api/contacts/") :]
                    return self._api(lambda: webui._call(webui._snapshot_contact, node_id))
                if path.startswith("/api/messages/"):
                    node_id = path[len("/api/messages/") :]
                    try:
                        limit = int((qs.get("limit") or ["50"])[0])
                    except (TypeError, ValueError):
                        limit = 50
                    limit = max(1, min(500, limit))
                    before_ts: Optional[int] = None
                    raw_before_ts = (qs.get("before_ts") or [""])[0]
                    if raw_before_ts:
                        try:
                            before_ts = int(raw_before_ts)
                        except (TypeError, ValueError):
                            before_ts = None
                    before_msg_id = (
                        (qs.get("before_id") or [""])[0] or ""
                    ).strip()[:64] or None
                    return self._api(
                        lambda: webui._call(
                            webui._snapshot_messages,
                            node_id,
                            limit,
                            before_ts,
                            before_msg_id,
                        )
                    )
                if path == "/api/peers":
                    return self._api(lambda: webui._call(webui._snapshot_peers))
                if path == "/api/offline":
                    return self._api(lambda: webui._call(webui.node.offline_status))
                if path.startswith("/api/files/") and path.endswith("/download"):
                    file_id = path[len("/api/files/") : -len("/download")]
                    peer_id = (qs.get("peer") or [""])[0]
                    inline = (qs.get("inline") or [""])[0] == "1"
                    direction = (qs.get("direction") or ["in"])[0]
                    return self._serve_download(file_id, peer_id, inline, direction)
                self._send_json({"ok": False, "error": "not found"}, 404)

            # -- POST --
            def do_POST(self) -> None:  # noqa: N802
                if not self._token_ok():
                    return self._send_json({"ok": False, "error": "未授权"}, 401)
                parsed = urlparse(self.path)
                path = parsed.path
                try:
                    payload = self._read_json()
                except DchatError as exc:
                    return self._send_json({"ok": False, "error": str(exc)}, 400)
                if path == "/api/network":
                    online = payload.get("online")
                    if not isinstance(online, bool):
                        return self._send_json(
                            {"ok": False, "error": "online 必须是布尔值"}, 400
                        )
                    return self._api(
                        lambda: webui._call(webui.node.set_online, online)
                    )
                if path == "/api/session/relogin":
                    return self._api(
                        lambda: webui._call(webui.node.relogin_session)
                    )
                if path == "/api/send":
                    def _send() -> str:
                        return webui._call(
                            webui.node.send_text,
                            str(payload.get("peer", "")),
                            str(payload.get("text", "")),
                        )
                    return self._api(_send)
                if path == "/api/emojis":
                    return self._api(
                        lambda: webui._call(
                            webui._add_emoji,
                            payload.get("name"),
                            payload.get("data"),
                        )
                    )
                if path == "/api/emojis/delete":
                    return self._api(
                        lambda: webui._call(
                            webui._delete_emoji, payload.get("id")
                        )
                    )
                if path == "/api/emojis/reorder":
                    return self._api(
                        lambda: webui._call(
                            webui._reorder_emojis, payload.get("ids")
                        )
                    )
                if path == "/api/groups2":
                    return self._api(
                        lambda: webui._call(
                            webui.node.create_group2, str(payload.get("name", ""))
                        )
                    )
                if path.startswith("/api/groups2/"):
                    parts = [
                        part
                        for part in path[len("/api/groups2/") :].split("/")
                        if part
                    ]
                    if len(parts) == 2:
                        group_id, action = parts
                        if action == "send":
                            return self._api(
                                lambda: webui._call(
                                    webui.node.send_group2_text,
                                    group_id,
                                    str(payload.get("text", "")),
                                )
                            )
                        if action == "invite":
                            return self._api(
                                lambda: webui._call(
                                    webui.node.invite_group2_member,
                                    group_id,
                                    str(payload.get("member", "")),
                                )
                            )
                        if action == "join":
                            return self._api(
                                lambda: webui._call(
                                    webui.node.join_group2, group_id
                                )
                            )
                        if action == "decline":
                            return self._api(
                                lambda: webui._call(
                                    webui.node.decline_group2, group_id
                                )
                            )
                        if action == "leave":
                            return self._api(
                                lambda: webui._call(
                                    webui.node.leave_group2, group_id
                                )
                            )
                        if action == "remove":
                            return self._api(
                                lambda: webui._call(
                                    webui.node.remove_group2_member,
                                    group_id,
                                    str(payload.get("member", "")),
                                )
                            )
                        if action == "sync":
                            return self._api(
                                lambda: webui._call(
                                    webui.node.request_group2_sync, group_id
                                )
                            )
                        if action == "mute":
                            return self._api(
                                lambda: webui._call(
                                    webui.node.set_group2_muted,
                                    group_id,
                                    bool(payload.get("muted")),
                                )
                            )
                    return self._send_json(
                        {"ok": False, "error": "not found"}, 404
                    )
                if path == "/api/messages/delete":
                    return self._api(
                        lambda: webui._call(
                            webui._delete_message,
                            str(payload.get("peer", "")),
                            str(payload.get("msg_id", "")),
                        )
                    )
                if path == "/api/files/upload":
                    return self._api(lambda: webui._upload_file_chunk(payload))
                if path == "/api/files/send":
                    def _send_file() -> dict:
                        staging, name = webui._assemble_upload(
                            str(payload.get("upload_id", ""))
                        )
                        try:
                            return webui._call(
                                webui.node.send_file,
                                str(payload.get("peer", "")),
                                str(staging),
                                name,
                                True,
                            )
                        except Exception:
                            with contextlib.suppress(OSError):
                                staging.unlink()
                            raise
                    return self._api(_send_file)
                if path == "/api/files/cancel":
                    return self._api(
                        lambda: webui._call(
                            webui.node.cancel_file_send,
                            str(payload.get("peer", "")),
                            str(payload.get("file_id", "")),
                        )
                    )
                if path == "/api/files/paste":
                    def _send_pasted() -> dict:
                        base = (webui.data_dir / "files" / ".paste").resolve()
                        target = Path(str(payload.get("path", ""))).resolve()
                        base_prefix = os.path.normcase(str(base)) + os.sep
                        if (
                            not os.path.normcase(str(target)).startswith(base_prefix)
                            or not target.is_file()
                        ):
                            raise DchatError("粘贴文件路径无效")
                        return webui._call(
                            webui.node.send_file,
                            str(payload.get("peer", "")),
                            str(target),
                            target.name,
                            True,
                        )
                    return self._api(_send_pasted)
                if path == "/api/peers":
                    def _add() -> dict:
                        nid = webui._call(webui.node.add_peer, str(payload.get("endpoint", "")))
                        return {"node_id": nid}
                    return self._api(_add)
                if path == "/api/contacts":
                    def _add_contact_by_id() -> dict:
                        return webui._call(
                            webui.node.add_contact_by_id,
                            str(payload.get("node_id", "")),
                            str(payload.get("endpoint", "") or "") or None,
                            str(payload.get("alias", "") or "") or None,
                        )
                    return self._api(_add_contact_by_id)
                if path == "/api/contacts/by-key":
                    def _add_contact_by_key() -> dict:
                        return webui._call(
                            webui.node.add_contact_with_keys,
                            str(payload.get("identity", "")),
                            str(payload.get("node_id", "") or "") or None,
                            str(payload.get("alias", "") or "") or None,
                        )
                    return self._api(_add_contact_by_key)
                if path == "/api/avatar":
                    def _set_avatar() -> dict:
                        return webui._call(
                            webui.node.set_avatar, str(payload.get("avatar", ""))
                        )
                    return self._api(_set_avatar)
                if path == "/api/unread/clear":
                    def _clear_unread() -> dict:
                        return webui._call(
                            webui.node.clear_unread,
                            str(payload.get("peer", "")),
                        )
                    return self._api(_clear_unread)
                if path == "/api/notifications/mute":
                    def _mute_all() -> dict:
                        return webui._call(
                            webui.node.set_notification_muted,
                            config_bool(payload.get("muted", False), False),
                        )
                    return self._api(_mute_all)
                if path == "/api/settings/own-data":
                    return self._api(
                        lambda: webui._call(
                            webui.node.set_own_data_only,
                            config_bool(payload.get("enabled", False), False),
                        )
                    )
                if path == "/api/theme":
                    def _theme() -> dict:
                        return webui._call(
                            webui.node.set_theme_mode, str(payload.get("theme", ""))
                        )
                    return self._api(_theme)
                if path == "/api/offline/settings":
                    return self._api(
                        lambda: webui._call(webui.node.set_offline_settings, payload)
                    )
                if path == "/api/offline/sync":
                    return self._api(
                        lambda: webui._call(
                            webui.node.trigger_offline_sync,
                            str(payload.get("peer") or "") or None,
                        )
                    )
                if path == "/api/offline/purge":
                    return self._api(
                        lambda: webui._call(
                            webui.node.clear_offline_data,
                            str(payload.get("peer") or "") or None,
                        )
                    )
                if path == "/api/identity/password":
                    def _change_pwd() -> dict:
                        return change_identity_password(
                            webui.data_dir,
                            str(payload.get("old_password", "")),
                            str(payload.get("new_password", "")),
                        )
                    return self._api(_change_pwd)
                if path.startswith("/api/contacts/") and path.endswith("/mute"):
                    node_id = path[len("/api/contacts/") : -len("/mute")]
                    def _mute_contact() -> dict:
                        return webui._call(
                            webui.node.set_contact_muted,
                            node_id,
                            config_bool(payload.get("muted", False), False),
                        )
                    return self._api(_mute_contact)
                if path.startswith("/api/contacts/") and path.endswith("/delete"):
                    node_id = path[len("/api/contacts/") : -len("/delete")]
                    def _delete_contact() -> dict:
                        return webui._call(webui.node.remove_contact, node_id)
                    return self._api(_delete_contact)
                if path.startswith("/api/peers/") and path.endswith("/delete"):
                    node_id = path[len("/api/peers/") : -len("/delete")]
                    def _delete_peer() -> dict:
                        return webui._call(webui.node.remove_peer, node_id)
                    return self._api(_delete_peer)
                if path.startswith("/api/contacts/") and path.endswith("/alias"):
                    node_id = path[len("/api/contacts/") : -len("/alias")]
                    def _alias() -> dict:
                        webui._call(webui._set_alias, node_id, str(payload.get("alias", "")).strip())
                        return {"node_id": node_id}
                    return self._api(_alias)
                if path.startswith("/api/contacts/") and path.endswith("/verify"):
                    node_id = path[len("/api/contacts/") : -len("/verify")]
                    def _verify() -> dict:
                        return webui._call(webui._verify, node_id, str(payload.get("fingerprint", "")))
                    return self._api(_verify)
                self._send_json({"ok": False, "error": "not found"}, 404)

            # -- 页面 --
            def _serve_html(self) -> None:
                body = WEB_UI_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-cache")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Content-Security-Policy", "frame-ancestors 'none'")
                self.end_headers()
                self.wfile.write(body)

            def _serve_download(
                self, file_id: str, peer_id: str, inline: bool = False,
                direction: str = "in",
            ) -> None:
                """只允许下载保存在数据目录 files/ 下的文件。"""
                try:
                    row = webui._call(
                        webui._get_download_file, file_id, peer_id, direction
                    )
                except Exception:  # noqa: BLE001
                    return self._send_json({"ok": False, "error": "服务器内部错误"}, 500)
                if not row or not row.get("path"):
                    return self._send_json({"ok": False, "error": "文件不存在"}, 404)
                # 接收文件必须已完成；发送方本地副本在发送中也允许预览
                if row.get("status") != "complete" and direction != "out":
                    return self._send_json({"ok": False, "error": "文件不存在"}, 404)
                base = (webui.data_dir / "files").resolve()
                try:
                    target = Path(row["path"]).resolve()
                except OSError:
                    return self._send_json({"ok": False, "error": "文件不存在"}, 404)
                if (
                    not str(target).startswith(str(base) + os.sep)
                    or not target.is_file()
                ):
                    return self._send_json({"ok": False, "error": "文件不存在"}, 404)
                try:
                    size = int(row.get("size") or 0)
                    name = str(row.get("name") or "file")
                    suffix = Path(name).suffix.lower()
                    mime = INLINE_MEDIA_MIME_TYPES.get(suffix) if inline else None
                    if mime and mime.startswith("image/") and not image_preview_allowed(
                        target, name, webui.node.storage_key
                    ):
                        body = IMAGE_PLACEHOLDER_SVG.encode("utf-8")
                        self.send_response(200)
                        self.send_header(
                            "Content-Type", "image/svg+xml; charset=utf-8"
                        )
                        self.send_header("Content-Length", str(len(body)))
                        self.send_header(
                            "Content-Disposition",
                            "inline; filename*=UTF-8''placeholder.svg",
                        )
                        self.send_header("X-Content-Type-Options", "nosniff")
                        self.send_header("Cache-Control", "no-store")
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", mime or "application/octet-stream")
                    self.send_header("Content-Length", str(size))
                    self.send_header(
                        "Content-Disposition",
                        ("inline" if mime else "attachment")
                        + "; filename*=UTF-8''"
                        + quote(name, safe=""),
                    )
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    for block in iter_decrypted_file(
                        target, webui.node.storage_key
                    ):
                        self.wfile.write(block)
                except (
                    BrokenPipeError,
                    ConnectionResetError,
                    OSError,
                    DchatError,
                ):
                    pass

            # -- SSE --
            def _serve_sse(self) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.send_header("X-Accel-Buffering", "no")
                self.end_headers()
                q: "queue.Queue[str]" = queue.Queue(maxsize=MAX_SSE_QUEUE_ITEMS)
                with webui._lock:
                    webui._sse_queues.add(q)
                try:
                    snap = webui._call(webui._snapshot_status)
                    init = {"kind": "snapshot", "status": snap, "ts_ms": now_ms()}
                    self.wfile.write(
                        f"data: {json.dumps(init, ensure_ascii=False)}\n\n".encode("utf-8")
                    )
                    self.wfile.flush()
                except Exception:
                    pass
                try:
                    while True:
                        try:
                            data = q.get(timeout=15)
                        except queue.Empty:
                            self.wfile.write(b": keepalive\n\n")
                            self.wfile.flush()
                            continue
                        self.wfile.write(f"data: {data}\n\n".encode("utf-8"))
                        self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                finally:
                    with webui._lock:
                        webui._sse_queues.discard(q)

        return Handler


# ---------------------------------------------------------------------------
# 内置桌面窗口（PySide6 + QtWebEngine）
# ---------------------------------------------------------------------------

QT_PACKAGE_HINT = "python -m pip install PySide6"


def load_qt_gui_modules() -> Optional[dict[str, Any]]:
    """惰性加载 PySide6；未安装时返回 None，CLI 与 HTTP 模式继续可用。"""
    # 语音条走 Web Audio：QtWebEngine 默认按 Chromium 自动播放策略挂起
    # AudioContext，录音时 ScriptProcessor 就收不到数据，这里放开为免手势。
    _flags = os.environ.get("QTWEBENGINE_CHROMIUM_FLAGS", "")
    if "--autoplay-policy" not in _flags:
        os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = (
            _flags + " --autoplay-policy=no-user-gesture-required"
        ).strip()
    # Windows 虚拟显示器/混合显卡下，极少数环境会白闪。默认使用硬件合成保证帧率；
    # 如果仍出现整窗白闪，设置 FOC_WEBENGINE_COMPAT=1 可改用软件合成。
    if (
        sys.platform == "win32"
        and os.environ.get("FOC_WEBENGINE_COMPAT") == "1"
    ):
        flags = os.environ.get("QTWEBENGINE_CHROMIUM_FLAGS", "")
        if "--disable-gpu" not in flags and "--disable-gpu-compositing" not in flags:
            os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = (
                flags + " --disable-gpu-compositing"
            ).strip()
    try:
        from PySide6 import QtCore, QtGui, QtWidgets
        from PySide6.QtWebChannel import QWebChannel
        from PySide6.QtWebEngineCore import (
            QWebEnginePage,
            QWebEngineScript,
            QWebEngineSettings,
            QWebEngineUrlRequestJob,
            QWebEngineUrlScheme,
            QWebEngineUrlSchemeHandler,
        )
        try:
            # Qt 6.8+ 的新权限 API；旧版本没有时退回 featurePermissionRequested
            from PySide6.QtWebEngineCore import QWebEnginePermission
        except Exception:  # noqa: BLE001
            QWebEnginePermission = None
        from PySide6.QtWebEngineWidgets import QWebEngineView
    except Exception:  # noqa: BLE001 - 依赖缺失或 Qt 动态库异常都退回无窗口模式
        return None
    return {
        "QtCore": QtCore,
        "QtGui": QtGui,
        "QtWidgets": QtWidgets,
        "QWebChannel": QWebChannel,
        "QWebEnginePage": QWebEnginePage,
        "QWebEnginePermission": QWebEnginePermission,
        "QWebEngineScript": QWebEngineScript,
        "QWebEngineSettings": QWebEngineSettings,
        "QWebEngineUrlRequestJob": QWebEngineUrlRequestJob,
        "QWebEngineUrlScheme": QWebEngineUrlScheme,
        "QWebEngineUrlSchemeHandler": QWebEngineUrlSchemeHandler,
        "QWebEngineView": QWebEngineView,
    }


def load_qwebchannel_source(QtCore: Any) -> str:
    """读取 Qt 内置的 qwebchannel.js，用于注入桌面窗口页面。"""
    qfile = QtCore.QFile(":/qtwebchannel/qwebchannel.js")
    if not qfile.open(QtCore.QIODevice.OpenModeFlag.ReadOnly):
        return ""
    try:
        return bytes(qfile.readAll()).decode("utf-8")
    finally:
        qfile.close()


def register_desktop_scheme(qt: dict[str, Any]) -> None:
    """注册进程内的 dchat-file:// scheme；不会写入系统注册表。"""
    scheme_cls = qt.get("QWebEngineUrlScheme")
    if scheme_cls is None:
        return
    try:
        scheme = scheme_cls(b"dchat-file")
        scheme.setSyntax(scheme_cls.Syntax.Host)
        scheme.setFlags(
            scheme_cls.Flag.SecureScheme
            | scheme_cls.Flag.LocalScheme
            | scheme_cls.Flag.CorsEnabled
        )
        scheme_cls.registerScheme(scheme)
    except Exception:
        # 重复注册或 Qt 版本差异时忽略，窗口仍可回退到 HTTP 模式
        return


def build_desktop_icon(qt: dict[str, Any]) -> Any:
    """用 QPainter 生成应用图标：黑底白字，矢量绘制，不依赖系统字体。"""
    QtCore = qt["QtCore"]
    QtGui = qt["QtGui"]
    pixmap = QtGui.QPixmap(64, 64)
    pixmap.fill(QtCore.Qt.GlobalColor.transparent)
    painter = QtGui.QPainter(pixmap)
    try:
        painter.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing, True)
        painter.setPen(QtCore.Qt.PenStyle.NoPen)
        painter.setBrush(QtGui.QColor("#000000"))
        painter.drawRoundedRect(QtCore.QRectF(4, 4, 56, 56), 15, 15)
        # 白色字母 F：竖笔 + 上横笔 + 中横笔
        painter.setBrush(QtGui.QColor("#ffffff"))
        painter.drawRoundedRect(QtCore.QRectF(21, 17, 9, 30), 2, 2)
        painter.drawRoundedRect(QtCore.QRectF(21, 17, 25, 9), 2, 2)
        painter.drawRoundedRect(QtCore.QRectF(21, 29, 19, 8), 2, 2)
    finally:
        painter.end()
    return QtGui.QIcon(pixmap)


def make_qt_password_provider(qt: dict[str, Any]) -> Callable[[str], Optional[str]]:
    """桌面模式下的密码输入框：无控制台时也能完成身份解锁。"""
    QtWidgets = qt["QtWidgets"]

    def ask(prompt: str) -> Optional[str]:
        text, ok = QtWidgets.QInputDialog.getText(
            None,
            f"{APP_DISPLAY_NAME} 身份密码",
            prompt,
            QtWidgets.QLineEdit.EchoMode.Password,
        )
        return text if ok else None

    return ask


def format_notification_preview(event: dict) -> tuple[str, str]:
    """把新消息事件转成系统通知的标题与正文。"""
    node_id = str(event.get("node_id") or "")
    alias = sanitize_terminal(str(event.get("alias") or "")).strip()
    title = f"新消息 · {alias or short_node(node_id)}"
    file_info = event.get("file")
    if isinstance(file_info, dict) and file_info.get("name"):
        body = f"收到文件：{sanitize_terminal(str(file_info['name']))}"
    else:
        body = sanitize_terminal(
            emoji_preview_text(str(event.get("text") or ""))
        )
        body = " ".join(body.split())  # 折叠换行与连续空白
        if not body:
            body = "（空消息）"
    if len(body) > 120:
        body = body[:119] + "…"
    return title, body


def _is_same_origin(target: Any, scheme: str, host: str, port: int) -> bool:
    target_port = target.port()
    if target_port <= 0:
        target_port = 443 if target.scheme().lower() == "https" else 80
    return (
        target.scheme().lower() == scheme
        and (target.host() or "").lower() == host
        and target_port == port
    )


def build_avatar_pixmap(qt: dict[str, Any], avatar: str, label: str) -> Any:
    """把联系人头像转成圆形图标；无头像时生成首字母默认头像。"""
    QtCore = qt["QtCore"]
    QtGui = qt["QtGui"]
    size = AVATAR_RENDER_SIZE
    pixmap = QtGui.QPixmap(size, size)
    pixmap.fill(QtCore.Qt.GlobalColor.transparent)
    painter = QtGui.QPainter(pixmap)
    try:
        painter.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing, True)
        clip = QtGui.QPainterPath()
        clip.addEllipse(QtCore.QRectF(0, 0, size, size))
        painter.setClipPath(clip)
        image = QtGui.QImage()
        b64_text = avatar_base64_from_data_url(avatar) if avatar else ""
        if not b64_text and avatar and not avatar.startswith("data:"):
            b64_text = avatar.strip()
        if b64_text:
            try:
                raw_avatar = b64d(b64_text)
                # 先按文件头限尺寸，避免把压缩炸弹直接交给 Qt 解码；正常图片再渲染成 80x80
                if avatar_dimensions_ok(raw_avatar):
                    image.loadFromData(raw_avatar)
            except Exception:  # noqa: BLE001 - 坏头像按默认头像处理
                image = QtGui.QImage()
        if not image.isNull():
            scaled = image.scaled(
                size,
                size,
                QtCore.Qt.AspectRatioMode.KeepAspectRatioByExpanding,
                QtCore.Qt.TransformationMode.SmoothTransformation,
            )
            x = max(0, (scaled.width() - size) // 2)
            y = max(0, (scaled.height() - size) // 2)
            painter.drawImage(0, 0, scaled, x, y, size, size)
        else:
            # 与 Web UI 的默认头像一致：浅灰蓝底 + 主题蓝首字母
            painter.fillRect(0, 0, size, size, QtGui.QColor("#eff0f1"))
            text = (label or "?").strip()
            font = painter.font()
            font.setBold(True)
            font.setPixelSize(34)
            painter.setFont(font)
            painter.setPen(QtGui.QColor("#1f2328"))
            painter.drawText(
                pixmap.rect(),
                QtCore.Qt.AlignmentFlag.AlignCenter,
                (text[:1].upper() if text else "?"),
            )
        painter.setClipping(False)
        painter.setBrush(QtCore.Qt.BrushStyle.NoBrush)
        painter.setPen(QtGui.QPen(QtGui.QColor("#dfe6f0"), 1))
        painter.drawEllipse(QtCore.QRectF(1, 1, size - 2, size - 2))
    finally:
        painter.end()
    return pixmap


_WIN_FRAME_API: Optional[dict[str, Any]] = None


def _win_frame_api() -> Optional[dict[str, Any]]:
    """缓存 Win32 自定义原生边框所需的类型与函数。"""
    global _WIN_FRAME_API
    if _WIN_FRAME_API is not None:
        return _WIN_FRAME_API or None
    if sys.platform != "win32":
        _WIN_FRAME_API = {}
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class MONITORINFO(ctypes.Structure):
            _fields_ = [
                ("cbSize", wintypes.DWORD),
                ("rcMonitor", wintypes.RECT),
                ("rcWork", wintypes.RECT),
                ("dwFlags", wintypes.DWORD),
            ]

        class MINMAXINFO(ctypes.Structure):
            _fields_ = [
                ("ptReserved", wintypes.POINT),
                ("ptMaxSize", wintypes.POINT),
                ("ptMaxPosition", wintypes.POINT),
                ("ptMinTrackSize", wintypes.POINT),
                ("ptMaxTrackSize", wintypes.POINT),
            ]

        class NCCALCSIZE_PARAMS(ctypes.Structure):
            _fields_ = [
                ("rgrc", wintypes.RECT * 3),
                ("lppos", ctypes.c_void_p),
            ]

        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.MonitorFromWindow.restype = ctypes.c_void_p
        user32.MonitorFromWindow.argtypes = [wintypes.HWND, wintypes.DWORD]
        user32.IsZoomed.restype = wintypes.BOOL
        user32.IsZoomed.argtypes = [wintypes.HWND]
        user32.IsWindow.restype = wintypes.BOOL
        user32.IsWindow.argtypes = [wintypes.HWND]
        user32.GetMonitorInfoW.restype = wintypes.BOOL
        user32.GetMonitorInfoW.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(MONITORINFO),
        ]
        user32.ScreenToClient.argtypes = [
            wintypes.HWND,
            ctypes.POINTER(wintypes.POINT),
        ]
        user32.GetClientRect.restype = wintypes.BOOL
        user32.GetClientRect.argtypes = [
            wintypes.HWND,
            ctypes.POINTER(wintypes.RECT),
        ]
        user32.GetWindowLongW.restype = ctypes.c_long
        user32.GetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int]
        user32.SetWindowLongW.restype = ctypes.c_long
        user32.SetWindowLongW.argtypes = [
            wintypes.HWND,
            ctypes.c_int,
            ctypes.c_long,
        ]
        user32.SetWindowPos.restype = wintypes.BOOL
        user32.SetWindowPos.argtypes = [
            wintypes.HWND,
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.UINT,
        ]
        _WIN_FRAME_API = {
            "ctypes": ctypes,
            "wintypes": wintypes,
            "user32": user32,
            "MONITORINFO": MONITORINFO,
            "MINMAXINFO": MINMAXINFO,
            "NCCALCSIZE_PARAMS": NCCALCSIZE_PARAMS,
            "border": 7,
        }
        return _WIN_FRAME_API
    except Exception:  # noqa: BLE001
        _WIN_FRAME_API = {}
        return None


def apply_native_window_frame(window: Any) -> None:
    """保留 WS_THICKFRAME/WS_CAPTION，使阴影与原生窗口动画不丢失。"""
    api = _win_frame_api()
    if api is None:
        return
    try:
        ctypes = api["ctypes"]
        wintypes = api["wintypes"]
        user32 = api["user32"]
        hwnd_value = getattr(window, "_dchat_hwnd", None)
        if hwnd_value is None:
            return
        hwnd = wintypes.HWND(int(hwnd_value))
        style = user32.GetWindowLongW(hwnd, -16) & 0xFFFFFFFF
        desired = (
            style
            | 0x00040000  # WS_THICKFRAME
            | 0x00C00000  # WS_CAPTION
            | 0x00080000  # WS_SYSMENU
            | 0x00020000  # WS_MINIMIZEBOX
            | 0x00010000  # WS_MAXIMIZEBOX
        )
        if desired != style:
            user32.SetWindowLongW(hwnd, -16, desired)
        user32.SetWindowPos(
            hwnd,
            None,
            0,
            0,
            0,
            0,
            0x0001 | 0x0002 | 0x0004 | 0x0010 | 0x0020,
        )
    except Exception:  # noqa: BLE001
        pass


def handle_native_window_message(
    window: Any, message: Any
) -> Optional[tuple[bool, int]]:
    """去掉原生标题栏但保留厚边框：WM_NCCALCSIZE + 边缘拖拽 + 最大化工作区。"""
    api = _win_frame_api()
    if api is None:
        return None
    try:
        ctypes = api["ctypes"]
        wintypes = api["wintypes"]
        user32 = api["user32"]
        msg = wintypes.MSG.from_address(int(message))
        hwnd_value = getattr(window, "_dchat_hwnd", None)
        if hwnd_value is None:
            return None
        if not user32.IsWindow(wintypes.HWND(int(hwnd_value))):
            if not getattr(window, "_dchat_shown", False):
                return None
            hwnd_value = int(window.winId())
            window._dchat_hwnd = hwnd_value  # type: ignore[attr-defined]
        hwnd = wintypes.HWND(int(hwnd_value))
        if msg.message == 0x0083:  # WM_NCCALCSIZE
            if msg.wParam:
                params = api["NCCALCSIZE_PARAMS"].from_address(msg.lParam)
                client = params.rgrc[0]
                monitor = user32.MonitorFromWindow(hwnd, 2)
                if monitor:
                    mi = api["MONITORINFO"]()
                    mi.cbSize = ctypes.sizeof(mi)
                    if user32.GetMonitorInfoW(monitor, ctypes.byref(mi)):
                        work = mi.rcWork
                        work_width = work.right - work.left
                        work_height = work.bottom - work.top
                        width = client.right - client.left
                        height = client.bottom - client.top
                        if (
                            user32.IsZoomed(hwnd)
                            or (width >= work_width and height >= work_height)
                        ):
                            ctypes.memmove(
                                ctypes.addressof(params.rgrc[0]),
                                ctypes.byref(work),
                                ctypes.sizeof(wintypes.RECT),
                            )
                return True, 0
        elif msg.message == 0x0084:  # WM_NCHITTEST
            if getattr(window, "_dchat_maximized", False):
                return True, 1  # HTCLIENT
            x = ctypes.c_short(msg.lParam & 0xFFFF).value
            y = ctypes.c_short((msg.lParam >> 16) & 0xFFFF).value
            point = wintypes.POINT(x, y)
            user32.ScreenToClient(hwnd, ctypes.byref(point))
            rect = wintypes.RECT()
            user32.GetClientRect(hwnd, ctypes.byref(rect))
            border = int(api["border"])
            left = point.x < border
            right = point.x >= rect.right - border
            top = point.y < border
            bottom = point.y >= rect.bottom - border
            if left and top:
                return True, 13  # HTTOPLEFT
            if right and top:
                return True, 14  # HTTOPRIGHT
            if left and bottom:
                return True, 16  # HTBOTTOMLEFT
            if right and bottom:
                return True, 17  # HTBOTTOMRIGHT
            if left:
                return True, 10  # HTLEFT
            if right:
                return True, 11  # HTRIGHT
            if top:
                return True, 12  # HTTOP
            if bottom:
                return True, 15  # HTBOTTOM
            return True, 1  # HTCLIENT
    except Exception:  # noqa: BLE001
        return None
    return None


def create_desktop_window(
    qt: dict[str, Any],
    url: str,
    on_quit: Callable[[], None],
    notify_queue: Optional["queue.Queue[dict]"] = None,
    theme: Optional[str] = None,
    data_dir: Optional[Path] = None,
    webui: Any = None,
) -> Any:
    """创建主窗口：内嵌 QtWebEngine 渲染本地界面，关闭时最小化到托盘。"""
    QtCore = qt["QtCore"]
    QtGui = qt["QtGui"]
    QtWidgets = qt["QtWidgets"]
    QWebEnginePage = qt["QWebEnginePage"]
    QWebEngineView = qt["QWebEngineView"]
    QWebEnginePermission = qt.get("QWebEnginePermission")

    theme_mode = (theme or "").strip().lower()
    if not theme_mode:
        with contextlib.suppress(Exception):
            app = QtWidgets.QApplication.instance()
            if app is not None:
                value = app.property("dchatTheme")
                if isinstance(value, str):
                    theme_mode = value.strip().lower()
    dark = theme_mode == "dark"
    if theme_mode not in ("dark", "light"):
        with contextlib.suppress(Exception):
            hints = QtGui.QGuiApplication.styleHints()
            dark = hints.colorScheme() == QtCore.Qt.ColorScheme.Dark
    window_bg = "#0f1115" if dark else "#f4f4f5"

    parsed = urlparse(url)
    allowed_scheme = parsed.scheme.lower()
    allowed_host = (parsed.hostname or "").lower()
    allowed_port = parsed.port or (443 if allowed_scheme == "https" else 80)
    icon = build_desktop_icon(qt)
    state = {"quitting": False, "tray_hint": False}

    class LocalPage(QWebEnginePage):
        """只允许访问本地 Web UI，拦截外部链接和弹出窗口。"""

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            # QtWebEngine 不像浏览器那样弹麦克风授权框：不主动响应这个信号的话，
            # getUserMedia() 会一直挂着（语音条永远停在「正在准备麦克风」）。
            # 新旧两套 API 都接上：Qt 6.8+ 主要走 permissionRequested。
            self.featurePermissionRequested.connect(self._on_feature_permission)
            if hasattr(self, "permissionRequested"):
                with contextlib.suppress(Exception):
                    self.permissionRequested.connect(self._on_permission_requested)

        def _on_feature_permission(self, origin: Any, feature: Any) -> None:
            """只放行本地页面的话筒；摄像头、通知等其余特性继续拒绝。"""
            page_origin = getattr(self, "_dchat_origin", None)
            trusted = False
            if page_origin is not None:
                with contextlib.suppress(Exception):
                    trusted = _is_same_origin(origin, *page_origin)
            granted = (
                trusted and feature == QWebEnginePage.Feature.MediaAudioCapture
            )
            self.setFeaturePermission(
                origin,
                feature,
                QWebEnginePage.PermissionPolicy.PermissionGrantedByUser
                if granted
                else QWebEnginePage.PermissionPolicy.PermissionDeniedByUser,
            )

        def _on_permission_requested(self, permission: Any) -> None:
            """Qt 6.8+ 的权限请求：只放行本地页面的话筒。"""
            granted = False
            with contextlib.suppress(Exception):
                page_origin = getattr(self, "_dchat_origin", None)
                trusted = (
                    page_origin is not None
                    and _is_same_origin(permission.origin(), *page_origin)
                )
                is_mic = (
                    QWebEnginePermission is not None
                    and permission.permissionType()
                    == QWebEnginePermission.PermissionType.MediaAudioCapture
                )
                granted = bool(trusted and is_mic)
            with contextlib.suppress(Exception):
                if granted:
                    permission.grant()
                else:
                    permission.deny()

        def acceptNavigationRequest(  # noqa: N802
            self, target: Any, nav_type: Any, is_main_frame: bool
        ) -> bool:
            origin = getattr(self, "_dchat_origin", None)
            if is_main_frame and origin is not None:
                if target.scheme().lower() != "about" and not _is_same_origin(
                    target, *origin
                ):
                    return False
            return super().acceptNavigationRequest(target, nav_type, is_main_frame)

        def createWindow(self, _window_type: Any) -> None:  # noqa: N802
            return None

        def javaScriptConsoleMessage(  # noqa: N802
            self, _level: Any, _message: str, _line: int, _source: str
        ) -> None:
            pass  # 静默页面控制台日志，避免污染终端输出

    class ZoomLock(QtCore.QObject):
        """禁止修改页面缩放：拦截 Ctrl+滚轮、Ctrl+加减和触控板捏合。"""

        def eventFilter(self, obj: Any, event: Any) -> bool:  # noqa: N802
            etype = event.type()
            if etype == QtCore.QEvent.Type.Wheel:
                mods = event.modifiers()
                if mods & (
                    QtCore.Qt.KeyboardModifier.ControlModifier
                    | QtCore.Qt.KeyboardModifier.MetaModifier
                ):
                    return True
            elif (
                etype == QtCore.QEvent.Type.KeyPress
                or etype == QtCore.QEvent.Type.ShortcutOverride
            ):
                mods = event.modifiers()
                if mods & (
                    QtCore.Qt.KeyboardModifier.ControlModifier
                    | QtCore.Qt.KeyboardModifier.MetaModifier
                ):
                    if event.key() in (
                        QtCore.Qt.Key.Key_Plus,
                        QtCore.Qt.Key.Key_Equal,
                        QtCore.Qt.Key.Key_Minus,
                        QtCore.Qt.Key.Key_Underscore,
                        QtCore.Qt.Key.Key_0,
                    ):
                        return True
            elif etype == QtCore.QEvent.Type.NativeGesture:
                with contextlib.suppress(Exception):
                    if (
                        event.gestureType()
                        == QtCore.Qt.NativeGestureType.ZoomNativeGesture
                    ):
                        return True
            return super().eventFilter(obj, event)

    class MainWindow(QtWidgets.QMainWindow):
        def showEvent(self, event: Any) -> None:  # noqa: N802
            self._dchat_shown = True  # type: ignore[attr-defined]
            with contextlib.suppress(Exception):
                self._dchat_hwnd = int(self.winId())  # type: ignore[attr-defined]
                apply_native_window_frame(self)
            super().showEvent(event)

        def nativeEvent(self, event_type: Any, message: Any) -> Any:  # noqa: N802
            handled = handle_native_window_message(self, message)
            if handled is not None:
                return handled
            return super().nativeEvent(event_type, message)

        def changeEvent(self, event: Any) -> None:  # noqa: N802
            state_event = getattr(self, "_dchat_window_state_event", None)
            if state_event is not None and event.type() == state_event:
                callback = getattr(self, "_dchat_state_changed", None)
                if callback is not None:
                    callback()
            super().changeEvent(event)

        def toggle_maximize(self) -> None:
            if self.isMaximized():
                self.showNormal()
            else:
                self.showMaximized()

        def closeEvent(self, event: Any) -> None:  # noqa: N802
            ui_state = getattr(self, "_dchat_state", None)
            quit_cb = getattr(self, "_dchat_request_quit", None)
            tray_icon = getattr(self, "_dchat_tray", None)
            if ui_state is None or quit_cb is None:
                super().closeEvent(event)
                return
            if tray_icon is not None and not ui_state["quitting"]:
                event.ignore()
                self.hide()
                if not ui_state["tray_hint"]:
                    ui_state["tray_hint"] = True
                    tray_icon.showMessage(
                        APP_DISPLAY_NAME,
                        "程序已最小化到系统托盘，双击图标可恢复窗口",
                        self.windowIcon(),
                        4000,
                    )
                return
            quit_cb()
            event.accept()

    window = MainWindow()
    window.setWindowTitle(f"{APP_DISPLAY_NAME} — {APP_FULL_NAME}")
    window.setWindowIcon(icon)
    window.resize(1200, 800)
    window.setMinimumSize(960, 620)
    window._dchat_state = state  # type: ignore[attr-defined]
    window._dchat_tray = None  # type: ignore[attr-defined]
    screen = QtGui.QGuiApplication.primaryScreen()
    if screen is not None:
        area = screen.availableGeometry()
        window.move(
            area.x() + max(0, (area.width() - window.width()) // 2),
            area.y() + max(0, (area.height() - window.height()) // 2),
        )
    # 保留原生厚边框：系统阴影、最小化/最大化动画、贴边分屏都由 Windows 提供
    window._dchat_hwnd = int(window.winId())  # type: ignore[attr-defined]
    window._dchat_maximized = False  # type: ignore[attr-defined]
    apply_native_window_frame(window)
    # Windows 11：圆角
    if sys.platform == "win32":
        with contextlib.suppress(Exception):
            import ctypes

            preference = ctypes.c_int(2)  # DWMWCP_ROUND
            ctypes.windll.dwmapi.DwmSetWindowAttribute(
                int(window.winId()),
                33,
                ctypes.byref(preference),
                ctypes.sizeof(preference),
            )

    central = QtWidgets.QWidget(window)
    central.setObjectName("dchatCentral")
    central.setMouseTracking(True)
    central.setAutoFillBackground(False)
    central.setStyleSheet(f"QWidget#dchatCentral {{ background: {window_bg}; }}")
    outer = QtWidgets.QVBoxLayout(central)
    outer.setContentsMargins(0, 0, 0, 0)
    outer.setSpacing(0)

    view = QWebEngineView(central)
    # 页面自绘全部像素；避免 Qt 在窗口缩放时先擦成白底造成整窗白闪
    with contextlib.suppress(Exception):
        view.setAttribute(QtCore.Qt.WidgetAttribute.WA_OpaquePaintEvent, True)
        view.setAutoFillBackground(False)
    # 启用滚轮平滑滚动动画，避免聊天记录滚动一格一格跳跃
    with contextlib.suppress(Exception):
        view.settings().setAttribute(
            qt["QWebEngineSettings"].WebAttribute.ScrollAnimatorEnabled, True
        )
    page = LocalPage(view)
    page._dchat_origin = (allowed_scheme, allowed_host, allowed_port)  # type: ignore[attr-defined]
    # 页面加载/缩放时露出的是页面底色而不是默认白色
    with contextlib.suppress(Exception):
        page.setBackgroundColor(QtGui.QColor(window_bg))

    if webui is not None:
        UrlRequestJob = qt["QWebEngineUrlRequestJob"]

        class LocalFileHandler(qt["QWebEngineUrlSchemeHandler"]):
            """为 dchat-file://dchat/files/... 提供解密后的内联图片。"""

            def requestStarted(self, job: Any) -> None:  # noqa: N802
                try:
                    target_url = job.requestUrl()
                    if (target_url.host() or "").lower() != "dchat":
                        job.fail(UrlRequestJob.Error.UrlNotFound)
                        return
                    if target_url.path() in ("/", "/index.html"):
                        html_body = WEB_UI_HTML.encode("utf-8")
                        html_buffer = QtCore.QBuffer(job)
                        html_buffer.setData(html_body)
                        html_buffer.open(QtCore.QIODevice.OpenModeFlag.ReadOnly)
                        job.reply(b"text/html; charset=utf-8", html_buffer)
                        return
                    if not target_url.path().startswith("/files/"):
                        job.fail(UrlRequestJob.Error.UrlNotFound)
                        return
                    qs = parse_qs(target_url.query())
                    file_id = target_url.path()[len("/files/") :]
                    peer_id = (qs.get("peer") or [""])[0]
                    direction = (qs.get("direction") or ["in"])[0]
                    row = webui._call(
                        webui._get_download_file, file_id, peer_id, direction
                    )
                    if not row or not row.get("path"):
                        job.fail(UrlRequestJob.Error.UrlNotFound)
                        return
                    if row.get("status") != "complete" and direction != "out":
                        job.fail(UrlRequestJob.Error.UrlNotFound)
                        return
                    base = (Path(webui.data_dir) / "files").resolve()
                    source = Path(row["path"]).resolve()
                    if (
                        not str(source).startswith(str(base) + os.sep)
                        or not source.is_file()
                    ):
                        job.fail(UrlRequestJob.Error.UrlNotFound)
                        return
                    name = str(row.get("name") or "file")
                    # 语音条与视频也走这个 scheme：原先只认图片，.wav 会被判 404
                    mime = INLINE_MEDIA_MIME_TYPES.get(Path(name).suffix.lower())
                    if not mime:
                        job.fail(UrlRequestJob.Error.UrlNotFound)
                        return
                    body = b""
                    if mime.startswith("image/"):
                        if image_preview_allowed(source, name, webui.node.storage_key):
                            chunks: list[bytes] = []
                            total = 0
                            for block in iter_decrypted_file(
                                source, webui.node.storage_key
                            ):
                                total += len(block)
                                if total > MAX_INLINE_IMAGE_BYTES:
                                    chunks = []
                                    break
                                chunks.append(block)
                            if chunks:
                                body = b"".join(chunks)
                        if not body:
                            body = IMAGE_PLACEHOLDER_SVG.encode("utf-8")
                            mime = "image/svg+xml"
                    else:
                        # 音频/视频不套图片的像素检查，改用独立体积上限
                        chunks = []
                        total = 0
                        for block in iter_decrypted_file(
                            source, webui.node.storage_key
                        ):
                            total += len(block)
                            if total > MAX_INLINE_MEDIA_BYTES:
                                chunks = []
                                break
                            chunks.append(block)
                        body = b"".join(chunks)
                        if not body:
                            job.fail(UrlRequestJob.Error.UrlNotFound)
                            return
                    buffer = QtCore.QBuffer(job)
                    buffer.setData(body)
                    buffer.open(QtCore.QIODevice.OpenModeFlag.ReadOnly)
                    job.reply(mime.encode("ascii"), buffer)
                except Exception:
                    with contextlib.suppress(Exception):
                        job.fail(UrlRequestJob.Error.Failed)

        file_handler = LocalFileHandler(page.profile())
        page.profile().installUrlSchemeHandler(b"dchat-file", file_handler)
        window._dchat_file_handler = file_handler  # type: ignore[attr-defined]

    # 锁定页面缩放：Ctrl+滚轮、Ctrl+加减、触控板捏合全部拦截，并强制 100%
    zoom_lock = ZoomLock(window)
    window._dchat_zoom_lock = zoom_lock  # type: ignore[attr-defined]
    view.installEventFilter(zoom_lock)

    def install_zoom_lock_on_focus() -> None:
        with contextlib.suppress(Exception):
            view.setZoomFactor(1.0)
            proxy = view.focusProxy()
            if proxy is not None:
                proxy.installEventFilter(zoom_lock)

    install_zoom_lock_on_focus()
    with contextlib.suppress(Exception):
        view.loadFinished.connect(lambda _ok: install_zoom_lock_on_focus())

    class DesktopBridge(QtCore.QObject):
        """页面与桌面窗口之间的桥：剪贴板、窗口拖动与窗口按钮。"""

        windowMaximizedChanged = QtCore.Signal(bool)
        responseMessage = QtCore.Signal(str, str)
        nodeEvent = QtCore.Signal(str)

        def __init__(self, parent: Any = None) -> None:
            super().__init__(parent)
            self._webui = webui
            self._requests: "queue.Queue[Any]" = queue.Queue()
            self._responses: "queue.Queue[Any]" = queue.Queue()
            self._clipboard_files: "queue.Queue[str]" = queue.Queue()
            self._bridge_thread = threading.Thread(
                target=self._worker, name="dchat-bridge", daemon=True
            )
            self._bridge_thread.start()
            self._bridge_timer = QtCore.QTimer(self)
            self._bridge_timer.setInterval(30)
            self._bridge_timer.timeout.connect(self._pump)
            self._bridge_timer.start()

        def _worker(self) -> None:
            while True:
                item = self._requests.get()
                if item is None:
                    return
                req_id, method, path, body = item
                try:
                    result = self._webui.handle_local(
                        method, path, body.encode("utf-8")
                    )
                except Exception as exc:
                    result = {"ok": False, "error": f"本地请求失败：{exc}"}
                self._responses.put(
                    (
                        req_id,
                        json.dumps(result, ensure_ascii=False, default=str),
                    )
                )

        def _pump(self) -> None:
            for _ in range(200):
                try:
                    req_id, data = self._responses.get_nowait()
                except queue.Empty:
                    break
                self.responseMessage.emit(req_id, data)
            while True:
                try:
                    path = self._clipboard_files.get_nowait()
                except queue.Empty:
                    break
                self._apply_clipboard_file(path)
            if self._webui is None:
                return
            for _ in range(200):
                try:
                    data = self._webui._local_events.get_nowait()
                except queue.Empty:
                    break
                self.nodeEvent.emit(data)

        @QtCore.Slot(str, str, str, str)
        def requestApi(self, req_id: str, method: str, path: str, body: str) -> None:
            if self._webui is None:
                self._responses.put(
                    (
                        str(req_id),
                        json.dumps(
                            {"ok": False, "error": "本地桥接未就绪"},
                            ensure_ascii=False,
                        ),
                    )
                )
                return
            path = str(path)
            body = str(body or "")
            if len(path) > 4096 or len(body) > MAX_HTTP_BODY_BYTES + 1024 * 1024:
                self._responses.put(
                    (
                        str(req_id),
                        json.dumps(
                            {"ok": False, "error": "请求过大"},
                            ensure_ascii=False,
                        ),
                    )
                )
                return
            self._requests.put((str(req_id), str(method).upper(), path, body))

        @QtCore.Slot(str)
        def downloadFile(self, url: str) -> None:
            if self._webui is None:
                return

            def notify(message: str, warning: bool = False) -> None:
                with contextlib.suppress(Exception):
                    self.nodeEvent.emit(
                        json.dumps(
                            {
                                "kind": "warning" if warning else "notice",
                                "message": message,
                            },
                            ensure_ascii=False,
                        )
                    )

            try:
                parsed = urlparse(str(url))
                if (
                    parsed.scheme != "dchat-file"
                    or not parsed.path.startswith("/files/")
                ):
                    return
                file_id = unquote(parsed.path[len("/files/") :])
                qs = parse_qs(parsed.query)
                peer_id = (qs.get("peer") or [""])[0]
                direction = (qs.get("direction") or ["in"])[0]
                row = self._webui._call(
                    self._webui._get_download_file, file_id, peer_id, direction
                )
                if not row:
                    notify("文件不存在", True)
                    return
                suggested = sanitize_filename(
                    str(row.get("name") or "file")
                )
                base = (
                    QtCore.QStandardPaths.writableLocation(
                        QtCore.QStandardPaths.StandardLocation.DownloadLocation
                    )
                    or str(Path.home())
                )
                target, _ = QtWidgets.QFileDialog.getSaveFileName(
                    self._window, "保存文件", str(Path(base) / suggested)
                )
                if not target:
                    return

                def save() -> None:
                    try:
                        result = self._webui._call(
                            self._webui.export_file_to,
                            file_id,
                            peer_id,
                            direction,
                            target,
                        )
                        notify(
                            "文件已保存："
                            + str(result.get("name") or Path(target).name)
                        )
                    except Exception as exc:
                        notify(f"保存失败：{exc}", True)

                threading.Thread(
                    target=save, name="dchat-download", daemon=True
                ).start()
            except Exception as exc:
                notify(f"保存失败：{exc}", True)

        @QtCore.Slot(str)
        def copyText(self, text: str) -> None:
            self._clipboard.setText(str(text))  # type: ignore[attr-defined]

        def _notify(self, message: str, warning: bool = False) -> None:
            with contextlib.suppress(Exception):
                self.nodeEvent.emit(
                    json.dumps(
                        {
                            "kind": "warning" if warning else "notice",
                            "message": message,
                        },
                        ensure_ascii=False,
                    )
                )

        def _apply_clipboard_file(self, path: str) -> None:
            try:
                mime = QtCore.QMimeData()
                mime.setUrls([QtCore.QUrl.fromLocalFile(str(path))])
                self._clipboard.setMimeData(mime)  # type: ignore[attr-defined]
                self._notify("文件已复制，可以直接粘贴")
            except Exception as exc:  # noqa: BLE001
                self._notify(f"复制文件失败：{exc}", True)

        @QtCore.Slot(str, str, str)
        def copyFile(self, file_id: str, peer_id: str, direction: str) -> None:
            """把文件解密到剪贴板暂存目录，再以文件 URL 写入系统剪贴板。"""
            if self._webui is None:
                return
            file_id = str(file_id or "")
            peer_id = str(peer_id or "")
            direction = str(direction or "in")

            def work() -> None:
                try:
                    paste_dir = getattr(self, "_paste_dir", None)
                    if paste_dir is None:
                        raise DchatError("剪贴板暂存目录未就绪")
                    result = self._webui._call(
                        self._webui.prepare_clipboard_file,
                        file_id,
                        peer_id,
                        direction,
                        str(paste_dir),
                    )
                    self._clipboard_files.put(str(result["path"]))
                except Exception as exc:  # noqa: BLE001
                    self._notify(f"复制文件失败：{exc}", True)

            threading.Thread(target=work, name="dchat-copy-file", daemon=True).start()

        @QtCore.Slot(result=str)
        def pasteClipboardFiles(self) -> str:
            """把剪贴板里的本地文件/图片复制到 .paste 暂存目录，返回 JSON 路径列表。"""
            paste_dir = getattr(self, "_paste_dir", None)  # type: ignore[attr-defined]
            if paste_dir is None:
                return "[]"
            try:
                mime = self._clipboard.mimeData()  # type: ignore[attr-defined]
            except Exception:
                return "[]"
            if mime is None:
                return "[]"
            folder = Path(paste_dir) / secrets.token_hex(8)
            items: list[str] = []
            if mime.hasUrls():
                for url in mime.urls():
                    if not url.isLocalFile():
                        continue
                    try:
                        src = Path(url.toLocalFile())
                        if not src.is_file():
                            continue
                        if src.stat().st_size > MAX_FILE_BYTES:
                            continue
                        folder.mkdir(parents=True, exist_ok=True)
                        name = sanitize_filename(src.name)
                        target = folder / name
                        index = 1
                        while target.exists():
                            target = folder / f"{index}-{name}"
                            index += 1
                        shutil.copy2(str(src), str(target))
                        items.append(str(target))
                    except OSError:
                        continue
            if not items and mime.hasImage():
                try:
                    image = self._clipboard.image()  # type: ignore[attr-defined]
                    if image is not None and not image.isNull():
                        folder.mkdir(parents=True, exist_ok=True)
                        target = folder / f"paste-{int(time.time() * 1000)}.png"
                        if image.save(str(target), "PNG"):
                            items.append(str(target))
                except Exception:
                    pass
            return json.dumps(items)

        @QtCore.Slot()
        def windowMinimize(self) -> None:
            self._window.showMinimized()  # type: ignore[attr-defined]

        @QtCore.Slot()
        def windowToggleMaximize(self) -> None:
            self._window.toggle_maximize()  # type: ignore[attr-defined]

        @QtCore.Slot()
        def windowClose(self) -> None:
            self._window.close()  # type: ignore[attr-defined]

        @QtCore.Slot()
        def windowStartMove(self) -> None:
            handle = self._window.windowHandle()  # type: ignore[attr-defined]
            if handle is not None:
                with contextlib.suppress(Exception):
                    handle.startSystemMove()

        @QtCore.Slot(result=bool)
        def windowIsMaximized(self) -> bool:
            return self._window.isMaximized()  # type: ignore[attr-defined]

        @QtCore.Slot(str)
        def setThemeBackground(self, color: str) -> None:
            value = str(color or "").strip()
            if len(value) != 7 or not value.startswith("#"):
                return
            try:
                int(value[1:], 16)
            except ValueError:
                return
            with contextlib.suppress(Exception):
                page.setBackgroundColor(QtGui.QColor(value))
            with contextlib.suppress(Exception):
                central.setStyleSheet(
                    f"QWidget#dchatCentral {{ background: {value}; }}"
                )

    channel = qt["QWebChannel"](window)
    bridge = DesktopBridge(window)
    bridge._clipboard = QtWidgets.QApplication.clipboard()  # type: ignore[attr-defined]
    bridge._window = window  # type: ignore[attr-defined]
    if data_dir is not None:
        bridge._paste_dir = Path(data_dir) / "files" / ".paste"  # type: ignore[attr-defined]
    channel.registerObject("dchatBridge", bridge)
    page.setWebChannel(channel)
    window._dchat_channel = channel  # type: ignore[attr-defined]
    window._dchat_bridge = bridge  # type: ignore[attr-defined]

    def update_window_state() -> None:
        maximized = window.isMaximized()
        window._dchat_maximized = maximized  # type: ignore[attr-defined]
        bridge.windowMaximizedChanged.emit(maximized)

    window._dchat_window_state_event = (  # type: ignore[attr-defined]
        QtCore.QEvent.Type.WindowStateChange
    )
    window._dchat_state_changed = update_window_state  # type: ignore[attr-defined]
    update_window_state()

    qwebchannel_source = load_qwebchannel_source(QtCore)
    if qwebchannel_source:
        QWebEngineScript = qt["QWebEngineScript"]
        if webui is not None:
            mode_script = QWebEngineScript()
            mode_script.setName("dchat-bridge-mode")
            mode_script.setInjectionPoint(
                QWebEngineScript.InjectionPoint.DocumentCreation
            )
            mode_script.setWorldId(QWebEngineScript.ScriptWorldId.MainWorld)
            mode_script.setRunsOnSubFrames(False)
            mode_script.setSourceCode("window.__DCHAT_BRIDGE_MODE__=true;")
            page.scripts().insert(mode_script)
        base_script = QWebEngineScript()
        base_script.setName("dchat-qwebchannel")
        base_script.setInjectionPoint(
            QWebEngineScript.InjectionPoint.DocumentCreation
        )
        base_script.setWorldId(QWebEngineScript.ScriptWorldId.MainWorld)
        base_script.setRunsOnSubFrames(False)
        base_script.setSourceCode(qwebchannel_source)
        page.scripts().insert(base_script)
        init_script = QWebEngineScript()
        init_script.setName("dchat-bridge-init")
        init_script.setInjectionPoint(QWebEngineScript.InjectionPoint.DocumentReady)
        init_script.setWorldId(QWebEngineScript.ScriptWorldId.MainWorld)
        init_script.setRunsOnSubFrames(False)
        init_script.setSourceCode(
            "(function(){"
            "if(typeof QWebChannel==='undefined'||!window.qt||!qt.webChannelTransport)return;"
            "new QWebChannel(qt.webChannelTransport,function(channel){"
            "window.dchatBridge=channel.objects.dchatBridge;"
            "window.dispatchEvent(new Event('dchat-bridge-ready'));"
            "});"
            "})();"
        )
        page.scripts().insert(init_script)

    view.setPage(page)
    outer.addWidget(view, 1)
    window.setCentralWidget(central)

    def show_window() -> None:
        window.showNormal()
        window.raise_()
        window.activateWindow()

    def request_quit() -> None:
        if state["quitting"]:
            return
        state["quitting"] = True
        if window._dchat_tray is not None:  # type: ignore[attr-defined]
            window._dchat_tray.hide()  # type: ignore[attr-defined]
        window.hide()
        on_quit()

    window._dchat_request_quit = request_quit  # type: ignore[attr-defined]

    if QtWidgets.QSystemTrayIcon.isSystemTrayAvailable():
        tray = QtWidgets.QSystemTrayIcon(icon, window)
        tray.setToolTip(f"{APP_DISPLAY_NAME} — {APP_FULL_NAME}")
        menu = QtWidgets.QMenu(window)
        menu.addAction("显示主窗口", show_window)
        menu.addSeparator()
        menu.addAction("退出", request_quit)
        tray.setContextMenu(menu)
        tray.activated.connect(
            lambda reason: show_window()
            if reason
            in (
                QtWidgets.QSystemTrayIcon.ActivationReason.Trigger,
                QtWidgets.QSystemTrayIcon.ActivationReason.DoubleClick,
            )
            else None
        )
        tray.show()
        tray.messageClicked.connect(show_window)
        window._dchat_tray = tray  # type: ignore[attr-defined]

    avatar_notify_icons: dict[tuple[str, str], Any] = {}

    if notify_queue is not None:
        def flush_notifications() -> None:
            tray_icon = window._dchat_tray  # type: ignore[attr-defined]
            for _ in range(5):
                try:
                    event = notify_queue.get_nowait()
                except queue.Empty:
                    return
                title, body = format_notification_preview(event)
                if tray_icon is None:
                    continue
                avatar = str(event.get("avatar") or "")
                alias = sanitize_terminal(str(event.get("alias") or "")).strip()
                label = alias or short_node(str(event.get("node_id") or ""))
                key = (avatar, label)
                notify_icon = avatar_notify_icons.get(key)
                if notify_icon is None:
                    notify_icon = QtGui.QIcon(
                        build_avatar_pixmap(qt, avatar, label)
                    )
                    avatar_notify_icons[key] = notify_icon
                tray_icon.showMessage(title, body, notify_icon, 6000)

        notify_timer = QtCore.QTimer(window)
        notify_timer.setInterval(300)
        notify_timer.timeout.connect(flush_notifications)
        notify_timer.start()
        window._dchat_notify_timer = notify_timer  # type: ignore[attr-defined]

    def handle_download(item: Any) -> None:
        suggested = sanitize_filename(item.downloadFileName() or "download.bin")
        base = QtCore.QStandardPaths.writableLocation(
            QtCore.QStandardPaths.StandardLocation.DownloadLocation
        ) or str(Path.home())
        target, _ = QtWidgets.QFileDialog.getSaveFileName(
            window, "保存文件", str(Path(base) / suggested)
        )
        if not target:
            item.cancel()
            return
        path = Path(target)
        item.setDownloadDirectory(str(path.parent))
        item.setDownloadFileName(path.name)
        item.accept()

    view.page().profile().downloadRequested.connect(handle_download)
    if webui is not None:
        view.load(QtCore.QUrl("dchat-file://dchat/"))
    else:
        view.load(QtCore.QUrl(url))
    return window


def run_desktop_start(
    args: argparse.Namespace, data_dir: Path, qt: dict[str, Any]
) -> int:
    """在主线程运行 Qt 窗口，节点与本地 UI 服务跑在独立 asyncio 线程。"""
    QtCore = qt["QtCore"]
    QtWidgets = qt["QtWidgets"]

    if sys.platform == "win32":
        with contextlib.suppress(Exception):
            import ctypes

            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("FOC")
    with contextlib.suppress(Exception):
        QtCore.QCoreApplication.setAttribute(
            QtCore.Qt.ApplicationAttribute.AA_ShareOpenGLContexts
        )
    # 必须在 QApplication 创建前注册；只在当前进程生效，不写系统注册表。
    register_desktop_scheme(qt)
    app = QtWidgets.QApplication.instance()
    if app is None:
        app = QtWidgets.QApplication([sys.argv[0]])
    app.setApplicationName(APP_NAME)
    app.setApplicationDisplayName(APP_DISPLAY_NAME)
    app.setQuitOnLastWindowClosed(False)
    app.setWindowIcon(build_desktop_icon(qt))

    def notify_error(message: str) -> None:
        QtWidgets.QMessageBox.warning(None, APP_DISPLAY_NAME, message)

    if identity_file_state(data_dir) in ("missing", "legacy"):
        QtWidgets.QMessageBox.information(
            None,
            APP_DISPLAY_NAME,
            "首次启动需要为身份私钥设置密码。\n"
            "密码无法找回，遗忘后只能删除数据目录重新生成身份。",
        )
    try:
        password = ensure_identity_unlocked(
            data_dir,
            password_provider=make_qt_password_provider(qt),
            notify_error=notify_error,
        )
    except DchatError as exc:
        QtWidgets.QMessageBox.critical(None, APP_DISPLAY_NAME, f"无法启动：{exc}")
        return 1

    holder: dict[str, Any] = {}
    ready = threading.Event()
    stop = threading.Event()
    notify_queue: "queue.Queue[dict]" = queue.Queue(maxsize=200)

    def enqueue_notification(event: dict) -> None:
        # asyncio 线程调用：只入队，由 Qt 主线程弹出系统通知
        with contextlib.suppress(queue.Full):
            notify_queue.put_nowait(event)

    holder["notify"] = enqueue_notification
    holder["no_http"] = True

    def run_node() -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(
                cmd_start_async(
                    args,
                    data_dir,
                    password=password,
                    gui_state=holder,
                    gui_stop=stop,
                    gui_ready=ready,
                )
            )
        except BaseException as exc:  # noqa: BLE001 - 后台异常交给主线程提示
            holder["error"] = exc
        finally:
            ready.set()
            with contextlib.suppress(Exception):
                loop.run_until_complete(loop.shutdown_asyncgens())
            loop.close()

    worker = threading.Thread(target=run_node, name="dchat-asyncio", daemon=True)
    worker.start()
    if not ready.wait(120):
        stop.set()
        QtWidgets.QMessageBox.critical(
            None, APP_DISPLAY_NAME, "节点启动超时，请查看日志后重试。"
        )
        return 1
    if "error" in holder:
        stop.set()
        QtWidgets.QMessageBox.critical(
            None, APP_DISPLAY_NAME, f"无法启动：{holder['error']}"
        )
        return 1
    url = str(holder.get("url") or "")
    if not url:
        stop.set()
        QtWidgets.QMessageBox.critical(
            None, APP_DISPLAY_NAME, "Web 界面未启动，无法打开桌面窗口。"
        )
        return 1

    def request_quit() -> None:
        stop.set()
        app.quit()

    app.aboutToQuit.connect(stop.set)
    theme_value = holder.get("theme")
    if isinstance(theme_value, str):
        app.setProperty("dchatTheme", theme_value)
    window = create_desktop_window(
        qt,
        url,
        request_quit,
        notify_queue=notify_queue,
        data_dir=data_dir,
        webui=holder.get("webui"),
    )
    window.show()
    code = app.exec()
    stop.set()
    worker.join(timeout=30)
    return code


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def peer_label(node: DchatNode, node_id: str) -> str:
    contact = node.store.get_contact(node_id)
    if contact and contact.get("alias"):
        return f"{sanitize_terminal(contact['alias'])}({short_node(node_id)})"
    return short_node(node_id)


def print_history(store: Store, contact: dict, limit: int = 20) -> None:
    messages = store.list_messages(contact["node_id"], limit)
    if not messages:
        print(style("（暂无历史消息）", "90"))
        return
    label = sanitize_terminal(contact["alias"] or short_node(contact["node_id"]))
    for message in messages:
        stamp = format_datetime(message["ts_ms"])
        body = sanitize_terminal(message["body"])
        if message["direction"] == "out":
            status = message["status"]
            if status == "delivered":
                delivered_ms = message.get("delivered_ms")
                when = f" {format_time(delivered_ms)}" if delivered_ms else ""
                status_text = style(f"[已送达{when}]", "32")
            elif status == "failed":
                status_text = style("[发送失败]", "31")
            else:
                status_text = style("[待送达]", "33")
            print(
                f"{style(stamp, '90')} {style('我', '36')} > {body}  {status_text}"
            )
        else:
            print(
                f"{style(stamp, '90')} {style(label, '32')} > {body}"
            )


def print_contact(contact: dict) -> None:
    alias = sanitize_terminal(contact["alias"] or "-")
    print(f"节点 ID: {sanitize_terminal(contact['node_id'])}")
    print(f"别名:    {alias}")
    identity = contact_identity(contact)
    if identity is None:
        print("指纹:    （尚未获取身份，连接成功后自动补全）")
        print("验证状态: 未核对")
    else:
        fingerprint = format_fingerprint(
            fingerprint_from_sign_pub(identity["sign_pub"])
        )
        verified = "已核对" if contact["verified"] else "未核对"
        print(f"指纹:    {fingerprint}  ({verified})")
    last_seen = (
        format_datetime(contact["last_seen_ms"])
        if contact["last_seen_ms"] > 0
        else "尚未连接"
    )
    print(f"最近活动: {last_seen}")


class Repl:
    def __init__(self, node: DchatNode, data_dir: Path):
        self.node = node
        self.data_dir = data_dir
        self.active_peer: Optional[str] = None
        self.session = None
        if HAS_PROMPT_TOOLKIT and PromptSession is not None and sys.stdin.isatty():
            try:
                history = FileHistory(str(data_dir / "history.txt"))
                self.session = PromptSession(history=history)
            except Exception:
                self.session = None
        node.on("*", self.on_event)

    def on_event(self, event: dict) -> None:
        kind = event["kind"]
        if kind == "message":
            node_id = event["node_id"]
            label = peer_label(self.node, node_id)
            text = sanitize_terminal(emoji_preview_text(event.get("text", "")))
            if self.active_peer == node_id:
                print(self._format_incoming(label, event.get("ts_ms", now_ms()), text))
            else:
                preview = text.replace("\n", " ")
                if len(preview) > 60:
                    preview = preview[:57] + "..."
                print(
                    f"{style('[新消息]', '33')} {label}: {preview}\n"
                    f"  输入 /chat {node_id} 查看"
                )
        elif kind == "file":
            node_id = str(event.get("node_id") or "")
            label = peer_label(self.node, node_id)
            name = sanitize_terminal(str(event.get("name") or ""))
            size = format_file_size(int(event.get("size") or 0))
            status = event.get("status")
            if status == "failed":
                detail = sanitize_terminal(str(event.get("error") or ""))
                suffix = f"：{detail}" if detail else ""
                print(style(f"[!] 文件传输失败 {label}: {name}（{size}）{suffix}", "31"))
            elif event.get("direction") == "in":
                file_id = str(event.get("file_id") or "")
                print(
                    style(
                        f"[文件] 收到 {label} 的 {name}（{size}），已加密保存",
                        "32",
                    )
                )
                if file_id:
                    print(
                        f"  使用 /exportfile {node_id} {file_id[:12]} <目标路径> 导出"
                    )
            else:
                print(style(f"[文件] 已发送 {name}（{size}）", "36"))
        elif kind == "peer_online":
            label = peer_label(self.node, event["node_id"])
            suffix = "（替换重复连接）" if event.get("replaced") else ""
            print(f"{style('[+]', '32')} {label} 已连接{suffix}")
        elif kind == "peer_offline":
            label = peer_label(self.node, event["node_id"])
            print(f"{style('[-]', '33')} {label} 已断开")
        elif kind == "session_preempted":
            print(
                style(
                    "[!] 账号已在其他设备登录，本机已断开。"
                    "重启本程序可在此设备重新登录。",
                    "33",
                )
            )
        elif kind == "new_contact":
            fingerprint = format_fingerprint(event.get("fingerprint") or "")
            if fingerprint:
                print(
                    f"{style('[新联系人]', '36')} {short_node(event['node_id'])}\n"
                    f"  指纹: {fingerprint}\n"
                    f"  如通过其他渠道确认，请执行 /verify {event['node_id']} {fingerprint}"
                )
            else:
                print(
                    f"{style('[新联系人]', '36')} {short_node(event['node_id'])}\n"
                    "  尚未获取身份，连接成功后自动补全"
                )
        elif kind == "send_failed":
            print(
                style(
                    f"[!] 消息未送达 {short_node(event.get('node_id', ''))}",
                    "31",
                )
            )
        elif kind == "unsupported":
            print(
                style(
                    "[!] 收到暂不支持的内容类型："
                    f"{sanitize_terminal(str(event.get('content_type') or ''))}",
                    "33",
                )
            )
        elif kind in ("warning", "error"):
            print(
                style(
                    f"[!] {sanitize_terminal(str(event.get('message', '')))}", "33"
                )
            )
        elif kind == "notice":
            print(
                style(
                    f"[i] {sanitize_terminal(str(event.get('message', '')))}", "36"
                )
            )

    @staticmethod
    def _format_incoming(label: str, ts_ms: int, text: str) -> str:
        prefix = f"{style(format_time(ts_ms), '90')} {style(label, '32')} > "
        lines = text.splitlines() or [""]
        result = prefix + lines[0]
        for line in lines[1:]:
            result += "\n" + " " * len(f"{format_time(ts_ms)} {label} > ") + line
        return result

    async def run(self) -> None:
        print(style(f"{APP_DISPLAY_NAME} {APP_VERSION}（{APP_FULL_NAME}）", "1"))
        print(f"节点 ID: {self.node.node_id}")
        print(f"指纹:    {format_fingerprint(self.node.fingerprint)}")
        print(f"监听:    {format_host_for_url(self.node.listen_host)}:{self.node.listen_port}")
        print(f"对外:    {self.node.advertise}")
        print(f"中继:    开启（TTL {RELAY_TTL_DEFAULT}，仅转发密文）")
        print(style("输入 /help 查看命令，/quit 退出", "90"))
        if self.session is not None and patch_stdout is not None:
            context = patch_stdout()
        else:
            context = contextlib.nullcontext()
        with context:
            while not self.node._stopping:
                try:
                    line = await self._read_line()
                except (EOFError, KeyboardInterrupt):
                    print()
                    break
                try:
                    keep_running = await self.handle_line(line)
                except DchatError as exc:
                    print(style(f"错误：{exc}", "31"))
                    keep_running = True
                except Exception as exc:
                    log.exception("REPL 处理失败")
                    print(style(f"错误：{exc}", "31"))
                    keep_running = True
                if not keep_running:
                    break
        print(style("已退出", "90"))

    async def _read_line(self) -> str:
        if self.active_peer:
            label = peer_label(self.node, self.active_peer)
            prompt = f"[{label}] 你 > "
        else:
            prompt = "> "
        if self.session is not None:
            return await self.session.prompt_async(prompt)
        to_thread = getattr(asyncio, "to_thread", None)
        if to_thread is not None:
            return await to_thread(input, prompt)
        # Python 3.8 没有 asyncio.to_thread
        return await asyncio.get_running_loop().run_in_executor(None, input, prompt)

    async def handle_line(self, line: str) -> bool:
        text = line.strip()
        if not text:
            return True
        if text.startswith("/"):
            name = text.split(None, 1)[0].lower()
            # 会话中未识别的 "/xxx" 当作普通消息发送，避免无法发送斜杠开头的正文
            if name in REPL_COMMANDS or not self.active_peer:
                return await self.handle_command(text)
        if not self.active_peer:
            print(style("提示：先用 /chat <联系人> 选择会话，或使用 /send", "90"))
            return True
        await self._send(self.active_peer, text)
        return True

    async def _send(self, peer_id: str, text: str) -> None:
        try:
            await self.node.send_text(peer_id, text)
        except DchatError as exc:
            print(style(f"错误：{exc}", "31"))
            return
        print(
            f"{style(format_time(now_ms()), '90')} {style('我', '36')} > "
            f"{sanitize_terminal(text)}"
        )

    async def handle_command(self, text: str) -> bool:
        command, _, rest = text.partition(" ")
        command = command.lower()
        rest = rest.strip()

        if command in ("/quit", "/exit"):
            return False
        if command == "/help":
            self.print_help()
            return True
        if command == "/id":
            print(f"节点 ID: {self.node.node_id}")
            print(f"指纹:    {format_fingerprint(self.node.fingerprint)}")
            print(f"监听:    {format_host_for_url(self.node.listen_host)}:{self.node.listen_port}")
            print(f"对外:    {self.node.advertise}")
            print(f"中继:    开启（TTL {RELAY_TTL_DEFAULT}，仅转发密文）")
            return True
        if command == "/add":
            if not rest:
                raise DchatError("用法：/add ws://IP:端口/dchat")
            node_id = await self.node.add_peer(rest)
            contact = self.node.store.get_contact(node_id)
            print(f"已连接 {node_id}")
            if contact:
                print_contact(contact)
            print(f"输入 /chat {node_id} 开始会话")
            return True
        if command == "/peers":
            self._print_peers()
            return True
        if command == "/contacts":
            contacts = self.node.store.list_contacts()
            if not contacts:
                print(style("（暂无联系人）", "90"))
                return True
            for contact in contacts:
                identity = contact_identity(contact)
                if identity is None:
                    fingerprint = "（未获取身份）"
                else:
                    fingerprint = format_fingerprint(
                        fingerprint_from_sign_pub(identity["sign_pub"])
                    )
                alias = sanitize_terminal(contact["alias"] or "-")
                online = "在线" if self.node.online_status(contact["node_id"]) else "离线"
                last_seen = (
                    format_datetime(contact["last_seen_ms"])
                    if contact["last_seen_ms"] > 0
                    else "未直连"
                )
                print(
                    f"{sanitize_terminal(contact['node_id'])}  {alias}  "
                    f"{fingerprint}  {online}  {last_seen}"
                )
            return True
        if command == "/offsync":
            result = self.node.trigger_offline_sync(rest or None)
            print(
                f"已发起离线数据同步：{result['started']}/{result['total']} 个联系人"
            )
            return True
        if command == "/offlinestatus":
            status = self.node.offline_status()
            settings = status["settings"]
            usage = status["usage"]
            print(
                f"离线数据：{'开启' if settings['enabled'] else '关闭'}  "
                f"占用 {format_file_size(usage['bytes'])} / "
                f"{settings['limit_mb']} MB  "
                f"保留 {settings['retention_hours']}h  "
                f"{usage['packets']} 个数据包"
            )
            for item in status["contacts"]:
                print(
                    f"  {short_node(item['node_id'])}  "
                    f"{'支持' if item['capable'] else '不支持'}  "
                    f"{item['phase'] or '空闲'}  "
                    f"上次成功 {format_datetime(item['last_ok_ms']) if item['last_ok_ms'] else '从未'}"
                )
            return True
        if command == "/offlinepurge":
            result = self.node.clear_offline_data(rest or None)
            print(f"已清空离线数据：{result['removed']} 个数据包")
            return True
        if command == "/chat":
            if not rest:
                raise DchatError("用法：/chat <节点 ID | 别名 | ID 前缀>")
            contact = self.node.resolve_contact(rest)
            self.active_peer = contact["node_id"]
            print(f"进入与 {peer_label(self.node, contact['node_id'])} 的会话")
            print_history(self.node.store, contact, 10)
            return True
        if command == "/back":
            self.active_peer = None
            print("已退出会话")
            return True
        if command == "/send":
            match = re.match(r"^(\S+)\s+(.+)$", rest, re.S)
            if not match:
                raise DchatError("用法：/send <联系人> <消息>")
            contact = self.node.resolve_contact(match.group(1))
            await self._send(contact["node_id"], match.group(2))
            return True
        if command == "/file":
            match = re.match(r"^(\S+)\s+(.+)$", rest, re.S)
            if not match:
                raise DchatError("用法：/file <联系人> <文件路径>")
            contact = self.node.resolve_contact(match.group(1))
            path_text = match.group(2).strip().strip('"').strip("'")
            info = await self.node.send_file(contact["node_id"], path_text)
            print(
                f"开始发送文件：{sanitize_terminal(info['name'])}"
                f"（{format_file_size(info['size'])}，共 {info['chunks_total']} 个分片）"
            )
            return True
        if command == "/exportfile":
            parts = rest.split(None, 2)
            if len(parts) < 3:
                raise DchatError(
                    "用法：/exportfile <联系人> <文件ID前缀> <目标路径>"
                )
            contact = self.node.resolve_contact(parts[0])
            target_text = parts[2].strip().strip('"').strip("'")
            info = self.node.export_received_file(
                contact["node_id"], parts[1], target_text
            )
            print(
                f"已导出文件：{sanitize_terminal(info['name'])}"
                f"（{format_file_size(info['size'])}） -> "
                f"{sanitize_terminal(info['path'])}"
            )
            return True
        if command == "/history":
            if not rest:
                raise DchatError("用法：/history <联系人> [条数]")
            parts = rest.split()
            contact = self.node.resolve_contact(parts[0])
            limit = 20
            if len(parts) > 1:
                try:
                    limit = max(1, min(500, int(parts[1])))
                except ValueError as exc:
                    raise DchatError("条数必须是整数") from exc
            print_history(self.node.store, contact, limit)
            return True
        if command == "/verify":
            if not rest:
                raise DchatError("用法：/verify <联系人> [指纹]")
            parts = rest.split(None, 1)
            contact = self.node.resolve_contact(parts[0])
            identity = contact_identity(contact)
            if identity is None:
                raise DchatError("尚未获取该联系人的身份，无法核对指纹")
            actual = fingerprint_from_sign_pub(identity["sign_pub"])
            if len(parts) == 1:
                print(
                    f"节点: {sanitize_terminal(contact['node_id'])}\n"
                    f"指纹: {format_fingerprint(actual)}\n"
                    f"状态: {'已核对' if contact['verified'] else '未核对'}\n"
                    f"确认无误后执行：/verify {contact['node_id']} {format_fingerprint(actual)}"
                )
                return True
            given = normalize_fingerprint(parts[1])
            if given != actual:
                raise DchatError(
                    f"指纹不匹配！\n对端实际指纹：{format_fingerprint(actual)}\n"
                    "可能存在中间人攻击，请停止使用该联系人并重新核对。"
                )
            self.node.store.set_verified(contact["node_id"], True)
            print(style("指纹已核对并标记为已验证", "32"))
            return True
        if command == "/alias":
            parts = rest.split(None, 1)
            if len(parts) != 2:
                raise DchatError("用法：/alias <联系人> <别名>")
            contact = self.node.resolve_contact(parts[0])
            alias = parts[1].strip()
            self.node.store.set_alias(contact["node_id"], alias)
            print(
                f"已将 {short_node(contact['node_id'])} 的别名设为 "
                f"{sanitize_terminal(alias)}"
            )
            return True
        if command == "/delcontact":
            if not rest:
                raise DchatError("用法：/delcontact <联系人>")
            contact = self.node.resolve_contact(rest)
            result = self.node.remove_contact(contact["node_id"])
            if self.active_peer == contact["node_id"]:
                self.active_peer = None
            print(
                f"已删除联系人 {short_node(contact['node_id'])}，"
                f"同时删除 {result['messages']} 条聊天记录"
            )
            return True
        if command == "/delpeer":
            if not rest:
                raise DchatError("用法：/delpeer <节点 ID 或前缀>")
            matches = [
                row
                for row in self.node.store.list_peers()
                if row["node_id"] == rest or row["node_id"].startswith(rest)
            ]
            if not matches:
                raise DchatError(f"未找到节点：{rest}")
            if len(matches) > 1:
                raise DchatError("匹配到多个节点，请使用更完整的节点 ID")
            result = self.node.remove_peer(matches[0]["node_id"])
            suffix = "，连接已断开" if result["disconnected"] else ""
            print(f"已删除节点 {short_node(result['node_id'])}{suffix}")
            return True
        raise DchatError("未知命令，输入 /help 查看帮助")

    def _print_peers(self) -> None:
        peers = self.node.store.list_peers()
        if not peers:
            print(style("（暂无已知节点）", "90"))
            return
        for peer in peers:
            node_id = peer["node_id"]
            online = node_id in self.node.connections
            endpoints = peer["endpoints_list"] if peer.get("endpoint_trusted") else []
            endpoint = sanitize_terminal(endpoints[0]) if endpoints else "-"
            last_seen = (
                format_datetime(peer["last_seen_ms"])
                if peer["last_seen_ms"]
                else "未直连"
            )
            print(
                f"{'*' if online else ' '} {short_node(node_id)}  "
                f"{'在线' if online else '离线'}  {endpoint}  "
                f"最近握手:{last_seen}  失败:{peer['fail_count']}"
            )

    @staticmethod
    def print_help() -> None:
        print(
            "\n".join(
                [
                    "命令：",
                    "  /add <ws地址>        连接并添加节点",
                    "  /peers               查看已知节点与连接状态",
                    "  /contacts            查看联系人",
                    "  /chat <联系人>        进入会话（直接输入即发送）",
                    "  /back                退出当前会话",
                    "  /send <联系人> <消息>  发送单条消息",
                    "  /file <联系人> <路径>  发送文件（自动分片传输）",
                    "  /exportfile <联系人> <文件ID前缀> <目标路径>  导出已接收文件",
                    "  /history <联系人> [n] 查看历史消息",
                    "  /verify <联系人> [指纹] 核对身份指纹",
                    "  /alias <联系人> <别名> 设置别名",
                    "  /offsync [联系人]     发起离线数据同步",
                    "  /offlinestatus       查看离线数据占用与同步状态",
                    "  /offlinepurge [联系人] 清空离线数据与墓碑",
                    "  /delcontact <联系人>  删除联系人及其聊天记录",
                    "  /delpeer <节点>       从节点列表删除节点",
                    "  /id                  查看本节点信息",
                    "  /help                显示帮助",
                    "  /quit                退出",
                    "",
                    "联系人参数支持：完整节点 ID、ID 前缀、别名",
                    "无直连时自动经已连接节点中继，消息仍为端到端加密",
                ]
            )
        )


# ---------------------------------------------------------------------------
# 子命令
# ---------------------------------------------------------------------------


def setup_logging(data_dir: Path) -> None:
    logger = logging.getLogger(APP_NAME)
    if any(isinstance(handler, logging.FileHandler) for handler in logger.handlers):
        return
    logger.setLevel(logging.DEBUG)
    try:
        data_dir.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(
            data_dir / f"{APP_NAME}.log",
            maxBytes=MAX_LOG_BYTES,
            backupCount=LOG_BACKUP_COUNT,
            encoding="utf-8",
        )
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s %(message)s")
        )
        logger.addHandler(handler)
    except OSError:
        pass


def cmd_init(args: argparse.Namespace, data_dir: Path) -> int:
    identity_path = data_dir / "identity.json"
    if identity_path.exists() and not args.force:
        identity_file = load_public_identity(data_dir)
        print(f"身份已存在：{identity_path}")
        print(f"节点 ID: {identity_file['_node_id']}")
        print("如需重新生成，请使用 --force（旧身份将无法恢复）")
        return 0
    print(style("需要为身份私钥设置密码。", "36"))
    print(style("密码无法找回：忘记后只能删除数据目录并重新生成身份。", "33"))
    if args.force and identity_path.exists():
        print(
            style(
                "警告：--force 会生成新身份，旧数据库和已接收文件将无法解密。",
                "31",
            )
        )
    password = prompt_new_password()
    identity_file = init_identity(data_dir, force=args.force, password=password)
    fingerprint = fingerprint_from_sign_pub(identity_file["identity"]["sign_pub"])
    print(style("身份已创建", "32"))
    print(f"数据目录: {data_dir}")
    print(f"节点 ID: {identity_file['_node_id']}")
    print(f"指纹:    {format_fingerprint(fingerprint)}")
    print(f"私钥文件: {identity_path}")
    print(style("私钥已加密保存。请备份 identity.json 并牢记密码：丢失密码将无法恢复身份。", "33"))
    print("下一步: python FOC.py start")
    return 0


def cmd_id(args: argparse.Namespace, data_dir: Path) -> int:
    identity_file = load_public_identity(data_dir)
    record = identity_file["identity"]
    fingerprint = fingerprint_from_sign_pub(record["sign_pub"])
    config = load_config(data_dir)
    print(f"节点 ID: {identity_file['_node_id']}")
    print(f"指纹:    {format_fingerprint(fingerprint)}")
    print(f"数据目录: {data_dir}")
    print(
        f"监听配置: {format_host_for_url(str(config.get('listen_host')))}:{config.get('listen_port')}"
    )
    advertise = config.get("advertise") or "（启动时自动探测）"
    print(f"对外地址: {advertise}")
    if args.export:
        print("\n身份卡（可公开）：")
        print(json.dumps(record, ensure_ascii=False, indent=2))
    return 0


def cmd_backup(args: argparse.Namespace, data_dir: Path) -> int:
    """导出 FOCDATA 备份 zip；格式与安卓版「导入桌面数据」一致。"""
    if not (data_dir / "identity.json").is_file():
        raise DchatError(f"数据目录中没有 identity.json：{data_dir}")
    if args.output:
        target = Path(args.output).expanduser()
        if target.is_dir():
            target = target / f"FOCDATA-backup-{datetime.now().strftime('%Y%m%d-%H%M%S')}.zip"
    else:
        target = Path.cwd() / f"FOCDATA-backup-{datetime.now().strftime('%Y%m%d-%H%M%S')}.zip"
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        target.unlink()
    db_path = data_dir / "dchat.db"
    if db_path.is_file():
        # 先把 WAL 合并回主库，避免备份里缺少最近写入
        try:
            conn = sqlite3.connect(str(db_path))
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            conn.close()
        except sqlite3.Error:
            pass
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as archive:
        for name in ("identity.json", "dchat.db", "config.json"):
            path = data_dir / name
            if path.is_file():
                archive.write(path, arcname=f"FOCDATA/{name}")
        files_root = data_dir / "files"
        if files_root.is_dir():
            for root, dirs, names in os.walk(files_root):
                dirs[:] = [name for name in dirs if not name.startswith(".")]
                for name in names:
                    path = Path(root) / name
                    rel = path.relative_to(data_dir).as_posix()
                    archive.write(path, arcname=f"FOCDATA/{rel}")
    print(style("备份已导出", "32"))
    print(f"文件: {target}")
    print(f"大小: {target.stat().st_size} 字节")
    print("可将该 zip 传到手机，在 FOC 安卓版「导入桌面数据」中选择它。")
    return 0


def cmd_history(args: argparse.Namespace, data_dir: Path) -> int:
    identity = unlock_identity_for_read(data_dir)
    storage_key = derive_storage_key(identity) if identity else None
    store = Store(data_dir / "dchat.db", storage_key=storage_key)
    try:
        rows = store.find_contacts(args.peer)
        if not rows:
            raise DchatError(f"未找到联系人：{args.peer}")
        if len(rows) > 1:
            raise DchatError("匹配到多个联系人，请使用更完整的节点 ID")
        contact = rows[0]
        print_history(store, contact, args.limit)
    finally:
        store.close()
    return 0


def cmd_verify(args: argparse.Namespace, data_dir: Path) -> int:
    identity = unlock_identity_for_read(data_dir)
    storage_key = derive_storage_key(identity) if identity else None
    store = Store(data_dir / "dchat.db", storage_key=storage_key)
    try:
        rows = store.find_contacts(args.peer)
        if not rows:
            raise DchatError(f"未找到联系人：{args.peer}")
        if len(rows) > 1:
            raise DchatError("匹配到多个联系人，请使用更完整的节点 ID")
        contact = rows[0]
        identity = contact_identity(contact)
        if identity is None:
            raise DchatError("尚未获取该联系人的身份，无法核对指纹")
        actual = fingerprint_from_sign_pub(identity["sign_pub"])
        print(f"节点 ID: {contact['node_id']}")
        print(f"指纹:    {format_fingerprint(actual)}")
        if args.fingerprint:
            given = normalize_fingerprint(args.fingerprint)
            if given != actual:
                print(style("指纹不匹配：可能存在中间人攻击", "31"))
                return 2
            store.set_verified(contact["node_id"], True)
            print(style("指纹已核对并标记为已验证", "32"))
        else:
            print(f"状态: {'已核对' if contact['verified'] else '未核对'}")
            print(
                f"确认无误后执行：python FOC.py verify {contact['node_id']} "
                f"--fingerprint {format_fingerprint(actual)}"
            )
    finally:
        store.close()
    return 0


async def cmd_start_async(
    args: argparse.Namespace,
    data_dir: Path,
    password: Optional[str] = None,
    gui_state: Optional[dict[str, Any]] = None,
    gui_stop: Optional[threading.Event] = None,
    gui_ready: Optional[threading.Event] = None,
) -> int:
    load_identity(data_dir, password=password)  # 提前给出友好错误
    setup_logging(data_dir)
    config = load_config(data_dir)
    listen_raw = args.listen or (
        f"{config.get('listen_host', '0.0.0.0')}:{config.get('listen_port', DEFAULT_PORT)}"
    )
    host, port = parse_listen(listen_raw)
    advertise = args.advertise if args.advertise is not None else config.get("advertise", "")
    if not isinstance(advertise, str):
        raise DchatError("配置 advertise 必须是字符串")
    bootstrap = args.bootstrap if args.bootstrap else config.get("bootstrap", [])
    if isinstance(bootstrap, str):
        bootstrap = [bootstrap]
    if not isinstance(bootstrap, list) or any(
        not isinstance(item, str) for item in bootstrap
    ):
        raise DchatError("配置 bootstrap 必须是地址字符串列表")
    try:
        max_connections = int(
            config.get("max_connections", DEFAULT_MAX_CONNECTIONS)
        )
    except (TypeError, ValueError) as exc:
        raise DchatError("配置 max_connections 无效") from exc
    if not (0 <= max_connections <= 256):
        raise DchatError(
            "配置 max_connections 超出范围（0-256，0 表示不限制主动邻居数）"
        )
    try:
        max_passive_connections = int(
            config.get("max_passive_connections", DEFAULT_MAX_PASSIVE_CONNECTIONS)
        )
    except (TypeError, ValueError) as exc:
        raise DchatError("配置 max_passive_connections 无效") from exc
    if not (0 <= max_passive_connections <= 256):
        raise DchatError(
            "配置 max_passive_connections 超出范围（0-256，0 表示不限制被动邻居数）"
        )
    manual_burst = getattr(args, "manual_burst", None)
    if manual_burst is None:
        manual_burst = config.get("manual_burst", DEFAULT_MANUAL_BURST)
    try:
        manual_burst = int(manual_burst)
    except (TypeError, ValueError) as exc:
        raise DchatError("配置 manual_burst 无效") from exc
    if not (0 <= manual_burst <= MAX_MANUAL_BURST):
        raise DchatError(
            f"配置 manual_burst 超出范围（0-{MAX_MANUAL_BURST}）"
        )

    history_limit_mb = getattr(args, "history_limit_mb", None)
    if history_limit_mb is None:
        history_limit_mb = config.get("history_limit_mb", DEFAULT_HISTORY_LIMIT_MB)
    try:
        history_limit_mb = int(history_limit_mb)
    except (TypeError, ValueError) as exc:
        raise DchatError("配置 history_limit_mb 无效") from exc
    if not (0 <= history_limit_mb <= MAX_HISTORY_LIMIT_MB):
        raise DchatError(
            f"配置 history_limit_mb 超出范围（0-{MAX_HISTORY_LIMIT_MB}，0 表示不限制）"
        )
    history_limit_bytes = (
        history_limit_mb * 1024 * 1024 if history_limit_mb > 0 else None
    )

    # Web 界面：默认启用；--no-web 禁用；--web 强制启用且不进入 CLI 交互
    web_enabled = config_bool(config.get("web", True))
    if getattr(args, "no_web", False):
        web_enabled = False
    if getattr(args, "web", False):
        web_enabled = True
    web_only = bool(getattr(args, "web", False))
    web_listen_raw = (
        args.web_listen
        if getattr(args, "web_listen", None) is not None
        else config.get("web_listen", f"127.0.0.1:{DEFAULT_WEB_PORT}")
    )
    # 只写端口时按本机回环处理：Web UI 不应因为少写 host 而暴露到局域网
    if isinstance(web_listen_raw, str) and web_listen_raw.strip().isdigit():
        web_listen_raw = f"127.0.0.1:{web_listen_raw.strip()}"
    web_host, web_port = parse_listen(web_listen_raw)

    node = DchatNode(
        data_dir,
        listen_host=host,
        listen_port=port,
        advertise=advertise or "",
        bootstrap=list(bootstrap or []),
        max_connections=max_connections,
        max_passive_connections=max_passive_connections,
        manual_burst=manual_burst,
        history_limit_bytes=history_limit_bytes,
        password=password,
    )
    if gui_state is not None:
        with contextlib.suppress(Exception):
            gui_state["theme"] = node.theme_mode()
    if gui_state is not None and callable(gui_state.get("notify")):
        # 仅联系人的新消息会触发 message 事件；免打扰联系人与全局静音直接跳过
        def _forward_notification(event: dict) -> None:
            if event.get("muted") or event.get("direction") == "out":
                return
            if node.store.get_setting("notify_muted") == "1":
                return
            payload = dict(event)
            if payload.get("text"):
                payload["text"] = emoji_preview_text(str(payload["text"]))
            gui_state["notify"](payload)

        node.on("message", _forward_notification)
    webui: Optional[WebUI] = None
    try:
        if node.store.needs_storage_migration():
            print(style("正在初始化本地加密存储，请稍候…", "90"))
        node.migrate_local_storage()
        await node.start()
        if web_enabled:
            webui = WebUI(
                node,
                data_dir,
                host=web_host,
                port=web_port,
            )
            if gui_state is not None and gui_state.get("no_http"):
                # 桌面窗口走进程内 WebChannel，不监听任何本地端口。
                gui_state["webui"] = webui
                gui_state["url"] = "dchat-file://dchat/"
            else:
                try:
                    webui.start()
                except OSError as exc:
                    raise DchatError(f"Web 界面监听失败：{exc}") from exc
                if gui_state is not None:
                    gui_state["url"] = webui.url
        if gui_ready is not None:
            gui_ready.set()
        if gui_state is not None:
            # 桌面窗口模式：窗口在主线程运行，这里等待退出信号后回收节点
            if not web_enabled:
                raise DchatError("桌面窗口模式需要启用 Web 界面（请去掉 --no-web）")
            if gui_stop is None:
                raise DchatError("桌面窗口模式缺少退出信号")
            try:
                while not node._stopping and not gui_stop.is_set():
                    await asyncio.sleep(0.2)
            except (KeyboardInterrupt, asyncio.CancelledError):
                pass
        elif web_only:
            print(style("Web 模式运行中，按 Ctrl+C 退出", "90"))
            try:
                while not node._stopping:
                    await asyncio.sleep(1)
            except (KeyboardInterrupt, asyncio.CancelledError):
                pass
        else:
            repl = Repl(node, data_dir)
            await repl.run()
    finally:
        if webui is not None:
            webui.stop()
        await node.stop()
    return 0


def desktop_gui_wanted(args: argparse.Namespace, data_dir: Path) -> bool:
    """是否应打开内置桌面窗口：Web 界面启用且未被 --no-gui/--no-web 关闭。"""
    if getattr(args, "no_gui", False) or getattr(args, "no_web", False):
        return False
    config = load_config(data_dir)
    if not getattr(args, "web", False) and not config_bool(config.get("web", True)):
        return False
    return config_bool(config.get("gui", True))


def run_start_command(args: argparse.Namespace, data_dir: Path) -> int:
    """start 命令入口：优先内置桌面窗口，PySide6 缺失时退回 CLI/HTTP 模式。"""
    gui_wanted = desktop_gui_wanted(args, data_dir)
    qt = load_qt_gui_modules() if gui_wanted else None
    if qt is not None:
        return run_desktop_start(args, data_dir, qt)
    if gui_wanted:
        print(
            style(
                f"[GUI] 未安装 PySide6，已退回无窗口模式（安装：{QT_PACKAGE_HINT}）",
                "33",
            )
        )
    password = ensure_identity_unlocked(data_dir)
    return asyncio.run(cmd_start_async(args, data_dir, password=password))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=APP_DISPLAY_NAME,
        description="FOC（Freedom Of Communication）— 去中心化 IM（单文件 Python 实现）",
        epilog=(
            "不带任何子命令直接运行：自动使用当前目录的 FOCDATA（不存在则自动初始化身份）。"
            "首次启动需要设置身份密码；之后每次启动都需要输入密码解锁私钥。"
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--data-dir",
        default=None,
        help="数据目录（默认 ~/.dchat，或环境变量 DCHAT_HOME）",
    )

    init_parser = subparsers.add_parser(
        "init", parents=[common], help="生成身份密钥与默认配置（需设置密码）"
    )
    init_parser.add_argument("--force", action="store_true", help="覆盖已有身份")

    id_parser = subparsers.add_parser("id", parents=[common], help="查看本节点身份")
    id_parser.add_argument("--export", action="store_true", help="输出公开身份卡")

    backup_parser = subparsers.add_parser(
        "backup", parents=[common], help="导出 FOCDATA 备份 zip（可导入安卓版）"
    )
    backup_parser.add_argument(
        "--output",
        default=None,
        help="输出 zip 路径（默认当前目录 FOCDATA-backup-时间.zip）",
    )

    start_parser = subparsers.add_parser(
        "start", parents=[common], help="启动节点（需要输入身份密码，默认打开内置桌面窗口）"
    )
    start_parser.add_argument(
        "--listen",
        default=None,
        help="节点监听地址，如 0.0.0.0:8765、[::]:8765（IPv6 加方括号；默认读取配置）",
    )
    start_parser.add_argument(
        "--advertise", default=None,
        help="对外公布地址，如 ws://[::1]:8765/dchat、ws://example.com:8765/dchat",
    )
    start_parser.add_argument(
        "--bootstrap", nargs="*", default=None, help="启动时连接的引导节点地址"
    )
    start_parser.add_argument(
        "--manual-burst",
        type=int,
        default=None,
        help=(
            "手动/引导/联系人拨号可临时超出的额外主动连接数"
            f"（默认读取配置，内置 {DEFAULT_MANUAL_BURST}）"
        ),
    )
    web_group = start_parser.add_mutually_exclusive_group()
    web_group.add_argument(
        "--web",
        action="store_true",
        help=f"仅启动 Web 操作界面（默认同时打开内置桌面窗口，不进入 CLI，监听 127.0.0.1:{DEFAULT_WEB_PORT}）",
    )
    web_group.add_argument(
        "--no-web", action="store_true", help="不启动 Web 操作界面与桌面窗口，仅使用 CLI"
    )
    start_parser.add_argument(
        "--web-listen",
        default=None,
        help=f"Web 界面监听地址，如 127.0.0.1:{DEFAULT_WEB_PORT}、[::1]:{DEFAULT_WEB_PORT}（默认读取配置）",
    )
    start_parser.add_argument(
        "--no-gui",
        action="store_true",
        help="不打开内置桌面窗口（仅保留 HTTP 界面与 CLI，用于无图形环境或远程访问）",
    )
    start_parser.add_argument(
        "--history-limit-mb",
        type=int,
        default=None,
        help=(
            "聊天记录容量阈值（MB，0 表示不限制；"
            f"默认读取配置，内置 {DEFAULT_HISTORY_LIMIT_MB}）"
        ),
    )

    history_parser = subparsers.add_parser(
        "history", parents=[common], help="查看本地历史消息"
    )
    history_parser.add_argument("peer", help="节点 ID、ID 前缀或别名")
    history_parser.add_argument("--limit", type=int, default=20, help="消息条数")

    verify_parser = subparsers.add_parser(
        "verify", parents=[common], help="核对联系人指纹"
    )
    verify_parser.add_argument("peer", help="节点 ID、ID 前缀或别名")
    verify_parser.add_argument("--fingerprint", default=None, help="确认的指纹")

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    with contextlib.suppress(Exception):
        sys.stdout.reconfigure(errors="replace", line_buffering=True)
    enable_ansi()
    parser = build_parser()
    raw_args = list(sys.argv[1:] if argv is None else argv)
    try:
        if not raw_args:
            # 直接运行：使用当前目录的 FOCDATA，不存在则自动初始化
            data_dir = resolve_auto_data_dir()
            created = prepare_auto_data_dir(data_dir)
            print(style(f"数据目录：{data_dir}", "90"))
            if created:
                print(style("首次运行：将创建新的加密身份", "32"))
            args = parser.parse_args(["start"])
            return run_start_command(args, data_dir)
        args = parser.parse_args(raw_args)
        data_dir = resolve_data_dir(args.data_dir)
        if args.command == "init":
            return cmd_init(args, data_dir)
        if args.command == "id":
            return cmd_id(args, data_dir)
        if args.command == "backup":
            return cmd_backup(args, data_dir)
        if args.command == "history":
            return cmd_history(args, data_dir)
        if args.command == "verify":
            return cmd_verify(args, data_dir)
        if args.command == "start":
            return run_start_command(args, data_dir)
    except DchatError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n已退出")
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
