#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
FOC 中继节点（单文件 Python 实现，Linux 版）

特性：
  - 公钥即身份：Ed25519 签名密钥 + X25519 加密密钥
  - 私钥加密存储：PBKDF2-HMAC-SHA256 + AES-256-GCM，首次启动设置密码，之后每次启动输入密码解锁
  - 仅作为中继节点运行：不发送、不接收、不解密、不落库任何聊天消息
  - 每个节点同时运行 WebSocket 服务端与客户端
  - 中继只转发加密信封，无法解密内容
  - 中继按信封 SHA-256 哈希防环：收到或转发过的哈希不再转发
  - 每条信封必须携带工作量证明，中继先验 PoW 再验签
  - 中继聚合转发：以 1 秒为窗口收齐本窗口内所有信封，合并成一批帧发给每个邻居
  - 节点列表自动传播（去重、退避重连）
  - 节点列表条目只是候选：逐条实际连接并通过身份校验后才写入本机节点表
  - 握手 PoW：拨号方必须完成工作量证明，数据绑定目标节点 ID、自身 ID、时间戳与对端挑战
  - 无 Web 界面、无聊天 CLI

依赖：
  python3 -m pip install websockets cryptography

用法：
  chmod +x dchat_linux.py
  python3 dchat_linux.py          # 直接运行：自动使用当前目录的 FOCDATA（不存在则初始化）
  python3 dchat_linux.py init
  python3 dchat_linux.py id
  python3 dchat_linux.py start --listen 0.0.0.0:8765            # 启动中继节点
  python3 dchat_linux.py start --listen "[::]:8765"             # IPv6 + IPv4 双栈监听
  python3 dchat_linux.py start --advertise ws://example.com:8765/dchat   # 用域名对外公布

密码说明：
  - 首次运行会要求设置身份密码，之后每次启动都需要输入密码解锁私钥。
  - 私钥使用 PBKDF2-HMAC-SHA256 + AES-256-GCM 加密后保存在 identity.json。
  - 密码无法找回：忘记密码只能删除数据目录并重新生成身份。

本地数据：
  - 消息正文、原始信封、联系人别名/头像、文件名等敏感字段加密后写入 SQLite，读取时透明解密。
  - 仅中继运行，不接收或保存聊天文件；旧数据目录中的历史文件不会被自动删除。
  - 本地存储密钥从身份私钥派生，启动解锁后自动可用。

地址说明：
  - 节点地址支持 IPv4、IPv6（字面量需方括号）与域名，如 ws://[::1]:8765/dchat、ws://example.com:8765/dchat
  - Linux 下监听 :: 默认使用双栈 socket；仅当系统禁用双栈（v6only）时才额外绑定 0.0.0.0

打包（Linux / Nuitka）：
  python3 -m pip install nuitka
  # 需要 gcc、patchelf 等构建工具
  python3 -m nuitka --onefile --console --output-filename=dchat-linux dchat_linux.py

说明：
  - 本文件是 dchat.py 的 Linux 发布副本，协议、数据目录与消息格式完全一致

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
import getpass
import hashlib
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
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Callable, Iterator, Optional, Protocol
from urllib.parse import parse_qs, quote, urlparse, urlunparse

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
MAX_FRAME_BYTES = 128 * 1024
MAX_ENVELOPE_BYTES = 96 * 1024    # 单个信封上限：给中继批量重打包留出帧头余量
MAX_TEXT_BYTES = 64 * 1024
MAX_AVATAR_BYTES = 8 * 1024
MAX_AVATAR_B64_CHARS = ((MAX_AVATAR_BYTES + 2) // 3) * 4
AVATAR_TAG_PREFIX = "[user-logo="
AVATAR_TAG_RE = re.compile(
    r"^\[user-logo=([A-Za-z0-9+/=]{1,%d})\]" % MAX_AVATAR_B64_CHARS
)
# 文件消息：正文为 [files=base64(JSON)]，JSON 含分片元数据与分片数据
MAX_FILE_BYTES = 50 * 1024 * 1024       # 单文件上限 50 MiB
FILE_CHUNK_BYTES = 34 * 1024            # 每个分片的原始字节数（base64 后仍低于 64 KiB 正文上限）
MAX_FILE_CHUNKS = (MAX_FILE_BYTES + FILE_CHUNK_BYTES - 1) // FILE_CHUNK_BYTES
MAX_FILE_NAME_BYTES = 120               # 文件名 UTF-8 字节上限
MAX_FILE_TAG_B64_CHARS = 64000          # [files=...] 中 base64 字符数上限
MAX_FILE_PENDING_BYTES = 256 * 1024 * 1024  # 同时接收中的文件总字节上限
MAX_FILE_ASSEMBLIES = 64                # 同时接收中的文件数量上限
MAX_FILE_ASSEMBLIES_PER_PEER = 8        # 单个联系人同时接收中的文件数量上限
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
IPV6_LIMIT_PREFIX = 64                 # IPv6 per-IP 限制按 /64 聚合，防源地址轮换绕过
NEIGHBOR_ROTATE_SECONDS = 60           # 主动邻居满员后，每隔多久轮换一批
NEIGHBOR_ROTATE_BATCH = 10             # 每批最多轮换多少个主动邻居（同时不超过上限的 10%）
NEIGHBOR_MIN_AGE_SECONDS = 30          # 新建立的连接至少保持多久才允许被轮换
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
RATE_LIMIT_BYTES_PER_SECOND = 10 * 1024 * 1024  # 单连接每秒入站字节上限（留出整队刷新的余量）
BAD_FRAME_WINDOW_SECONDS = 10.0      # 无效帧计数窗口
BAD_FRAME_LIMIT = 30                 # 单连接窗口内无效帧上限，超过则断开
HANDSHAKE_TIMEOUT_SECONDS = 10
HANDSHAKE_POW_BITS = 18              # 拨号方 hello 的工作量证明难度（约 0.2 秒）
HANDSHAKE_POW_MIN_BITS = 18          # 服务端接受的最低握手难度
RELAY_TTL_DEFAULT = 8
RELAY_TTL_MAX = 16
MAX_RELAY_HASHES = 50000
MAX_RELAY_DROPPED = 10000   # 已验证但因 TTL/投递失败未转发的摘要上限
RELAY_DEDUP_TTL_SECONDS = 20 * 60   # 去重/丢弃缓存保留时长（覆盖 10 分钟信封时间窗）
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
# 公网候选只允许探测这些端口，避免被邻居当作任意端口的扫描器/连接放大器
PUBLIC_PROBE_PORTS = frozenset({80, 443, DEFAULT_PORT})
PEER_PRIVATE_SCOPE_V4_PREFIX = 16    # 私网候选限同一 /16 范围
PEER_PRIVATE_SCOPE_V6_PREFIX = 64    # IPv6 私网候选限同一 /64 范围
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
NODE_ID_RE = re.compile(r"^dc1[a-z2-7]{32}$")
log = logging.getLogger(APP_NAME)
log.addHandler(logging.NullHandler())


class DchatError(Exception):
    """可向用户展示的错误。"""


class ProtocolError(DchatError):
    """协议或密码学校验失败。"""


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


def short_node(node_id: str) -> str:
    if len(node_id) <= 18:
        return node_id
    return f"{node_id[:10]}...{node_id[-4:]}"


def format_time(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000).strftime("%H:%M:%S")


def format_datetime(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000).strftime("%Y-%m-%d %H:%M:%S")


def style(text: str, code: str) -> str:
    if os.environ.get("NO_COLOR") is not None or not sys.stdout.isatty():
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


def ipv6_socket_is_v6only(server: Any) -> bool:
    """判断监听 :: 的 socket 是否只接受 IPv6；无法判断时按 v6only 处理。"""
    try:
        sockets = getattr(server, "sockets", None)
        if not sockets:
            sockets = [server.socket]
        sock = sockets[0]
        return bool(sock.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY))
    except (AttributeError, IndexError, KeyError, OSError, TypeError):
        return True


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
        raise ProtocolError("身份卡签名无效")
    return node_id_from_sign_pub(sign_pub)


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


def prompt_password(prompt: str = "请输入身份密码：") -> str:
    try:
        return getpass.getpass(prompt)
    except EOFError as exc:
        raise DchatError("需要从终端输入密码（当前环境无法读取密码）") from exc


def prompt_new_password() -> str:
    for _ in range(3):
        first = prompt_password("设置身份密码（输入不会显示）：")
        if not first:
            print(style("密码不能为空，请重新输入", "31"))
            continue
        second = prompt_password("请再次输入密码：")
        if first != second:
            print(style("两次输入的密码不一致，请重试", "31"))
            continue
        return first
    raise DchatError("密码设置失败")


def migrate_identity_to_encrypted(data_dir: Path, password: str) -> dict:
    """把旧版明文身份文件迁移为加密格式，节点 ID 与密钥保持不变。"""
    identity_data = load_identity(data_dir)
    save_identity(data_dir, identity_data, password)
    return load_identity(data_dir, password=password)


def ensure_identity_unlocked(data_dir: Path) -> str:
    """启动前准备身份：首次设置密码、旧版迁移、已加密则验证密码。"""
    state = identity_file_state(data_dir)
    if state == "missing":
        print(style("首次启动：需要为身份私钥设置密码。", "36"))
        print(style("密码无法找回：忘记后只能删除数据目录并重新生成身份。", "33"))
        password = prompt_new_password()
        init_identity(data_dir, password=password)
        print(style("身份已创建，私钥已加密保存。", "32"))
        return password
    if state == "legacy":
        print(style("检测到未加密的旧版身份文件，需要设置密码后才能启动。", "33"))
        password = prompt_new_password()
        migrate_identity_to_encrypted(data_dir, password)
        print(style("旧身份已加密保存，节点 ID 保持不变。", "32"))
        return password
    if state == "encrypted":
        for attempt in range(3):
            password = prompt_password()
            try:
                load_identity(data_dir, password=password)
                return password
            except DchatError as exc:
                print(style(f"无法解锁：{exc}", "31"))
                if attempt < 2:
                    print(style("请重新输入密码。", "33"))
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
    ts_window_ms: int = TS_WINDOW_MS,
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
        raise ProtocolError("签名验证失败：发送者或内容可能被篡改")
    if envelope["to"] != self_id:
        raise ProtocolError("收件人不是本节点")
    ts_ms = envelope["ts_ms"]
    if not isinstance(ts_ms, int):
        raise ProtocolError("时间戳格式错误")
    if abs(now_ms() - ts_ms) > ts_window_ms:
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


def verify_envelope_public(envelope: Any) -> dict:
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
        raise ProtocolError("中继信封签名无效")
    if not isinstance(envelope["ts_ms"], int):
        raise ProtocolError("中继时间戳无效")
    # 中继侧也做时间窗检查，避免旧信封在重启后被反复验签/转发
    if abs(now_ms() - envelope["ts_ms"]) > GOSSIP_TS_WINDOW_MS:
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
    avatar TEXT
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
    PRIMARY KEY (msg_id, peer_id)
);
CREATE INDEX IF NOT EXISTS idx_messages_peer ON messages(peer_id, ts_ms);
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
    PRIMARY KEY (file_id, peer_id, direction)
);
CREATE INDEX IF NOT EXISTS idx_files_msg ON files(msg_id, peer_id);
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
"""


class Store:
    def __init__(
        self,
        db_path: Path,
        message_limit_bytes: Optional[int] = None,
        storage_key: Optional[bytes] = None,
    ):
        db_path.parent.mkdir(parents=True, exist_ok=True)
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
        if self._message_limit_bytes:
            self.trim_messages()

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
                "SELECT rowid AS rid, "
                "length(CAST(COALESCE(body, '') AS BLOB)) + "
                "length(CAST(COALESCE(raw, '') AS BLOB)) AS size "
                "FROM messages ORDER BY rowid ASC LIMIT 200"
            ).fetchall()
            if not rows:
                self._message_bytes = 0
                break
            freed = 0
            rowids: list[int] = []
            for row in rows:
                rowids.append(int(row["rid"]))
                freed += int(row["size"] or 0)
                if freed >= overflow:
                    break
            if not rowids:
                break
            placeholders = ",".join("?" for _ in rowids)
            self.conn.execute(
                f"DELETE FROM messages WHERE rowid IN ({placeholders})", rowids
            )
            self._message_bytes = max(0, self._message_bytes - freed)
            removed += len(rowids)
        return removed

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

    def delete_contact(self, node_id: str) -> None:
        with self.conn:
            self.conn.execute("DELETE FROM contacts WHERE node_id=?", (node_id,))

    def delete_peer_messages(self, peer_id: str) -> int:
        """删除与某个联系人的全部聊天记录，返回删除条数。"""
        with self.conn:
            cursor = self.conn.execute(
                "DELETE FROM messages WHERE peer_id=?", (peer_id,)
            )
            removed = max(0, cursor.rowcount)
            self.conn.execute("DELETE FROM files WHERE peer_id=?", (peer_id,))
            if self._message_limit_bytes:
                self._message_bytes = self._sum_message_bytes()
        return removed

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
                    "INSERT INTO messages(msg_id, peer_id, direction, ts_ms, recv_ms, content_type, body, status, raw) "
                    "VALUES(?,?,?,?,?,?,?,?,?)",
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

    def reset_pending_out(self) -> None:
        with self.conn:
            self.conn.execute(
                "UPDATE messages SET status='failed' WHERE direction='out' AND status='pending'"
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
        self, file_id: str, peer_id: str, direction: str
    ) -> Optional[dict]:
        row = self.conn.execute(
            "SELECT * FROM files WHERE file_id=? AND peer_id=? AND direction=?",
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
        with self.conn:
            self.conn.execute(
                f"UPDATE files SET {', '.join(sets)} "
                "WHERE file_id=? AND peer_id=? AND direction=?",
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
    rate_bytes: int = 0
    reject_window: float = 0.0
    reject_count: int = 0
    reject_suppressed: int = 0
    bad_window: float = 0.0
    bad_count: int = 0
    verify_window: float = 0.0
    verify_count: int = 0
    probe: bool = False
    priority: bool = False          # 手动/引导/联系人拨号，可占用临时 burst 名额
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
        self._pending: dict[tuple[str, str], dict] = {}
        self._file_parts: dict[tuple[str, str], dict] = {}
        self._file_pending_bytes = 0
        self._outgoing_files: dict[tuple[str, str], dict] = {}
        self._file_progress_ts: dict[tuple[str, str], float] = {}
        self._last_file_cleanup = 0.0
        self._relay_hashes: dict[str, float] = {}   # 摘要 -> 过期时间（monotonic）
        self._relay_dropped: "OrderedDict[str, dict]" = OrderedDict()
        self._relay_queue: list[tuple[dict, tuple[str, ...], int]] = []
        self._relay_queue_bytes = 0
        self._relay_flush_task: Optional[asyncio.Task] = None
        self._ack_cache: "OrderedDict[tuple[str, str], dict]" = OrderedDict()
        self._verify_queue: list[tuple[str, str, bool, str]] = []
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

    async def start(self) -> None:
        if self._started:
            raise DchatError("节点已经启动")
        self._started = True
        self.store.reset_pending_out()
        self.store.reset_pending_files()
        self.store.cleanup_seen(now_ms() - SEEN_RETENTION_MS)
        try:
            self._server = await self.transport.serve(
                self._handle_inbound, self.listen_host, self.listen_port
            )
        except OSError as exc:
            raise DchatError(
                f"监听 {format_host_for_url(self.listen_host)}:{self.listen_port} 失败：{exc}"
            ) from exc
        self._servers = [self._server]
        sockets = getattr(self._server, "sockets", None) or []
        if self.listen_port == 0 and sockets:
            self.listen_port = sockets[0].getsockname()[1]
        # Linux 下 :: 默认通常是双栈；仅当 socket 为 v6only 时补 IPv4 监听
        if self.listen_host == "::" and ipv6_socket_is_v6only(self._server):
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
            # 双栈或已补 IPv4 监听，优先公布 IPv4 地址（兼容性最好）
            v4 = detect_lan_ip(socket.AF_INET)
            if v4 not in ("", "127.0.0.1"):
                return v4
            return detect_lan_ip(socket.AF_INET6)
        return detect_lan_ip(socket.AF_INET)

    def _neighbor_limit(self, outbound: bool) -> Optional[int]:
        """邻居数量上限：outbound=True 为主动邻居，False 为被动邻居。"""
        value = self.max_connections if outbound else self.max_passive_connections
        return None if value <= 0 else value

    def _count_neighbors(self, outbound: bool) -> int:
        return sum(
            1 for conn in self.connections.values() if conn.outbound is outbound
        )

    @staticmethod
    def _ip_limit_key(remote_ip: str) -> str:
        """连接限制的聚合键：IPv6 按 /64 归并，避免轮换源地址绕过 per-IP 限制。"""
        text = (remote_ip or "").split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(text)
        except ValueError:
            return text
        if ip.version == 6:
            if ip.ipv4_mapped is not None:
                return str(ip.ipv4_mapped)
            try:
                return str(
                    ipaddress.ip_network(
                        f"{ip}/{IPV6_LIMIT_PREFIX}", strict=False
                    )
                )
            except ValueError:
                return ip.compressed
        return str(ip)

    def _count_inbound_from(self, remote_ip: str) -> int:
        if not remote_ip:
            return 0
        key = self._ip_limit_key(remote_ip)
        return sum(
            1
            for conn in self.connections.values()
            if not conn.outbound and self._ip_limit_key(conn.remote_ip) == key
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
        for conn in list(self.connections.values()):
            await conn.close(1001, "shutdown")
        self.connections.clear()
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
    ) -> dict:
        """构造 hello。

        拨号方（outbound）必须挖矿，且 PoW 数据覆盖目标节点 ID（target_id）、
        自身节点 ID（from_id/node_id）、时间戳（ts_ms）和对端下发的随机挑战（challenge）。
        服务端 hello 不需要 PoW。
        """
        hello = {
            "v": PROTOCOL_VERSION,
            "kind": "hello",
            "node_id": self.node_id,
            "from_id": self.node_id,
            "identity": self.identity,
            "advertise": self.advertise,
            "listen_port": self.listen_port,
            "probe": probe,
            "nonce": b64e(secrets.token_bytes(16)),
            "ts_ms": now_ms(),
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
        hello["sig"] = sign_blob(self.identity_file["sign_priv"], canonical(hello))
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
            my_hello = await self._make_hello(
                outbound=True,
                target_id=conn.node_id,
                challenge=peer_nonce,
                probe=probe,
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

        auth = {
            "v": PROTOCOL_VERSION,
            "kind": "auth",
            "node_id": self.node_id,
            "challenge": peer_nonce,
            "ts_ms": now_ms(),
        }
        auth["sig"] = sign_blob(self.identity_file["sign_priv"], canonical(auth))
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
        if self._is_peer_ignored(node_id) and not conn.priority:
            await conn.close(4004, "removed by user")
            return False
        existing = self.connections.get(node_id)
        if existing is not None and existing.closed:
            # 已关闭但尚未从表中移除的连接不占名额
            if self.connections.get(node_id) is existing:
                del self.connections[node_id]
            existing = None
        replaced = False
        if existing is not None and existing is not conn:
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
        # 入站端点来自对端自报的 listen_port，未经真实拨号验证，不写入可信节点表
        self.store.mark_peer_seen(
            node_id,
            endpoint if conn.outbound else None,
            self._ip_limit_key(conn.remote_ip)
            if conn.outbound and conn.remote_ip
            else None,
        )
        # advertise 只作为候选：经过独立探测且身份匹配后才写入节点表。
        # 私网候选只接受同一私网范围内的邻居，避免被邻居借本机探测其他网段。
        allow_private = self._candidate_private_allowed(conn, conn.advertise)
        if (
            conn.advertise
            and conn.advertise != (endpoint or "")
            and self._is_probeable_endpoint(conn.advertise, allow_private=allow_private)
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
        # per-IP 限制按 IPv6 /64 聚合；单个地址段不能占满握手/被动连接名额
        limit_key = self._ip_limit_key(remote_ip) if remote_ip else ""
        if limit_key:
            pending = self._preauth_by_ip.get(limit_key, 0)
            if pending >= MAX_PREAUTH_PER_IP:
                with contextlib.suppress(Exception):
                    await ws.close(1013, "too many pending handshakes from ip")
                return
            if self._count_inbound_from(remote_ip) + pending >= MAX_INBOUND_PER_IP:
                with contextlib.suppress(Exception):
                    await ws.close(1013, "too many connections from ip")
                return
        self._preauth_inbound += 1
        if limit_key:
            self._preauth_by_ip[limit_key] = self._preauth_by_ip.get(limit_key, 0) + 1
        try:
            try:
                # 整个握手统一走一个总超时，避免分步超时把未认证槽位占用翻倍
                await asyncio.wait_for(
                    self._handshake(conn), timeout=HANDSHAKE_TIMEOUT_SECONDS
                )
            finally:
                self._preauth_inbound = max(0, self._preauth_inbound - 1)
                if limit_key:
                    remaining = self._preauth_by_ip.get(limit_key, 0) - 1
                    if remaining > 0:
                        self._preauth_by_ip[limit_key] = remaining
                    else:
                        self._preauth_by_ip.pop(limit_key, None)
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
        except asyncio.TimeoutError:
            log.info("入站握手超时")
            await conn.close(1008, "handshake timeout")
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
        messages = self.store.delete_peer_messages(node_id)
        self.store.delete_contact(node_id)
        self.emit("contact_deleted", node_id=node_id, messages=messages)
        return {"node_id": node_id, "messages": messages}

    def remove_peer(self, node_id: str) -> dict:
        """从节点表删除一个非联系人节点；已连接时同时断开。"""
        node_id = (node_id or "").strip()
        if self.store.get_peer(node_id) is None:
            raise DchatError("节点不存在")
        if self.store.get_contact(node_id) is not None:
            raise DchatError("该节点是联系人，请先删除联系人")
        conn = self.connections.get(node_id)
        if conn is not None:
            self._evict_neighbor(conn, 4004, "removed by user")
        self.store.delete_peer(node_id)
        # 短时间内忽略该节点的自动重连与邻居推荐，避免刚删就被加回来
        self._ignored_peers[node_id] = time.monotonic() + PEER_REMOVE_IGNORE_SECONDS
        self.emit("peers_changed")
        return {"node_id": node_id, "disconnected": conn is not None}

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
            if self.connections.get(conn.node_id) is conn:
                del self.connections[conn.node_id]
                if conn.outbound and not self._stopping:
                    self._mark_peer_dropped(conn.node_id)
                contact = self.store.get_contact(conn.node_id)
                self.emit(
                    "peer_offline",
                    node_id=conn.node_id,
                    alias=contact["alias"] if contact else None,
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
        if isinstance(raw, (bytes, bytearray)):
            raise ProtocolError("不支持二进制帧")
        if len(raw) > MAX_FRAME_BYTES:
            raise ProtocolError("帧过大")
        now = time.monotonic()
        if now - conn.rate_window >= 1.0:
            conn.rate_window = now
            conn.rate_count = 0
            conn.rate_bytes = 0
        conn.rate_count += 1
        conn.rate_bytes += len(raw)
        if conn.rate_count > RATE_LIMIT_PER_SECOND:
            raise ProtocolError("消息速率过高")
        if conn.rate_bytes > RATE_LIMIT_BYTES_PER_SECOND:
            raise ProtocolError("流量速率过高")
        try:
            message = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ProtocolError("帧不是有效 JSON") from exc
        if not isinstance(message, dict):
            raise ProtocolError("帧格式错误")
        kind = message.get("kind")
        if kind == "msg":
            # 仅中继模式：不接收、不解密、不落库任何点对点消息
            return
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
        try:
            result = open_envelope(message, self.identity_file, self.node_id)
        except ProtocolError:
            # 负缓存：同一份无效信封（过期、错收件人、坏签名）不再重复支付验签成本
            self._remember_relay_hash(digest)
            raise
        from_id = result["from_id"]
        if not relayed and from_id != conn.node_id:
            self._remember_relay_hash(digest)
            raise ProtocolError("消息发送者与当前连接身份不一致")
        self._remember_relay_hash(digest)
        # 双向联系人：只接收已添加为联系人的节点消息。
        # 陌生人消息不落库、不写 seen、不回执；摘要已记录，避免重复解密。
        if self.store.get_contact(from_id) is None:
            log.debug("拒收陌生节点 %s 的消息", short_node(from_id))
            return
        self._remember_peer_identity(from_id, result["identity"])
        content_type = result["content_type"]

        if content_type == CONTENT_JSON:
            await self._handle_json_payload(result)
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
            if avatar_data is not None and self.store.set_contact_avatar(
                from_id, avatar_data
            ):
                self.emit("contact_updated", node_id=from_id, avatar=avatar_data)
            # 文件分片先落盘再写 seen：重复发送时落盘操作是幂等的，
            # 避免“已记录 seen 但分片写入失败”导致该分片永久丢失。
            file_chunk = parse_file_tag(text)
            if file_chunk is not None:
                self._handle_file_chunk(from_id, result, file_chunk)
                if not self.store.mark_seen(result["msg_id"], from_id):
                    await self._send_ack(result["identity"], result["msg_id"], from_id)
                    return
                await self._send_ack(result["identity"], result["msg_id"], from_id)
                return
            if not self.store.mark_seen(result["msg_id"], from_id):
                await self._send_ack(result["identity"], result["msg_id"], from_id)
                return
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
                log.warning("消息 %s 落库失败（ID 冲突），不发送回执", result["msg_id"])
                return
            contact = self.store.get_contact(from_id)
            self.emit(
                "message",
                node_id=from_id,
                alias=contact["alias"] if contact else None,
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
            self.emit(
                "unsupported",
                node_id=from_id,
                msg_id=result["msg_id"],
                content_type=content_type,
                meta=result["meta"],
            )
            return
        if not self.store.mark_seen(result["msg_id"], from_id):
            await self._send_ack(result["identity"], result["msg_id"], from_id)
            return
        await handler(self, conn, result)
        await self._send_ack(result["identity"], result["msg_id"], from_id)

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
        self, from_id: str, result: dict, chunk: dict
    ) -> None:
        """处理单个文件分片：落盘、更新进度，收齐后重组并校验。"""
        file_id = chunk["file_id"]
        key = (from_id, file_id)
        row = self.store.get_file(file_id, from_id, "in")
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
            row = self.store.get_file(file_id, from_id, "in")
            if row is None:
                raise ProtocolError("文件记录写入失败")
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
                alias=contact["alias"] if contact else None,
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
                )
                row = self.store.get_file(file_id, from_id, "in") or row

        assembly = self._file_parts.get(key)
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
            self.store.update_file(file_id, from_id, "in", chunks_done=done)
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
                file_id, peer_id, "in", status="failed", error=error or "保存失败"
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
        )
        row = self.store.get_file(file_id, peer_id, "in")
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
        if payload.get("type") == "ack":
            ack_for = payload.get("ack_for")
            if not isinstance(ack_for, str):
                raise ProtocolError("ACK 缺少消息 ID")
            key = (result["from_id"], ack_for)
            pending = self._pending.get(key)
            if pending is None:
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
            try:
                await self._consume_relay_item(conn, message)
            except ProtocolError as exc:
                log.debug("丢弃中继条目：%s", exc)
                conn.note_bad_frame()
                if conn.bad_count > BAD_FRAME_LIMIT:
                    raise ProtocolError("验证失败次数过多") from exc
            except Exception as exc:
                log.debug("处理中继条目异常：%r", exc)
                # 异常路径同样计入坏帧，避免持续触发异常分支而不断开
                conn.note_bad_frame()
                if conn.bad_count > BAD_FRAME_LIMIT:
                    raise ProtocolError("处理失败次数过多") from exc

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
        if self._relay_hash_seen(digest):
            # 重复信封直接丢弃，不再触发 ACK 重发（避免 ACK 泛洪放大）
            return
        dropped = self._relay_dropped.get(digest)
        if dropped is not None and dropped.get("expire", 0.0) <= time.monotonic():
            # 缓存过期后必须走完整验签，避免旧信封被高 TTL 副本复活
            self._relay_dropped.pop(digest, None)
            dropped = None
        if dropped is not None:
            # 之前已验签通过，只是 TTL 不足/投递失败；高 TTL 副本可直接转发，无需再次验签
            if ttl > 1 and dropped["to"] != self.node_id:
                self._relay_dropped.pop(digest, None)
                self._remember_relay_hash(digest)
                self._enqueue_relay(
                    {"ttl": ttl - 1, "hops": hops + 1, "envelope": envelope},
                    exclude_ids=(conn.node_id, dropped["from_id"]),
                )
            return
        # 验证失败不写入去重缓存：负缓存插入无需 PoW，会被用来低成本冲刷正缓存
        info = verify_envelope_public(envelope)
        if info["to"] == self.node_id:
            # 仅中继模式：发往本节点的信封不做本地投递，直接丢弃
            self._remember_dropped(digest, info)
            return
        if ttl <= 1:
            # 不进入 _relay_hashes：允许之后沿其他路径到达的高 TTL 副本继续转发
            self._remember_dropped(digest, info)
            return
        self._remember_relay_hash(digest)
        self._enqueue_relay(
            {"ttl": ttl - 1, "hops": hops + 1, "envelope": envelope},
            exclude_ids=(conn.node_id, info["from_id"]),
        )

    def _relay_hash_seen(self, digest: str) -> bool:
        """去重缓存查询：过期条目视为不存在，避免旧信封被长期压制或复活。"""
        expire = self._relay_hashes.get(digest)
        if expire is None:
            return False
        if expire <= time.monotonic():
            self._relay_hashes.pop(digest, None)
            return False
        return True

    def _remember_relay_hash(self, digest: str) -> None:
        if digest in self._relay_hashes:
            self._relay_hashes.pop(digest)
        self._relay_hashes[digest] = time.monotonic() + RELAY_DEDUP_TTL_SECONDS
        self._prune_relay_caches()
        while len(self._relay_hashes) > MAX_RELAY_HASHES:
            self._relay_hashes.pop(next(iter(self._relay_hashes)))

    def _remember_dropped(self, digest: str, info: dict) -> None:
        """记录“已验签但未转发”的摘要，重复副本可跳过验签且不压制高 TTL 副本。"""
        self._relay_dropped[digest] = {
            "from_id": info["from_id"],
            "to": info["to"],
            "expire": time.monotonic() + RELAY_DEDUP_TTL_SECONDS,
        }
        self._relay_dropped.move_to_end(digest)
        self._prune_relay_caches()
        while len(self._relay_dropped) > MAX_RELAY_DROPPED:
            self._relay_dropped.popitem(last=False)

    def _prune_relay_caches(self) -> None:
        """清理过期的去重缓存；条目按写入时间有序，过期只可能出现在头部。"""
        now = time.monotonic()
        while self._relay_hashes:
            first = next(iter(self._relay_hashes))
            if self._relay_hashes[first] > now:
                break
            self._relay_hashes.pop(first, None)
        while self._relay_dropped:
            first = next(iter(self._relay_dropped))
            if self._relay_dropped[first].get("expire", 0.0) > now:
                break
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
        targets = [c for c in self.connections.values() if not c.closed]
        if not targets:
            log.debug("没有可用邻居，丢弃 %d 条待中继信封", len(queued))
            return 0
        jobs = []
        for conn in targets:
            items = [
                item for item, exclude, _ in queued if conn.node_id not in exclude
            ]
            if not items:
                continue
            jobs.append(self._send_relay_job(conn, items))
        if not jobs:
            return 0
        results = await asyncio.gather(*jobs, return_exceptions=True)
        return sum(result for result in results if isinstance(result, int))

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
        # 仅中继模式不产生任何 ACK
        return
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
        alive = any(not conn.closed for conn in self.connections.values())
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
        endpoint = endpoints[0]
        row = self.store.get_peer(peer_id)
        manual_source = row is not None and row.get("source") == "manual"
        try:
            sock = await self._open_pinned_socket(
                endpoint,
                manual_source or self._allow_private_for_endpoint(endpoint),
                timeout,
                allow_loopback_literal=manual_source,
            )
        except Exception:
            return
        with contextlib.suppress(Exception):
            await self.connect_endpoint(
                endpoint,
                expected_node_id=peer_id,
                timeout=timeout,
                priority=True,
                sock=sock,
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
        raise DchatError("中继节点不支持发送消息")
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

    # -- 文件发送 -------------------------------------------------------

    async def send_file(
        self,
        peer_query: str,
        path: str,
        display_name: Optional[str] = None,
        remove_after: bool = False,
    ) -> dict:
        """按 [files=...] 分片发送文件；返回后由后台任务继续发送剩余分片。"""
        raise DchatError("中继节点不支持发送文件")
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
        if key in self._outgoing_files:
            raise DchatError("该文件正在发送中，请等待当前传输完成")
        total = (size + FILE_CHUNK_BYTES - 1) // FILE_CHUNK_BYTES
        ts = now_ms()
        anchor_msg_id = random_msg_id()
        existing = self.store.get_file(file_id, peer_id, "out")
        if existing is None:
            self.store.save_file(
                file_id,
                peer_id,
                "out",
                name,
                size,
                file_id,
                "sending",
                str(source),
                anchor_msg_id,
                ts,
                total,
                0,
            )
        else:
            self.store.update_file(
                file_id,
                peer_id,
                "out",
                status="sending",
                path=str(source),
                chunks_done=0,
                msg_id=anchor_msg_id,
                clear_error=True,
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
        try:
            with source.open("rb") as handle:
                for index in range(total):
                    if self._stopping:
                        return
                    if key not in self._outgoing_files:
                        # 分片已被判定失败，停止继续发送
                        return
                    # 背压：限制单个文件在途未确认分片数，避免内存与中继队列膨胀
                    while True:
                        inflight = sum(
                            1
                            for item in self._pending.values()
                            if item.get("file_id") == file_id
                        )
                        if (
                            inflight < 8
                            or self._stopping
                            or key not in self._outgoing_files
                        ):
                            break
                        await asyncio.sleep(0.3)
                    if key not in self._outgoing_files:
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
                    pending_key = (peer_id, envelope["msg_id"])
                    self._pending[pending_key] = {
                        "peer_id": peer_id,
                        "envelope": envelope,
                        "peer_identity": peer_identity,
                        "payload": payload,
                        "meta": {},
                        "content_type": CONTENT_TEXT,
                        "done": False,
                        "file_id": file_id,
                    }
                    try:
                        routed = await self._route_own_envelope(envelope, peer_id)
                    except Exception:
                        self._pending.pop(pending_key, None)
                        routed = False
                    if not routed:
                        self._pending.pop(pending_key, None)
                        raise DchatError("没有可用连接，文件发送中断")
                    self._spawn(self._retry_loop(envelope["msg_id"], peer_id))
        except asyncio.CancelledError:
            self._fail_outgoing_file(peer_id, file_id, "程序退出，传输中断")
            raise
        except Exception as exc:
            log.info("文件 %s 发送失败：%r", file_id, exc)
            self._fail_outgoing_file(peer_id, file_id, str(exc))
        finally:
            if remove_after:
                with contextlib.suppress(OSError):
                    source.unlink()

    def _file_chunk_acked(self, peer_id: str, file_id: str) -> None:
        key = (peer_id, file_id)
        info = self._outgoing_files.get(key)
        if info is None:
            return
        info["acked"] = min(info["total"], info["acked"] + 1)
        done = info["acked"]
        status = "complete" if done >= info["total"] else "sending"
        self.store.update_file(file_id, peer_id, "out", status=status, chunks_done=done)
        if status == "complete":
            self._outgoing_files.pop(key, None)
            self.store.update_file(
                file_id, peer_id, "out", status="complete", chunks_done=info["total"]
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
            )

    def _fail_outgoing_file(
        self, peer_id: str, file_id: str, reason: str = ""
    ) -> None:
        key = (peer_id, file_id)
        info = self._outgoing_files.pop(key, None)
        if info is None:
            return
        self.store.update_file(
            file_id, peer_id, "out", status="failed", error=reason or "发送失败"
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
        )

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
        # 私网端点只发给同处私网的邻居，避免把内网地址泄露给公网节点
        allow_private = self._is_private_host(conn.remote_ip)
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
            # 不把回环/链路本地等对别人无意义的地址扩散出去
            if not self._is_probeable_endpoint(
                endpoints[0], allow_private=allow_private
            ):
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
        message = {
            "v": PROTOCOL_VERSION,
            "kind": "peer_list",
            "from_id": self.node_id,
            "ts_ms": now_ms(),
            "peers": peers,
        }
        message["sig"] = sign_blob(
            self.identity_file["sign_priv"], canonical(message)
        )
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
                conn,
                node_id,
                normalized,
                allow_private=self._candidate_private_allowed(conn, normalized),
            )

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
        # 只放行全球可路由地址，拦截 100.64.0.0/10（CGNAT/Tailscale）等非 global 网段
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

    @staticmethod
    def _same_private_scope(peer_ip: str, candidate_ip: Any) -> bool:
        """候选私网地址是否与邻居处于同一私网范围（IPv4 /16、IPv6 /64）。"""
        try:
            peer = ipaddress.ip_address((peer_ip or "").split("%", 1)[0])
        except ValueError:
            return False
        if peer.version == 6 and peer.ipv4_mapped is not None:
            peer = peer.ipv4_mapped
        if candidate_ip.version == 6 and candidate_ip.ipv4_mapped is not None:
            candidate_ip = candidate_ip.ipv4_mapped
        if peer.version != candidate_ip.version:
            return False
        prefix = (
            PEER_PRIVATE_SCOPE_V4_PREFIX
            if peer.version == 4
            else PEER_PRIVATE_SCOPE_V6_PREFIX
        )
        try:
            return candidate_ip in ipaddress.ip_network(
                f"{peer}/{prefix}", strict=False
            )
        except ValueError:
            return False

    def _candidate_private_allowed(self, conn: PeerConn, endpoint: str) -> bool:
        """私网候选只接受同一私网范围内的邻居；域名候选一律按公网处理。"""
        if not self._is_private_host(conn.remote_ip):
            return False
        try:
            host = (urlparse(endpoint).hostname or "").split("%", 1)[0]
        except ValueError:
            return False
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            # 域名可能被解析到私网，交给 allow_private=False 的解析校验拦截
            return False
        if ip.version == 6 and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if not ip.is_private or ip.is_loopback or ip.is_link_local:
            return False
        return self._same_private_scope(conn.remote_ip, ip)

    @staticmethod
    def _allow_private_for_endpoint(endpoint: str) -> bool:
        """自动重拨策略：只有私网 IP 字面量端点才允许解析到私网。

        域名端点只允许公网地址，避免验证后被 DNS 重绑定到内网（SSRF）。
        """
        try:
            host = (urlparse(endpoint).hostname or "").split("%", 1)[0]
        except ValueError:
            return False
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return False
        if ip.version == 6 and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        return ip.is_private and not ip.is_loopback and not ip.is_link_local

    @staticmethod
    def _endpoint_key(endpoint: str) -> str:
        """候选去重/冷却用的规范化键：统一大小写、端口与 IP 写法。"""
        try:
            parsed = urlparse(endpoint)
            host = (parsed.hostname or "").strip().lower().rstrip(".")
            port = parsed.port
        except ValueError:
            return endpoint
        if port is None:
            port = 443 if (parsed.scheme or "").lower() == "wss" else 80
        if host:
            if ":" in host:
                try:
                    host = ipaddress.IPv6Address(host.split("%", 1)[0]).compressed
                except ValueError:
                    pass
            else:
                try:
                    host = socket.inet_ntoa(socket.inet_aton(host))
                except OSError:
                    pass
        path = parsed.path or "/dchat"
        return f"{(parsed.scheme or '').lower()}://{host}:{port}{path}"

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
                # 仅允许“手动添加的地址且本身就是回环 IP 字面量”，域名解析到回环仍拦截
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
        if not allow_private and not self._public_probe_port_allowed(endpoint):
            log.debug("忽略非标准端口的公网候选：%s", endpoint)
            return False
        # 统一写法后再去重/冷却，避免同一目标换写法绕过配额
        endpoint_key = self._endpoint_key(endpoint)
        key = (node_id, endpoint_key)
        if self._verify_cooldown.get(key, 0.0) > time.monotonic():
            return False
        if any(
            item[0] == node_id and item[3] == endpoint_key
            for item in self._verify_queue
        ):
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
        self._verify_queue.append((node_id, endpoint, allow_private, endpoint_key))
        if self._verify_task is None or self._verify_task.done():
            self._verify_task = self._spawn(self._peer_verify_loop())
        return True

    @staticmethod
    def _public_probe_port_allowed(endpoint: str) -> bool:
        """公网候选只探测常见端口，避免被邻居用作任意端口的扫描器。"""
        try:
            parsed = urlparse(endpoint)
            port = parsed.port
        except ValueError:
            return False
        if port is None:
            port = 443 if (parsed.scheme or "").lower() == "wss" else 80
        return port in PUBLIC_PROBE_PORTS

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
                node_id, endpoint, allow_private, endpoint_key = (
                    self._verify_queue.pop(0)
                )
                now = time.monotonic()
                key = (node_id, endpoint_key)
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
        # 先解析并固定到通过校验的 IP，再交给 websockets，避免二次解析被重绑定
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
        try:
            node_id = await self.connect_endpoint(
                endpoint, timeout=10, priority=True
            )
            self.emit(
                "notice",
                message=f"已连接引导节点 {short_node(node_id)}",
            )
        except Exception as exc:
            self.emit(
                "warning",
                message=f"引导节点 {endpoint} 连接失败：{exc}",
            )

    async def _dial_known_peer(self, node_id: str, endpoint: str) -> None:
        try:
            self.store.record_peer_attempt(node_id)
            row = self.store.get_peer(node_id)
            priority = self.store.get_contact(node_id) is not None or (
                row is not None and row.get("source") == "manual"
            )
            # 自动重拨历史地址：解析一次并固定到通过校验的 IP，防 DNS rebinding。
            # 仅用户手动添加的回环字面量允许重拨，入站自报端点不会进可信表。
            # 域名端点只允许解析到公网，避免验证后被重绑定到内网（SSRF）。
            manual_source = row is not None and row.get("source") == "manual"
            allow_private = manual_source or self._allow_private_for_endpoint(endpoint)
            sock = await self._open_pinned_socket(
                endpoint, allow_private, 8, allow_loopback_literal=manual_source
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
            and not conn.priority
            and mono - conn.connected_at >= NEIGHBOR_MIN_AGE_SECONDS
        ]
        # 优先轮换自动连接，其次才是已稳定的手动连接；同组内最老优先
        victims.sort(
            key=lambda conn: (1 if conn.stabilized_at else 0, conn.connected_at)
        )
        return victims[: max(0, count)]

    def _evict_neighbor(
        self, conn: PeerConn, code: int = 4001, reason: str = "neighbor rotation"
    ) -> None:
        """把邻居移出连接表并异步关闭，空出名额给轮换目标。"""
        if self.connections.get(conn.node_id) is not conn:
            return
        del self.connections[conn.node_id]
        conn.closed = True
        if conn.outbound and not self._stopping:
            self._mark_peer_dropped(conn.node_id)
        self._spawn(conn.close(code, reason))
        contact = self.store.get_contact(conn.node_id)
        self.emit(
            "peer_offline",
            node_id=conn.node_id,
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
        if self._stopping:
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
        if self._dialing:
            # 有拨号在途：等结果落定后再决定是否轮换，避免同一轮重复拨号
            return
        if any(
            conn.outbound and not conn.closed and conn.priority
            for conn in self.connections.values()
        ):
            # 手动/引导连接仍在保护期内，自动轮换让位
            return
        # 基础名额已满且没有拨号在途：按固定间隔轮换一批非联系人邻居
        if mono - self._last_neighbor_rotation_mono < NEIGHBOR_ROTATE_SECONDS:
            return
        eligible = [
            (row, endpoint)
            for row, endpoint in candidates
            if row["node_id"] not in self._dialing
            and row["node_id"] not in self.connections
        ]
        if not eligible:
            return
        batch = min(self._rotation_batch_size(base), len(eligible))
        victims = self._pick_rotation_victims(contact_ids, batch)
        if not victims:
            return
        picked = eligible[: len(victims)]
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
                    row = self.store.get_file(file_dir.name, peer_dir.name, "in")
                    if row is not None and row["status"] == "receiving":
                        self.store.update_file(
                            file_dir.name,
                            peer_dir.name,
                            "in",
                            status="failed",
                            error="接收超时",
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

    async def _maintenance_loop(self) -> None:
        try:
            while not self._stopping:
                await asyncio.sleep(MAINTENANCE_SECONDS)
                if self._stopping:
                    break
                try:
                    self._maintain_manual_lanes()
                    await self._dial_due_peers()
                    mono = time.monotonic()
                    if mono - self._last_peer_list_broadcast >= PEER_LIST_BROADCAST_SECONDS:
                        self._last_peer_list_broadcast = mono
                        await self._broadcast_peer_list()
                    if mono - self._last_file_cleanup >= FILE_CLEANUP_INTERVAL_SECONDS:
                        self._last_file_cleanup = mono
                        self._cleanup_file_storage()
                    self.store.cleanup_seen(now_ms() - SEEN_RETENTION_MS)
                    self._prune_relay_caches()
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
# CLI
# ---------------------------------------------------------------------------


def setup_logging(data_dir: Path) -> None:
    logger = logging.getLogger(APP_NAME)
    if any(isinstance(handler, logging.FileHandler) for handler in logger.handlers):
        return
    # 日志只保留 INFO 及以上：逐帧 debug 日志会被邻居刷屏刷满磁盘
    logger.setLevel(logging.INFO)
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
    print("下一步: python3 dchat_linux.py start")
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


async def cmd_start_async(
    args: argparse.Namespace, data_dir: Path, password: Optional[str] = None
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

    # 仅中继模式：不启动 Web 界面，也不进入聊天 CLI，只运行节点并转发加密信封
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
    try:
        if node.store.needs_storage_migration():
            print(style("正在初始化本地加密存储，请稍候…", "90"))
        node.migrate_local_storage()
        await node.start()
        print(style("中继节点运行中（仅转发加密信封），按 Ctrl+C 退出", "90"))
        try:
            while not node._stopping:
                await asyncio.sleep(1)
        except (KeyboardInterrupt, asyncio.CancelledError):
            pass
    finally:
        await node.stop()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=APP_DISPLAY_NAME,
        description="FOC 中继节点（仅转发加密信封，不发送/接收消息，无 Web 界面）",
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

    start_parser = subparsers.add_parser(
        "start", parents=[common], help="启动中继节点（需要输入身份密码，无 Web 界面/聊天功能）"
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
            password = ensure_identity_unlocked(data_dir)
            args = parser.parse_args(["start"])
            return asyncio.run(cmd_start_async(args, data_dir, password=password))
        args = parser.parse_args(raw_args)
        data_dir = resolve_data_dir(args.data_dir)
        if args.command == "init":
            return cmd_init(args, data_dir)
        if args.command == "id":
            return cmd_id(args, data_dir)
        if args.command == "start":
            password = ensure_identity_unlocked(data_dir)
            return asyncio.run(cmd_start_async(args, data_dir, password=password))
    except DchatError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n已退出")
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
