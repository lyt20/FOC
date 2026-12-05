#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# FOC - Freedom Of Communication
# Copyright (C) 2026 lyt20
# SPDX-License-Identifier: AGPL-3.0-or-later
# Licensed under GNU AGPL v3.0 or later; see LICENSE for the full text.

"""Android 适配层：在 Chaquopy 进程内启动现有 FOC 核心。

设计原则：
  - 不修改 FOC.py 的协议、加密与存储格式；
  - 仅补充移动端生命周期、通知桥、数据导入导出与屏幕适配资源注入；
  - 所有公开函数返回 JSON 字符串，供 Kotlin/AIDL 直接使用。
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import sqlite3
import tempfile
import threading
import time
import zipfile
from pathlib import Path
from typing import Any, Optional

import FOC

_LOCK = threading.RLock()
_LOOP: Optional[asyncio.AbstractEventLoop] = None
_LOOP_THREAD: Optional[threading.Thread] = None
_NODE: Optional[FOC.DchatNode] = None
_WEBUI: Optional[FOC.WebUI] = None
_DATA_DIR: Optional[Path] = None
_LAST_ERROR = ""
_WEB_PATCHED = False


# ---------------------------------------------------------------------------
# 工具
# ---------------------------------------------------------------------------


def _ok(**kwargs: Any) -> str:
    payload = {"ok": True}
    payload.update(kwargs)
    return json.dumps(payload, ensure_ascii=False, default=str)


def _err(message: Any) -> str:
    return json.dumps({"ok": False, "error": str(message)}, ensure_ascii=False)


def _bridge(event: dict) -> None:
    """把事件交给 Kotlin；桌面/测试环境没有 Java 桥时静默跳过。"""
    try:
        from java import jclass  # type: ignore

        native = jclass("com.foc.android.core.NativeBridge")
        native.onEvent(json.dumps(event, ensure_ascii=False, default=str))
    except Exception:
        pass


def _log(message: str) -> None:
    try:
        from java import jclass  # type: ignore

        native = jclass("com.foc.android.core.NativeBridge")
        native.onLog(str(message))
    except Exception:
        pass


def _data_dir(files_dir: str) -> Path:
    return Path(files_dir) / "FOCDATA"


def _public_identity(data_dir: Path) -> Optional[dict]:
    try:
        return FOC.load_public_identity(data_dir)
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Web UI 移动端注入
# ---------------------------------------------------------------------------


def _patch_web_ui() -> None:
    """把 android_web/mobile.css 与 mobile.js 注入现有 Web UI。

    只在 Android 进程启动时执行一次；桌面端使用 FOC.py 原始页面，完全不受影响。
    """
    global _WEB_PATCHED
    if _WEB_PATCHED:
        return
    base = Path(__file__).resolve().parent / "android_web"
    css_path = base / "mobile.css"
    js_path = base / "mobile.js"
    if not css_path.exists() or not js_path.exists():
        _log("移动端样式文件缺失，继续使用桌面布局")
        return
    css = css_path.read_text(encoding="utf-8")
    js = js_path.read_text(encoding="utf-8")
    html = FOC.WEB_UI_HTML
    html = html.replace(
        '<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no">',
        '<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no, viewport-fit=cover">',
    )
    html = html.replace("<body>", '<body class="foc-mobile">', 1)
    html = html.replace(
        "</head>",
        "<style id=\"foc-mobile-style\">\n" + css + "\n</style>\n</head>",
    )
    html = html.replace(
        "</body>",
        "<script id=\"foc-mobile-script\">\n" + js + "\n</script>\n</body>",
    )
    FOC.WEB_UI_HTML = html
    _WEB_PATCHED = True


# ---------------------------------------------------------------------------
# 事件 → Android 通知
# ---------------------------------------------------------------------------


def _on_message(event: dict) -> None:
    try:
        if event.get("direction") == "out":
            return
        if event.get("muted"):
            return
        node = _NODE
        if node is not None and node.store.get_setting("notify_muted") == "1":
            return
        text = str(event.get("text") or "")
        text = FOC.emoji_preview_text(text)
        title = str(
            event.get("alias")
            or event.get("sender_alias")
            or FOC.short_node(str(event.get("node_id") or ""))
            or "新消息"
        )
        _bridge(
            {
                "type": "message",
                "node_id": event.get("node_id"),
                "group_id": event.get("group_id"),
                "sender_id": event.get("sender_id"),
                "sender_alias": event.get("sender_alias"),
                "title": title,
                "text": text[:240],
                "ts_ms": event.get("ts_ms") or int(time.time() * 1000),
                "msg_id": event.get("msg_id"),
                "avatar": event.get("avatar") or "",
                "muted": False,
            }
        )
    except Exception as exc:  # noqa: BLE001
        _log(f"通知事件处理失败：{exc!r}")


def _on_file(event: dict) -> None:
    try:
        status = event.get("status")
        if status not in ("complete", "failed"):
            return
        _bridge({"type": "file", "payload": event})
    except Exception:
        pass


def _on_preempted(event: dict) -> None:
    _bridge({"type": "session_preempted", "payload": event})


def _on_offline_progress(event: dict) -> None:
    try:
        _bridge({"type": "offline_progress", "payload": event})
    except Exception:
        pass


# ---------------------------------------------------------------------------
# 导入路径修复
# ---------------------------------------------------------------------------


def _remap_imported_paths(node: FOC.DchatNode) -> None:
    """把桌面数据目录里的绝对文件路径重映射到 Android 私有目录。

    files.path 在启用加密存储后是 enc:v1:... 密文；用同一身份派生的存储密钥
    解密后按文件名映射到新的 files/ 目录。只处理确实存在同名文件的行。
    """
    files_root = (node.data_dir / "files").resolve()
    try:
        rows = node.store.conn.execute("SELECT rowid, path FROM files").fetchall()
    except sqlite3.Error:
        return
    changed = 0
    for row in rows:
        raw = row["path"]
        if not raw:
            continue
        try:
            plain = FOC.decrypt_local_text(raw, node.storage_key) or raw
        except Exception:
            continue
        try:
            current = Path(str(plain)).resolve()
        except OSError:
            continue
        if str(current).startswith(str(files_root) + os.sep):
            continue
        candidate = files_root / current.name
        if not candidate.is_file():
            try:
                candidate = next(files_root.rglob(current.name), candidate)
            except (StopIteration, OSError):
                pass
        if not candidate.is_file():
            continue
        encrypted = FOC.encrypt_local_text(str(candidate), node.storage_key)
        try:
            node.store.conn.execute(
                "UPDATE files SET path = ? WHERE rowid = ?", (encrypted, row["rowid"])
            )
            changed += 1
        except sqlite3.Error:
            continue
    if changed:
        node.store.conn.commit()
        _log(f"已重映射 {changed} 个导入文件路径")


# ---------------------------------------------------------------------------
# 核心启动/停止
# ---------------------------------------------------------------------------


def _ensure_loop() -> asyncio.AbstractEventLoop:
    global _LOOP, _LOOP_THREAD
    if _LOOP is None:
        loop = asyncio.new_event_loop()

        def runner() -> None:
            asyncio.set_event_loop(loop)
            loop.run_forever()

        thread = threading.Thread(target=runner, name="foc-core-loop", daemon=True)
        thread.start()
        _LOOP = loop
        _LOOP_THREAD = thread
    return _LOOP


async def _start_async(node: FOC.DchatNode, data_dir: Path) -> FOC.WebUI:
    await node.start()
    webui = FOC.WebUI(node, data_dir, host="127.0.0.1", port=0)
    webui.start()
    return webui


def _read_config(data_dir: Path) -> dict:
    config = FOC.load_config(data_dir)
    if not isinstance(config, dict):
        config = FOC.default_config()
    return config


def _int_config(config: dict, key: str, default: int, low: int, high: int) -> int:
    try:
        value = int(config.get(key, default))
    except (TypeError, ValueError):
        value = default
    return max(low, min(high, value))


def create_identity(files_dir: str, password: str) -> str:
    """创建新身份；返回节点 ID、指纹与公开身份卡。"""
    global _LAST_ERROR
    with _LOCK:
        try:
            if len(password or "") < 8:
                raise FOC.DchatError("密码至少需要 8 个字符")
            data_dir = _data_dir(files_dir)
            data = FOC.init_identity(data_dir, force=False, password=password)
            config = FOC.default_config()
            config["gui"] = False
            config["web"] = True
            config["web_listen"] = "127.0.0.1:0"
            (data_dir / "config.json").write_text(
                json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            record = data["identity"]
            return _ok(
                node_id=data["_node_id"],
                fingerprint=FOC.fingerprint_from_sign_pub(record["sign_pub"]),
                fingerprint_formatted=FOC.format_fingerprint(
                    FOC.fingerprint_from_sign_pub(record["sign_pub"])
                ),
                identity_card=json.dumps(record, ensure_ascii=False),
            )
        except Exception as exc:  # noqa: BLE001
            _LAST_ERROR = str(exc)
            return _err(exc)


def start(files_dir: str, password: str) -> str:
    """解锁并启动节点与本地 Web UI。"""
    global _NODE, _WEBUI, _DATA_DIR, _LAST_ERROR
    with _LOCK:
        if _NODE is not None:
            return status()
        data_dir = _data_dir(files_dir)
        if not (data_dir / "identity.json").exists():
            return _err("尚未创建身份")
        try:
            FOC.setup_logging(data_dir)
            _patch_web_ui()
            config = _read_config(data_dir)

            listen_host = str(config.get("listen_host", "0.0.0.0"))
            listen_port = _int_config(config, "listen_port", FOC.DEFAULT_PORT, 0, 65535)
            advertise = config.get("advertise", "")
            if not isinstance(advertise, str):
                advertise = ""
            bootstrap = config.get("bootstrap", [])
            if isinstance(bootstrap, str):
                bootstrap = [bootstrap]
            if not isinstance(bootstrap, list):
                bootstrap = []
            bootstrap = [item for item in bootstrap if isinstance(item, str)]

            max_connections = _int_config(
                config, "max_connections", FOC.DEFAULT_MAX_CONNECTIONS, 0, 256
            )
            max_passive = _int_config(
                config,
                "max_passive_connections",
                FOC.DEFAULT_MAX_PASSIVE_CONNECTIONS,
                0,
                256,
            )
            manual_burst = _int_config(
                config, "manual_burst", FOC.DEFAULT_MANUAL_BURST, 0, FOC.MAX_MANUAL_BURST
            )
            history_mb = _int_config(
                config,
                "history_limit_mb",
                FOC.DEFAULT_HISTORY_LIMIT_MB,
                0,
                FOC.MAX_HISTORY_LIMIT_MB,
            )
            history_limit_bytes = history_mb * 1024 * 1024 if history_mb > 0 else None

            node = FOC.DchatNode(
                data_dir,
                listen_host=listen_host,
                listen_port=listen_port,
                advertise=advertise,
                bootstrap=bootstrap,
                max_connections=max_connections,
                max_passive_connections=max_passive,
                manual_burst=manual_burst,
                history_limit_bytes=history_limit_bytes,
                password=password,
            )
            node.on("message", _on_message)
            node.on("file", _on_file)
            node.on("session_preempted", _on_preempted)
            node.on("offline_sync_progress", _on_offline_progress)

            try:
                node.migrate_local_storage()
            except Exception as exc:  # noqa: BLE001
                _log(f"本地加密存储迁移失败：{exc!r}")
            _remap_imported_paths(node)

            loop = _ensure_loop()
            future = asyncio.run_coroutine_threadsafe(
                _start_async(node, data_dir), loop
            )
            webui = future.result(90)
            _NODE = node
            _WEBUI = webui
            _DATA_DIR = data_dir
            _LAST_ERROR = ""
            _bridge({"type": "started", "status": json.loads(status())})
            return status()
        except Exception as exc:  # noqa: BLE001
            _LAST_ERROR = str(exc)
            try:
                if _LOOP is not None and node is not None:
                    asyncio.run_coroutine_threadsafe(
                        _stop_async(node, None), _LOOP
                    ).result(20)
            except Exception:
                pass
            _NODE = None
            _WEBUI = None
            _bridge({"type": "error", "message": str(exc)})
            return _err(exc)


async def _stop_async(node: FOC.DchatNode, webui: Optional[FOC.WebUI]) -> None:
    if webui is not None:
        try:
            webui.stop()
        except Exception:
            pass
    try:
        await node.stop()
    except Exception:
        pass


def stop() -> str:
    """锁定并停止节点；退出前回收线程与事件循环。"""
    global _NODE, _WEBUI, _DATA_DIR, _LOOP, _LOOP_THREAD
    with _LOCK:
        node = _NODE
        webui = _WEBUI
        if node is not None and _LOOP is not None:
            try:
                future = asyncio.run_coroutine_threadsafe(
                    _stop_async(node, webui), _LOOP
                )
                future.result(45)
            except Exception as exc:  # noqa: BLE001
                _log(f"停止节点失败：{exc!r}")
        _NODE = None
        _WEBUI = None
        if _LOOP is not None:
            loop = _LOOP
            _LOOP = None
            try:
                loop.call_soon_threadsafe(loop.stop)
            except Exception:
                pass
            if _LOOP_THREAD is not None:
                _LOOP_THREAD.join(timeout=10)
            _LOOP_THREAD = None
            try:
                loop.close()
            except Exception:
                pass
        _DATA_DIR = None
        _bridge({"type": "locked"})
        return _ok(locked=True)


# ---------------------------------------------------------------------------
# 状态与命令
# ---------------------------------------------------------------------------


def status() -> str:
    with _LOCK:
        node = _NODE
        if node is None:
            data_dir = _DATA_DIR
            if data_dir is None:
                return _ok(locked=True, running=False)
            public = _public_identity(data_dir)
            if public is None:
                return _ok(locked=True, running=False, has_identity=False)
            record = public["identity"]
            return _ok(
                locked=True,
                running=False,
                has_identity=True,
                node_id=public["_node_id"],
                fingerprint=FOC.fingerprint_from_sign_pub(record["sign_pub"]),
                fingerprint_formatted=FOC.format_fingerprint(
                    FOC.fingerprint_from_sign_pub(record["sign_pub"]),
                ),
                identity_card=json.dumps(record, ensure_ascii=False),
            )
        webui = _WEBUI
        url = webui.url if webui is not None else ""
        return _ok(
            locked=False,
            running=True,
            has_identity=True,
            node_id=node.node_id,
            fingerprint=node.fingerprint,
            fingerprint_formatted=FOC.format_fingerprint(node.fingerprint),
            version=FOC.APP_VERSION,
            listen_host=node.listen_host,
            listen_port=node.listen_port,
            listen=f"{FOC.format_host_for_url(node.listen_host)}:{node.listen_port}",
            connections=node._active_connection_count(),
            preempted=bool(node._preempted),
            # 省电轮询的短暂断开不算用户关闭联网，界面仍显示联网开关为开
            network_enabled=bool(not node._user_offline and not node._preempted),
            web_url=url,
            web_port=getattr(webui, "port", 0) if webui is not None else 0,
            notification_muted=bool(node.notification_muted()),
            theme=node.theme_mode(),
            avatar=node.avatar or "",
            identity_card=json.dumps(node.identity, ensure_ascii=False),
            offline_active=node._offline_active_snapshot(),
        )


def status_for(files_dir: str) -> str:
    """未启动时也能读取公开身份；供 Kotlin 判断是否需要创建/解锁。"""
    global _DATA_DIR
    with _LOCK:
        if _DATA_DIR is None and files_dir:
            _DATA_DIR = _data_dir(files_dir)
        return status()


def _call_async(coro: Any, timeout: float = 60.0) -> Any:
    loop = _LOOP
    if loop is None:
        raise FOC.DchatError("节点未运行")
    return asyncio.run_coroutine_threadsafe(coro, loop).result(timeout)


def set_online(online: bool) -> str:
    with _LOCK:
        node = _NODE
        if node is None:
            return _err("节点未运行")
        try:
            return _ok(**_call_async(node.set_online(bool(online))))
        except Exception as exc:  # noqa: BLE001
            return _err(exc)


def relogin() -> str:
    with _LOCK:
        node = _NODE
        if node is None:
            return _err("节点未运行")
        try:
            return _ok(**_call_async(node.relogin_session()))
        except Exception as exc:  # noqa: BLE001
            return _err(exc)


def send_text(peer: str, text: str) -> str:
    with _LOCK:
        node = _NODE
        if node is None:
            return _err("节点未运行")
        try:
            msg_id = _call_async(node.send_text(str(peer or ""), str(text or "")))
            return _ok(msg_id=msg_id)
        except Exception as exc:  # noqa: BLE001
            return _err(exc)


def send_file(peer: str, path: str, name: str) -> str:
    with _LOCK:
        node = _NODE
        if node is None:
            return _err("节点未运行")
        source = Path(str(path or ""))
        if not source.is_file():
            return _err("文件不存在")
        try:
            if source.stat().st_size > FOC.MAX_FILE_BYTES:
                return _err("文件超过 50 MiB 上限")
        except OSError as exc:
            return _err(exc)
        try:
            result = _call_async(
                node.send_file(str(peer or ""), str(source), str(name or source.name), True)
            )
            return _ok(result=result)
        except Exception as exc:  # noqa: BLE001
            return _err(exc)


def list_contacts() -> str:
    with _LOCK:
        node = _NODE
        if node is None:
            return _err("节点未运行")
        try:
            items = []
            for row in node.store.list_contacts():
                items.append(
                    {
                        "node_id": row["node_id"],
                        "alias": row.get("alias") or "",
                        "avatar": row.get("avatar") or "",
                        "online": bool(node.online_status(row["node_id"])),
                    }
                )
            return _ok(contacts=items)
        except Exception as exc:  # noqa: BLE001
            return _err(exc)


def change_password(files_dir: str, old_password: str, new_password: str) -> str:
    with _LOCK:
        try:
            data_dir = _data_dir(files_dir)
            result = FOC.change_identity_password(
                data_dir, str(old_password or ""), str(new_password or "")
            )
            return _ok(**result)
        except Exception as exc:  # noqa: BLE001
            return _err(exc)


def identity_info(files_dir: str) -> str:
    with _LOCK:
        data_dir = _data_dir(files_dir)
        public = _public_identity(data_dir)
        if public is None:
            return _err("尚未创建身份")
        record = public["identity"]
        fp = FOC.fingerprint_from_sign_pub(record["sign_pub"])
        return _ok(
            node_id=public["_node_id"],
            fingerprint=fp,
            fingerprint_formatted=FOC.format_fingerprint(fp),
            identity_card=json.dumps(record, ensure_ascii=False),
        )


# ---------------------------------------------------------------------------
# 数据导入/导出
# ---------------------------------------------------------------------------


def _safe_extract(zip_path: Path, target: Path) -> None:
    target.mkdir(parents=True, exist_ok=True)
    root = target.resolve()
    with zipfile.ZipFile(zip_path) as archive:
        for info in archive.infolist():
            name = info.filename
            if name.startswith("/") or ".." in Path(name).parts:
                raise FOC.DchatError("压缩包包含非法路径")
            dest = (root / name).resolve()
            if not str(dest).startswith(str(root) + os.sep) and dest != root:
                raise FOC.DchatError("压缩包包含非法路径")
            if info.is_dir():
                dest.mkdir(parents=True, exist_ok=True)
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(info) as src, dest.open("wb") as out:
                shutil.copyfileobj(src, out, 1024 * 1024)


def import_data(files_dir: str, zip_path: str, replace: bool = False) -> str:
    """导入桌面 FOCDATA 压缩包；必须在锁定状态执行。"""
    with _LOCK:
        if _NODE is not None:
            return _err("请先锁定 FOC 再导入数据")
        source = Path(str(zip_path or ""))
        if not source.is_file():
            return _err("导入文件不存在")
        data_dir = _data_dir(files_dir)
        parent = data_dir.parent
        temp_root = Path(tempfile.mkdtemp(prefix="foc-import-", dir=str(parent)))
        backup: Optional[Path] = None
        try:
            _safe_extract(source, temp_root)
            incoming = temp_root / "FOCDATA" if (temp_root / "FOCDATA").is_dir() else temp_root
            if not (incoming / "identity.json").is_file():
                raise FOC.DchatError("压缩包中缺少 identity.json")
            public = FOC.load_public_identity(incoming)
            if data_dir.exists():
                if not replace and any(data_dir.iterdir()):
                    raise FOC.DchatError("本机已有数据，请确认覆盖后再导入")
                backup = parent / f"FOCDATA.bak.{int(time.time())}"
                data_dir.rename(backup)
            data_dir.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(incoming), str(data_dir))
            record = public["identity"]
            fp = FOC.fingerprint_from_sign_pub(record["sign_pub"])
            return _ok(
                node_id=public["_node_id"],
                fingerprint=fp,
                fingerprint_formatted=FOC.format_fingerprint(fp),
                backup=str(backup) if backup else "",
            )
        except Exception as exc:  # noqa: BLE001
            if backup is not None and backup.exists() and not data_dir.exists():
                try:
                    backup.rename(data_dir)
                except OSError:
                    pass
            return _err(exc)
        finally:
            shutil.rmtree(temp_root, ignore_errors=True)


def export_data(files_dir: str, zip_path: str) -> str:
    """把当前 FOCDATA 打包为 zip，供 Kotlin 复制到 SAF 目标。"""
    with _LOCK:
        data_dir = _data_dir(files_dir)
        if not (data_dir / "identity.json").is_file():
            return _err("尚未创建身份")
        target = Path(str(zip_path or ""))
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists():
                target.unlink()
            db_path = data_dir / "dchat.db"
            if db_path.is_file():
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
                            rel = path.relative_to(data_dir)
                            archive.write(path, arcname=f"FOCDATA/{rel.as_posix()}")
            return _ok(zip_path=str(target), size=target.stat().st_size)
        except Exception as exc:  # noqa: BLE001
            return _err(exc)


def network_changed() -> str:
    """网络切换时由 Kotlin 调用；当前核心自带重连循环，这里只触发一次状态刷新。"""
    try:
        _bridge({"type": "network_changed"})
    except Exception:
        pass
    return _ok()


def reconnect_if_needed() -> str:
    """后台看门狗：已解锁且联网但没有活动连接时，强制重新拨号。"""
    with _LOCK:
        node = _NODE
    if node is None:
        return _err("未解锁")
    try:
        if not node.network_enabled():
            return _ok(reconnected=False)
        if len(node.connections) > 0:
            return _ok(reconnected=False, connections=len(node.connections))
        result = _call_async(node.set_online(True))
        return _ok(reconnected=True, result=result)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)


def shutdown() -> str:
    return stop()
