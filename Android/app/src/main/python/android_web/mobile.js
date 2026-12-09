/*
 * FOC - Freedom Of Communication
 * Copyright (C) 2026 lyt20
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Licensed under GNU AGPL v3.0 or later; see LICENSE for the full text.
 */

/* FOC Android 移动端交互层
 * 由 android_host.py 注入到现有 Web UI，桌面端不加载。
 */
(function () {
  'use strict';

  var android = window.FocAndroid || null;
  var settingsOpen = false;

  function $(id) { return document.getElementById(id); }

  function svg(path, extra) {
    return '<svg viewBox="0 0 24 24" aria-hidden="true">' + path + (extra || '') + '</svg>';
  }

  // -- 身份卡二维码 / 扫码加好友 ---------------------------------------
  function getIdentityCard(){
    var card = String(window.FocIdentityCard || '');
    if (!card){
      var field = $('cardText');
      if (field) card = String(field.getAttribute('data-raw') || field.value || field.textContent || '').trim();
    }
    return card;
  }

  function buildCardQrButton(){
    var anchor = $('cardCopy');
    if (!anchor || !anchor.parentNode || $('focCardQrBtn')) return;
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.id = 'focCardQrBtn';
    btn.className = 'ghostbtn';
    btn.textContent = '生成身份卡二维码';
    btn.addEventListener('click', function(){
      if (android && android.showQrCode) android.showQrCode(getIdentityCard());
      else showMobileToast('当前环境不支持生成二维码');
    });
    anchor.parentNode.insertBefore(btn, anchor.nextSibling);
  }

  /** Kotlin 扫码结果回传：解析身份卡后复用现有「添加联系人」流程完成加好友。 */
  window.FocMobileOnQrResult = function(text){
    var card = String(text || '').trim();
    if (!card){ showMobileToast('未识别到二维码内容'); return; }
    var parsed = null;
    try { parsed = JSON.parse(card); } catch (_) {}
    if (!parsed || typeof parsed !== 'object'){
      showMobileToast('二维码不是有效的 FOC 身份卡');
      return;
    }
    var addBtn = $('addContactBtn');
    if (addBtn) addBtn.click();            // 打开弹窗（会清空输入框）
    var field = $('mIdentity');
    var submit = $('mSubmitKey');
    if (!field || !submit){ showMobileToast('添加联系人界面未就绪'); return; }
    field.value = card;
    showMobileToast('已解析身份卡，正在添加好友…');
    submit.click();                        // 复用原有校验、提交与刷新逻辑
  };

  // -- 全局免打扰 -------------------------------------------------------
  // 入口已放在核心 Web UI 的搜索框旁（#btnMuteAll，铃铛 / 划掉铃铛），
  // 桌面端与 Android 共用同一 DOM 和点击逻辑，这里不再额外生成卡片。

  // -- 全屏媒体播放器 / 查看器（替代居中弹窗小窗口） --------------------
  // 查看器开关期间的滚动守卫：保留聊天阅读位置，禁止自动贴底
  var mediaSavedScrollTop = null;
  var mediaScrollGuardUntil = 0;
  var mediaStageClearTimer = 0;

  function buildMediaViewer(){
    if ($('focMediaViewer')) return;
    var v = document.createElement('div');
    v.id = 'focMediaViewer';
    v.innerHTML =
      '<div class="foc-media-bar">' +
        '<button type="button" class="foc-media-close" id="focMediaClose">×</button>' +
        '<span class="foc-media-name" id="focMediaName"></span>' +
        '<button type="button" class="foc-media-save" id="focMediaSave">保存</button>' +
      '</div>' +
      '<div class="foc-media-stage" id="focMediaStage"></div>';
    document.body.appendChild(v);
    $('focMediaClose').addEventListener('click', closeMediaViewer);
    $('focMediaSave').addEventListener('click', function(){
      var viewer = $('focMediaViewer');
      var src = viewer.getAttribute('data-dl') || viewer.getAttribute('data-src') || '';
      var name = viewer.getAttribute('data-name') || '媒体文件';
      var kind = viewer.getAttribute('data-kind') || 'image';
      // 兜底：原生层只接受本机绝对 URL，旧数据里的相对路径在此补全
      if (src) { try { src = new URL(src, location.href).href; } catch (_) {} }
      if (android && android.saveMedia && src) android.saveMedia(src, name, kind);
      else showMobileToast('无法保存该媒体');
    });
    v.addEventListener('click', function(e){ if (e.target === v) closeMediaViewer(); });
  }

  function openMediaViewer(src, dl, name, kind){
    buildMediaViewer();
    var v = $('focMediaViewer');
    var stage = $('focMediaStage');
    // 取消上一次关闭遗留的清空定时器，避免把刚打开的内容删掉
    clearTimeout(mediaStageClearTimer);
    stage.innerHTML = '';
    var absolute = src;
    try { absolute = new URL(src, location.href).href; } catch (_) {}
    // 下载链接同样需要绝对化：原生保存接口只接受本机 http(s) 地址
    var absoluteDl = dl || '';
    if (absoluteDl) { try { absoluteDl = new URL(dl, location.href).href; } catch (_) {} }
    if (kind === 'video'){
      var video = document.createElement('video');
      video.className = 'foc-media-video';
      video.src = absolute;
      video.controls = true;
      video.autoplay = true;
      video.playsInline = true;
      video.setAttribute('playsinline', '');
      stage.appendChild(video);
      try {
        var playing = video.play();
        if (playing && playing.catch) playing.catch(function(){});
      } catch (_) {}
    } else {
      var img = document.createElement('img');
      img.className = 'foc-media-img';
      img.src = absolute;
      img.alt = name || '图片';
      stage.appendChild(img);
    }
    v.setAttribute('data-src', absolute);
    v.setAttribute('data-dl', absoluteDl || absolute);
    v.setAttribute('data-name', name || (kind === 'video' ? '视频' : '图片'));
    v.setAttribute('data-kind', kind);
    $('focMediaName').textContent = name || (kind === 'video' ? '视频' : '图片');
    // 打开查看器时记录聊天滚动位置，并停掉“打开会话贴底”循环
    var chatBox = $('messages');
    mediaSavedScrollTop = chatBox ? chatBox.scrollTop : null;
    chatPinToken++;
    mediaScrollGuardUntil = Date.now() + 600;
    v.classList.add('open');
    document.body.classList.add('foc-media-open');
    syncChromeDim();
  }

  function closeMediaViewer(){
    var v = $('focMediaViewer');
    if (!v) return;
    // 淡出期间先暂停视频，避免继续播放/发声
    var playing = v.querySelector('video');
    if (playing) { try { playing.pause(); } catch (_) {} }
    v.classList.remove('open');
    document.body.classList.remove('foc-media-open');
    // 等淡出动画结束再清空内容，避免关闭瞬间黑屏
    var stage = $('focMediaStage');
    if (stage) {
      clearTimeout(mediaStageClearTimer);
      mediaStageClearTimer = setTimeout(function(){
        if (!v.classList.contains('open')) stage.innerHTML = '';
      }, 340);
    }
    // 保持打开前的聊天滚动位置：取消贴底循环 + 滚动守卫 + 恢复 scrollTop
    chatPinToken++;
    mediaScrollGuardUntil = Date.now() + 600;
    var chatBox = $('messages');
    if (chatBox && mediaSavedScrollTop != null){
      var saved = mediaSavedScrollTop;
      requestAnimationFrame(function(){
        requestAnimationFrame(function(){
          if (!v.classList.contains('open')) chatBox.scrollTop = saved;
        });
      });
    }
    mediaSavedScrollTop = null;
    syncChromeDim();
  }

  // 视频缩略图改为「点击进全屏播放器」，不再在气泡内内联播放
  function prepareVideoCard(card){
    var video = card.querySelector('video.vidthumb');
    if (!video || card.querySelector('.foc-video-cover')) return;
    video.removeAttribute('controls');
    video.setAttribute('preload', 'auto');
    var wrap = document.createElement('div');
    wrap.className = 'foc-video-wrap';
    video.parentNode.insertBefore(wrap, video);
    wrap.appendChild(video);
    var cover = document.createElement('div');
    cover.className = 'foc-video-cover';
    cover.innerHTML = '<span class="foc-video-play">▶</span>';
    wrap.appendChild(cover);
  }

  function hookMediaViewerClicks(){
    document.addEventListener('click', function(e){
      if (!e.target || !e.target.closest || !e.target.closest('#messages')) return;
      var imgBtn = e.target.closest('.imgthumb');
      var cover = e.target.closest('.foc-video-cover');
      var video = cover ? null : e.target.closest('video.vidthumb');
      if (!imgBtn && !cover && !video) return;
      var src = '', dl = '', name = '', kind = 'image';
      if (imgBtn){
        src = imgBtn.getAttribute('data-src') || '';
        dl = imgBtn.getAttribute('data-dl') || '';
        name = imgBtn.getAttribute('data-name') || '图片';
      } else {
        var target = cover
          ? (cover.parentNode ? cover.parentNode.querySelector('video.vidthumb') : null)
          : video;
        if (!target) return;
        kind = 'video';
        src = target.getAttribute('src') || '';
        dl = src.replace(/&inline=1/g, '').replace(/\?inline=1/, '?');
        var card = e.target.closest('.filecard');
        var fname = card ? card.querySelector('.fname') : null;
        name = (fname && fname.textContent ? fname.textContent.trim() : '') || '视频';
      }
      e.preventDefault();
      e.stopPropagation();
      if (e.stopImmediatePropagation) e.stopImmediatePropagation();
      if (src) openMediaViewer(src, dl, name, kind);
    }, true);
  }

  function buildBottomNav() {
    if ($('focBottomNav')) return;
    var nav = document.createElement('div');
    nav.id = 'focBottomNav';
    nav.innerHTML =
      '<button type="button" data-foc-nav="contacts" class="active">' +
        svg('<path d="M21 15a4 4 0 0 0-8 0"/><circle cx="17" cy="8" r="3"/><path d="M3 20a5 5 0 0 1 10 0"/><circle cx="8" cy="7" r="4"/>') +
        '<span>消息 <b class="foc-nav-badge unread" id="focMsgBadge" hidden>0</b></span></button>' +
      '<button type="button" data-foc-nav="peers">' +
        svg('<circle cx="12" cy="12" r="2.4"/><circle cx="5" cy="6" r="2"/><circle cx="19" cy="6" r="2"/><circle cx="5" cy="18" r="2"/><circle cx="19" cy="18" r="2"/><path d="M7 7.5l3 3M17 7.5l-3 3M7 16.5l3-3M17 16.5l-3-3"/>') +
        '<span>节点 <b class="foc-nav-badge offline" id="focNodeBadge">0</b></span></button>' +
      '<button type="button" data-foc-nav="settings">' +
        svg('<circle cx="12" cy="12" r="3"/><path d="M19 12a7 7 0 0 0-.1-1l2-1.6-2-3.5-2.4 1a7 7 0 0 0-1.7-1L14.5 3h-5l-.4 2.9a7 7 0 0 0-1.7 1l-2.4-1-2 3.5L5 11a7 7 0 0 0 0 2l-2 1.6 2 3.5 2.4-1a7 7 0 0 0 1.7 1l.4 2.9h5l.4-2.9a7 7 0 0 0 1.7-1l2.4 1 2-3.5L19 13a7 7 0 0 0 .1-1z"/>') +
        '<span>设置</span></button>';
    document.body.appendChild(nav);

    nav.addEventListener('click', function (e) {
      var btn = e.target.closest ? e.target.closest('button[data-foc-nav]') : null;
      if (!btn) return;
      var target = btn.getAttribute('data-foc-nav');
      if (target === 'settings') {
        openSettings();
        return;
      }
      closeChat();
      var tab = $(target === 'peers' ? 'tabPeers' : 'tabContacts');
      if (tab) tab.click();
      setNavActive(target);
    });
  }

  function setNavActive(target) {
    var nav = $('focBottomNav');
    if (!nav) return;
    Array.prototype.forEach.call(nav.querySelectorAll('button'), function (btn) {
      btn.classList.toggle('active', btn.getAttribute('data-foc-nav') === target);
    });
  }

  function buildNetCard() {
    if ($('focNetCard')) return;
    var sidebar = $('sidebar');
    if (!sidebar) return;
    var card = document.createElement('div');
    card.id = 'focNetCard';
    var info = document.createElement('div');
    info.innerHTML =
      '<div class="foc-net-title">网络</div>' +
      '<div class="foc-net-sub" id="focNetSub">0 个连接</div>';
    card.appendChild(info);
    var toggle = document.createElement('button');
    toggle.type = 'button';
    toggle.id = 'focNetToggle';
    toggle.className = 'net-toggle on';
    toggle.setAttribute('role', 'switch');
    toggle.setAttribute('aria-checked', 'true');
    toggle.innerHTML =
      '<span class="net-knob" aria-hidden="true"></span>' +
      '<span class="net-label">联网</span>';
    toggle.addEventListener('click', function () {
      var source = $('btnNetwork');
      if (source) source.click();
      setTimeout(syncNetCardState, 80);
      setTimeout(syncNetCardState, 420);
    });
    card.appendChild(toggle);
    var anchor = $('addPeerBox');
    if (anchor && anchor.parentNode === sidebar) {
      sidebar.insertBefore(card, anchor);
    } else {
      sidebar.appendChild(card);
    }
  }

  function syncNetCardState() {
    var source = $('btnNetwork');
    var toggle = $('focNetToggle');
    var networkOn = source ? source.classList.contains('on') : false;
    if (toggle) {
      toggle.classList.toggle('on', networkOn);
      toggle.setAttribute('aria-checked', networkOn ? 'true' : 'false');
      var label = toggle.querySelector('.net-label');
      if (label) label.textContent = networkOn ? '联网' : '已断开';
    }
    var countEl = $('tbConns');
    var raw = countEl ? (countEl.textContent || '0').trim() : '0';
    if (!raw) raw = '0';
    var numeric = /^\d+$/.test(raw);
    var count = numeric ? raw : '0';
    var badge = $('focNodeBadge');
    if (badge) badge.textContent = count;
    var connected = parseInt(count, 10) > 0;
    if (badge) {
      badge.classList.toggle('online', networkOn && connected);
      badge.classList.toggle('offline', !networkOn || !connected);
    }
    var sub = $('focNetSub');
    if (sub) {
      var stateText = numeric ? (networkOn ? '在线' : '已断开') : raw;
      sub.textContent = stateText + ' · ' + count + ' 个连接';
    }
  }

  function syncNetCardVisibility() {
    var peers = $('tabPeers');
    var card = $('focNetCard');
    if (!card) return;
    card.classList.toggle(
      'show',
      !!(peers && peers.classList.contains('active'))
    );
  }

  function hookNetworkStatus() {
    var count = $('tbConns');
    var dot = $('tbDot');
    var button = $('btnNetwork');
    if (window.MutationObserver) {
      if (count && !count.__focObserved) {
        new MutationObserver(syncNetCardState).observe(count, {
          childList: true,
          characterData: true,
          subtree: true
        });
        count.__focObserved = true;
      }
      if (dot && !dot.__focObserved) {
        new MutationObserver(syncNetCardState).observe(dot, {
          attributes: true,
          attributeFilter: ['class']
        });
        dot.__focObserved = true;
      }
      if (button && !button.__focObserved) {
        new MutationObserver(syncNetCardState).observe(button, {
          attributes: true,
          attributeFilter: ['class', 'aria-checked']
        });
        button.__focObserved = true;
      }
    }
    setInterval(syncNetCardState, 2500);
  }

  function buildSettingsSheet() {
    if ($('focSettingsSheet')) return;
    var mask = document.createElement('div');
    mask.id = 'focSheetMask';
    mask.addEventListener('click', closeSettings);
    document.body.appendChild(mask);

    var sheet = document.createElement('div');
    sheet.id = 'focSettingsSheet';
    sheet.innerHTML =
      '<div class="foc-sheet-head"><h3>设置</h3>' +
        '<button type="button" class="foc-sheet-close" id="focSheetClose">×</button></div>' +
      '<div class="foc-sheet-grid">' +
        '<button type="button" class="foc-sheet-btn" data-foc-action="card">' +
          svg('<rect x="3" y="5" width="18" height="14" rx="2.5"/><circle cx="8.5" cy="10" r="1.7"/><path d="M6 16c.6-1.6 1.8-2.4 2.5-2.4S11.4 14.4 12 16M14 10h4M14 14h4"/>') +
          '<span>我的身份卡</span></button>' +
        '<button type="button" class="foc-sheet-btn" data-foc-action="offline">' +
          svg('<circle cx="12" cy="12" r="8"/><path d="M12 8v4l2.5 2"/>') +
          '<span>离线与在线</span></button>' +
        '<button type="button" class="foc-sheet-btn" data-foc-action="theme">' +
          svg('<path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5Z"/>') +
          '<span>切换主题</span></button>' +
        '<button type="button" class="foc-sheet-btn" data-foc-action="myqr">' +
          svg('<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><path d="M14 14h3v3h-3zM19 19h2M19 14h2v2M14 19h1"/>') +
          '<span>我的二维码</span></button>' +
        '<button type="button" class="foc-sheet-btn" data-foc-action="scanqr">' +
          svg('<path d="M4 8V5a1 1 0 0 1 1-1h3M16 4h3a1 1 0 0 1 1 1v3M20 16v3a1 1 0 0 1-1 1h-3M8 20H5a1 1 0 0 1-1-1v-3M4 12h16"/>') +
          '<span>扫码加好友</span></button>' +
        '<button type="button" class="foc-sheet-btn" data-foc-action="notify">' +
          svg('<path d="M18 8a6 6 0 0 0-12 0c0 5-2 6-2 6h16s-2-1-2-6"/><path d="M10 20a2 2 0 0 0 4 0"/>') +
          '<span>通知权限</span></button>' +
        '<button type="button" class="foc-sheet-btn" data-foc-action="battery">' +
          svg('<rect x="3" y="7" width="16" height="10" rx="2"/><path d="M21 10v4M7 10v4M11 10v4"/>') +
          '<span>后台保活</span></button>' +
        '<button type="button" class="foc-sheet-btn" data-foc-action="import">' +
          svg('<path d="M12 3v12"/><path d="M7 10l5 5 5-5"/><path d="M4 20h16"/>') +
          '<span>导入桌面数据</span></button>' +
        '<button type="button" class="foc-sheet-btn" data-foc-action="export">' +
          svg('<path d="M12 21V9"/><path d="M7 14l5-5 5 5"/><path d="M4 4h16"/>') +
          '<span>导出备份</span></button>' +
        '<button type="button" class="foc-sheet-btn" data-foc-action="relogin">' +
          svg('<path d="M20 12a8 8 0 1 1-2.3-5.7"/><path d="M20 4v5h-5"/>') +
          '<span>重新登录</span></button>' +
        '<button type="button" class="foc-sheet-btn" data-foc-action="reload">' +
          svg('<path d="M4 4v6h6"/><path d="M20 20v-6h-6"/><path d="M5.5 15a7 7 0 0 0 11.7 2.5L20 14M4 10l2.8-3.5A7 7 0 0 1 18.5 9"/>') +
          '<span>刷新界面</span></button>' +
        '<button type="button" class="foc-sheet-btn danger" data-foc-action="lock">' +
          svg('<rect x="5" y="10" width="14" height="10" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>') +
          '<span>锁定 FOC</span></button>' +
      '</div>' +
      '<div class="foc-sheet-note">后台常驻依赖 Android 前台服务。若消息延迟，请在系统设置中允许 FOC 自启动并关闭电池优化。</div>';
    document.body.appendChild(sheet);

    $('focSheetClose').addEventListener('click', closeSettings);
    sheet.addEventListener('click', function (e) {
      var btn = e.target.closest ? e.target.closest('button[data-foc-action]') : null;
      if (!btn) return;
      var action = btn.getAttribute('data-foc-action');
      if (action === 'card' || action === 'offline' || action === 'theme') {
        closeSettings();
        var targetId = action === 'card' ? 'btnMyCard'
          : action === 'offline' ? 'btnOfflineSettings' : 'btnTheme';
        var target = $(targetId);
        if (target) target.click();
        return;
      }
      if (action === 'myqr') {
        closeSettings();
        if (android && android.showQrCode) android.showQrCode(getIdentityCard());
        else showMobileToast('当前环境不支持生成二维码');
        return;
      }
      if (action === 'scanqr') {
        closeSettings();
        if (android && android.scanQrCode) android.scanQrCode();
        else showMobileToast('当前环境不支持扫码');
        return;
      }
      if (action === 'notify') {
        if (android) android.requestNotificationPermission();
        return;
      }
      if (action === 'battery') {
        if (android) android.requestBatteryOptimization();
        return;
      }
      if (action === 'import') {
        closeSettings();
        if (android) android.importData();
        return;
      }
      if (action === 'export') {
        closeSettings();
        if (android) android.exportData();
        return;
      }
      if (action === 'relogin') {
        closeSettings();
        var token = '';
        try {
          token = new URLSearchParams(location.search).get('token') || '';
        } catch (_) {
          var match = /[?&]token=([^&]+)/.exec(location.search);
          token = match ? decodeURIComponent(match[1]) : '';
        }
        showMobileToast('正在重新登录…');
        fetch('/api/session/relogin?token=' + encodeURIComponent(token), {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Authorization': 'Bearer ' + token
          },
          body: '{}'
        }).then(function (response) {
          return response.json();
        }).then(function (result) {
          if (result && result.ok) {
            showMobileToast('已重新登录');
            setTimeout(function () { location.reload(); }, 800);
          } else {
            showMobileToast((result && result.error) || '重新登录失败');
          }
        }).catch(function () {
          showMobileToast('重新登录失败');
        });
        return;
      }
      if (action === 'reload') {
        closeSettings();
        location.reload();
        return;
      }
      if (action === 'lock') {
        closeSettings();
        if (android) android.lock();
        return;
      }
    });
  }

  function showMobileToast(message) {
    var box = $('toast');
    if (!box) {
      if (android) android.toast(message);
      return;
    }
    var item = document.createElement('div');
    item.className = 'toast';
    item.textContent = message;
    box.appendChild(item);
    setTimeout(function () {
      if (item.parentNode) item.parentNode.removeChild(item);
    }, 2600);
  }

  function openSettings() {
    buildSettingsSheet();
    var sheet = $('focSettingsSheet');
    var mask = $('focSheetMask');
    if (sheet) sheet.classList.add('open');
    if (mask) mask.classList.add('open');
    settingsOpen = true;
  }

  function closeSettings() {
    var sheet = $('focSettingsSheet');
    var mask = $('focSheetMask');
    if (sheet) sheet.classList.remove('open');
    if (mask) mask.classList.remove('open');
    settingsOpen = false;
  }

  function ensureBackButton() {
    var header = $('chatHeader');
    if (!header || $('focChatBack')) return;
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.id = 'focChatBack';
    btn.setAttribute('aria-label', '返回会话列表');
    btn.innerHTML = svg('<path d="M15 5l-7 7 7 7"/>');
    btn.addEventListener('click', closeChat);
    header.insertBefore(btn, header.firstChild);
  }

  var chatClosing = false;
  var chatCloseTimer = 0;
  var chatSuppressed = false;
  var chatOpenPending = false;
  var openTimers = [];

  // 通知核心 JS 复位 currentPeer：否则核心仍认为会话开着，后续新消息会被
  // 直接清零未读，退出会话后该联系人再也不显示数字气泡。
  function notifyChatClosed() {
    try { document.dispatchEvent(new Event('foc:chat-closed')); } catch (e) {}
  }

  function clearOpenTimers() {
    for (var i = 0; i < openTimers.length; i++) clearTimeout(openTimers[i]);
    openTimers = [];
  }

  function clearActiveItems() {
    var items = document.querySelectorAll('.item.active');
    Array.prototype.forEach.call(items, function (item) {
      item.classList.remove('active');
    });
  }

  function closeChat() {
    // 退出会话后清除列表选中高亮；即使后台刷新重新加上 active，
    // CSS 也会在非 chat-open 状态下把它中和掉。
    clearActiveItems();
    chatOpenPending = false;
    clearOpenTimers();
    // 关闭后抑制延迟的“打开会话”触发，避免快速返回时又被弹回聊天页
    chatSuppressed = true;
    notifyChatClosed();
    if (!document.body.classList.contains('chat-open')) {
      document.body.classList.remove('chat-closing');
      setNavActive('contacts');
      return;
    }
    if (chatClosing) return;
    chatClosing = true;
    document.body.classList.add('chat-closing');
    setNavActive('contacts');
    clearTimeout(chatCloseTimer);
    var finish = function () {
      if (!chatClosing) return;
      chatClosing = false;
      document.body.classList.remove('chat-open');
      document.body.classList.remove('chat-closing');
      setNavActive('contacts');
    };
    chatCloseTimer = setTimeout(finish, 320);
  }

  function openChatMobile(peer) {
    chatSuppressed = false;
    chatOpenPending = false;
    if (chatClosing) {
      chatClosing = false;
      clearTimeout(chatCloseTimer);
      document.body.classList.remove('chat-closing');
    }
    document.body.classList.add('chat-open');
    ensureBackButton();
    setNavActive('');
  }

  function hookOpenChat() {
    var header = $('chatHeader');
    var composer = $('composer');
    var onContactsTab = function () {
      var contacts = $('tabContacts');
      return !!(contacts && contacts.classList.contains('active'));
    };
    var maybeOpen = function () {
      if (chatSuppressed) return;
      // 节点页点击节点只是提示，不应进入聊天页
      if (!onContactsTab()) {
        chatOpenPending = false;
        return;
      }
      if (header && composer &&
          header.style.display !== 'none' &&
          composer.style.display !== 'none') {
        openChatMobile('');
      }
    };
    if (header && window.MutationObserver && !header.__focMobileObserved) {
      new MutationObserver(maybeOpen).observe(header, {
        attributes: true,
        attributeFilter: ['style']
      });
      header.__focMobileObserved = true;
    }
    var list = $('list');
    if (list && !list.__focMobileHooked) {
      // 必须用捕获阶段：核心 openChat() 会同步 renderList()，未读徽章消失时
      // node.el.innerHTML 被重建，点击目标在冒泡到 #list 前已脱离 DOM，
      // e.target.closest('.item') 会返回 null，导致第一次点击只消气泡、进不去会话页。
      list.addEventListener('click', function (e) {
        var item = (e.target && e.target.closest) ? e.target.closest('.item') : null;
        // 兜底：极端情况下目标已被移出 DOM，改用事件派发路径定位列表项
        if (!item && e.composedPath) {
          var path = e.composedPath();
          for (var i = 0; i < path.length; i++) {
            if (path[i] && path[i].classList && path[i].classList.contains('item')) { item = path[i]; break; }
          }
        }
        if (!item) return;
        if (!onContactsTab()) return;
        chatSuppressed = false;
        chatOpenPending = true;
        clearOpenTimers();
        openTimers.push(setTimeout(maybeOpen, 80));
        openTimers.push(setTimeout(maybeOpen, 320));
        openTimers.push(setTimeout(maybeOpen, 800));
        openTimers.push(setTimeout(function () {
          if (!document.body.classList.contains('chat-open')) {
            chatOpenPending = false;
          }
        }, 900));
      }, true);
      list.__focMobileHooked = true;
    }
  }

  var chatStickBottom = true;
  var lastViewportHeight = 0;
  var chatPinUntil = 0;
  var smoothChatScrollAnim = 0;
  // 每轮“打开会话贴底”生成新 token；用户主动滑动或查看器开关可整轮取消，避免回弹
  var chatPinToken = 0;

  function isChatNearBottom(box, margin) {
    return box.scrollHeight - box.scrollTop - box.clientHeight < margin;
  }

  function scrollChatToBottom(box) {
    if (!box) return;
    box.scrollTop = box.scrollHeight;
  }

  // 键盘动画期间逐帧贴底：消息列表随输入框一起平滑上移，而不是最后瞬跳
  var keyboardFollowRaf = 0;
  var keyboardFollowUntil = 0;
  var keyboardFollowSettleAt = 0;
  var keyboardFollowHeight = 0;
  function keyboardFollowStep() {
    keyboardFollowRaf = 0;
    var box = $('messages');
    if (!box || !document.body.classList.contains('chat-open') || !chatStickBottom) return;
    var viewport = window.visualViewport;
    var height = viewport ? viewport.height : window.innerHeight;
    var target = box.scrollHeight - box.clientHeight;
    if (Math.abs(box.scrollTop - target) > 0.5) box.scrollTop = target;
    var now = Date.now();
    if (height !== keyboardFollowHeight) {
      keyboardFollowHeight = height;
      keyboardFollowSettleAt = now + 120;
    }
    if (now < keyboardFollowUntil || now < keyboardFollowSettleAt) {
      keyboardFollowRaf = requestAnimationFrame(keyboardFollowStep);
    }
  }
  function startKeyboardFollow(duration) {
    if (keyboardFollowRaf) cancelAnimationFrame(keyboardFollowRaf);
    keyboardFollowRaf = 0;
    keyboardFollowUntil = Date.now() + (duration || 700);
    var viewport = window.visualViewport;
    keyboardFollowHeight = viewport ? viewport.height : window.innerHeight;
    keyboardFollowSettleAt = Date.now() + 120;
    if ($('messages') && document.body.classList.contains('chat-open') && chatStickBottom) {
      keyboardFollowRaf = requestAnimationFrame(keyboardFollowStep);
    }
  }

  // 平滑滚动到底部：新消息/图片高度变化时跟着向上滚动，而不是瞬间跳到底
  function animateChatScrollToBottom(box, duration) {
    if (!box) return;
    var target = box.scrollHeight - box.clientHeight;
    var start = box.scrollTop;
    if (smoothChatScrollAnim) {
      cancelAnimationFrame(smoothChatScrollAnim);
      smoothChatScrollAnim = 0;
    }
    if (target <= start + 1) {
      box.scrollTop = target;
      return;
    }
    if (!duration || (window.matchMedia &&
        window.matchMedia('(prefers-reduced-motion: reduce)').matches)) {
      box.scrollTop = target;
      return;
    }
    var t0 = performance.now();
    var step = function (now) {
      var t = Math.min(1, (now - t0) / duration);
      var ease = 1 - Math.pow(1 - t, 3);
      box.scrollTop = start + (target - start) * ease;
      smoothChatScrollAnim = t < 1 ? requestAnimationFrame(step) : 0;
    };
    smoothChatScrollAnim = requestAnimationFrame(step);
  }

  function pinChatToBottom(box, duration) {
    chatStickBottom = true;
    chatPinUntil = Date.now() + (duration || 1600);
    var token = ++chatPinToken;
    // 图片解码/布局会在首帧后继续撑高列表，打开会话后的一小段时间内持续贴底
    [0, 60, 150, 300, 520, 820, 1200, 1650].forEach(function (delay) {
      setTimeout(function () {
        if (token !== chatPinToken) return;   // 本轮已被用户手势/查看器开关取消
        if (!chatStickBottom) return;
        if (Date.now() < mediaScrollGuardUntil) return;
        if (!document.body.classList.contains('chat-open')) return;
        scrollChatToBottom(box);
      }, delay);
    });
  }

  // 输入法弹起/收起时，视口高度由系统 adjustResize 逐帧改变，聊天框会自然
  // 平滑跟随。早期这里用 FLIP 注入 translateY(delta) 反向抵消位移，会与原生
  // 布局位移叠加，出现「瞬移到两倍键盘高度又弹回」的闪烁，因此不再注入任何
  // transform；保留函数供 resize 处理链调用，避免改动其它逻辑。
  function easeKeyboardShift(delta) {
    return;
  }

  function handleChatViewportResize() {
    // 查看器开关会改变状态栏/视口高度，此时不做自动贴底，保持原滚动位置
    if (Date.now() < mediaScrollGuardUntil) return;
    var viewport = window.visualViewport;
    var height = viewport ? viewport.height : window.innerHeight;
    var delta = lastViewportHeight ? lastViewportHeight - height : 0;
    lastViewportHeight = height;
    if (Math.abs(delta) < 1) return;
    // 输入法弹起/收起：聊天框平滑提起/落下，而不是瞬间跳变
    easeKeyboardShift(delta);
    var box = $('messages');
    if (!box || !document.body.classList.contains('chat-open')) return;
    if (!chatStickBottom) return;
    // 每个 IME 帧都续期逐帧贴底，让聊天记录跟着输入框连续移动
    startKeyboardFollow(600);
  }

  function hookKeyboardScroll() {
    var box = $('messages');
    if (!box) return;
    var viewport = window.visualViewport;
    lastViewportHeight = viewport ? viewport.height : window.innerHeight;

    box.addEventListener('scroll', function () {
      if (Date.now() < chatPinUntil) return;
      chatStickBottom = isChatNearBottom(box, 140);
    }, { passive: true });

    // 用户主动滑动时立即终止本轮贴底（含尚未触发的延迟贴底），尊重阅读位置
    function cancelChatPinByUser() {
      chatPinUntil = 0;
      chatPinToken++;
      chatStickBottom = false;
      if (smoothChatScrollAnim) {
        cancelAnimationFrame(smoothChatScrollAnim);
        smoothChatScrollAnim = 0;
      }
    }
    box.addEventListener('touchmove', cancelChatPinByUser, { passive: true });
    box.addEventListener('wheel', cancelChatPinByUser, { passive: true });

    // 图片异步加载会改变 scrollHeight；加载完成后若仍贴底则平滑回到底部
    var onMediaSettled = function (event) {
      var target = event.target;
      if (!target || target.tagName !== 'IMG') return;
      if (!target.closest || !target.closest('#messages')) return;
      if (!document.body.classList.contains('chat-open')) return;
      if (Date.now() < mediaScrollGuardUntil) return;
      if (!chatStickBottom) return;
      animateChatScrollToBottom(box, 200);
    };
    document.addEventListener('load', onMediaSettled, true);
    document.addEventListener('error', onMediaSettled, true);

    // 消息行/图片高度变化时，只要仍贴底就跟随
    var contentObserver = new MutationObserver(function (mutations) {
      if (!document.body.classList.contains('chat-open')) return;
      if (Date.now() < mediaScrollGuardUntil) return;
      var addedRows = [];
      mutations.forEach(function (mutation) {
        Array.prototype.forEach.call(mutation.addedNodes || [], function (node) {
          if (node && node.nodeType === 1 && node.classList &&
              node.classList.contains('row')) {
            addedRows.push(node);
          }
        });
      });
      if (addedRows.length === 1) {
        // 单条新消息：气泡滑入，滚动交给核心的 smoothScrollToBottom
        var row = addedRows[0];
        row.classList.add('foc-msg-in');
        setTimeout(function () { row.classList.remove('foc-msg-in'); }, 520);
        return;
      }
      if (addedRows.length > 1) {
        // 首次渲染整段历史：不逐条动画，直接贴底
        if (chatStickBottom) scrollChatToBottom(box);
        return;
      }
      if (!chatStickBottom) return;
      animateChatScrollToBottom(box, 200);
    });
    contentObserver.observe(box, { childList: true, subtree: true });

    var input = $('input');
    if (input && !input.__focKeyboardHooked) {
      input.addEventListener('focus', function () {
        // 若原本就在底部附近，键盘弹出后逐帧跟随输入框上移
        chatStickBottom = isChatNearBottom(box, 220);
        startKeyboardFollow(900);
      });
      input.addEventListener('blur', function () {
        startKeyboardFollow(500);
      });
      input.__focKeyboardHooked = true;
    }

    if (viewport) {
      viewport.addEventListener('resize', handleChatViewportResize);
      viewport.addEventListener('scroll', handleChatViewportResize);
    }
    window.addEventListener('resize', handleChatViewportResize);

    // 仅在“刚进入会话页”时启动贴底；其它 class 变化（如查看器开关增删
    // foc-media-open）不再重新贴底，否则关闭查看器会把用户拉回底部
    var chatOpenPrev = document.body.classList.contains('chat-open');
    var observer = new MutationObserver(function () {
      var open = document.body.classList.contains('chat-open');
      if (open && !chatOpenPrev) {
        var height = viewport ? viewport.height : window.innerHeight;
        lastViewportHeight = height;
        pinChatToBottom(box, 1800);
      } else if (!open) {
        chatPinUntil = 0;
        chatPinToken++;
      }
      chatOpenPrev = open;
    });
    observer.observe(document.body, {
      attributes: true,
      attributeFilter: ['class']
    });
  }

  function hookMessageMenu() {
    var messages = $('messages');
    if (!messages) return;
    var timer = 0;
    var startX = 0;
    var startY = 0;
    messages.addEventListener('touchstart', function (e) {
      var row = e.target.closest ? e.target.closest('.row') : null;
      if (!row || !row.dataset.msgId) return;
      var touch = e.touches && e.touches[0];
      if (!touch) return;
      startX = touch.clientX;
      startY = touch.clientY;
      clearTimeout(timer);
      timer = setTimeout(function () {
        var event = new MouseEvent('contextmenu', {
          bubbles: true,
          cancelable: true,
          clientX: startX,
          clientY: startY
        });
        e.target.dispatchEvent(event);
      }, 480);
    }, { passive: true });
    messages.addEventListener('touchmove', function (e) {
      var touch = e.touches && e.touches[0];
      if (!touch) return;
      if (Math.abs(touch.clientX - startX) > 10 || Math.abs(touch.clientY - startY) > 10) {
        clearTimeout(timer);
      }
    }, { passive: true });
    messages.addEventListener('touchend', function () { clearTimeout(timer); }, { passive: true });
    messages.addEventListener('touchcancel', function () { clearTimeout(timer); }, { passive: true });
  }

  function hookDownloadLinks() {
    document.addEventListener('click', function (e) {
      if (!android || !e.target.closest) return;
      var link = e.target.closest('a[href*="/api/files/"][href*="/download"]');
      if (!link) return;
      e.preventDefault();
      var name = '';
      var viewerName = $('imgViewerName');
      if (link.id === 'imgViewerDl' && viewerName) {
        name = (viewerName.textContent || '').trim();
      }
      var card = link.closest('.filecard');
      if (!name && card) {
        var fname = card.querySelector('.fname');
        if (fname) name = (fname.textContent || '').trim();
      }
      if (!name) {
        var thumb = link.closest('.imgthumb');
        if (thumb) name = thumb.getAttribute('data-name') || '';
      }
      if (!name) {
        try {
          var path = new URL(link.href, location.href).pathname;
          name = decodeURIComponent(path.substring(path.lastIndexOf('/') + 1)) || 'foc-file';
        } catch (_) {
          name = 'foc-file';
        }
      }
      android.saveFile(link.href, name);
    }, true);
  }

  function syncTheme() {
    if (!android) return;
    var explicit = document.documentElement.getAttribute('data-theme');
    var dark = explicit === 'dark';
    if (!explicit || explicit === 'system') {
      dark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
    }
    try {
      android.setTheme(!!dark);
    } catch (_) {
    }
  }

  function hookTabs() {
    var contacts = $('tabContacts');
    var peers = $('tabPeers');
    if (contacts) {
      contacts.addEventListener('click', function () {
        setNavActive('contacts');
        syncNetCardVisibility();
      });
    }
    if (peers) {
      peers.addEventListener('click', function () {
        setNavActive('peers');
        syncNetCardVisibility();
      });
    }
    var observer = new MutationObserver(function () {
      if ($('tabPeers') && $('tabPeers').classList.contains('active')) {
        setNavActive('peers');
      } else {
        setNavActive('contacts');
      }
      syncNetCardVisibility();
    });
    if (peers) observer.observe(peers, { attributes: true, attributeFilter: ['class'] });
  }

  // 点击「发送」按钮默认会把焦点从输入框抢走，导致输入法收起；
  // 发送后应保持焦点与键盘，方便连续输入。
  function hookSendKeepFocus() {
    var input = $('input');
    var sendBtn = $('sendBtn');
    if (!input || !sendBtn || sendBtn.__focKeepFocusHooked) return;
    sendBtn.__focKeepFocusHooked = true;
    // 按下时阻止默认焦点转移（不阻止 click，原发送逻辑照常执行）
    sendBtn.addEventListener('mousedown', function (e) {
      if (e.cancelable && e.preventDefault) e.preventDefault();
    });
    // 兜底：少数 WebView 仍会失焦，发送后立刻恢复（仅当发送前输入框已聚焦，
    // 避免把表情发送等本来不弹键盘的场景强行拉起输入法）
    sendBtn.addEventListener('click', function () {
      var wasFocused = document.activeElement === input;
      if (!wasFocused) return;
      setTimeout(function () {
        if (!document.body.classList.contains('chat-open')) return;
        if (document.activeElement !== input) {
          try { input.focus(); } catch (_) {}
        }
      }, 0);
    });
  }

  // 表情发送后不要主动聚焦输入框，避免弹出输入法
  var emojiFocusBlockUntil = 0;

  function hookEmojiFocusBlock() {
    var input = $('input');
    if (!input || input.__focEmojiFocusPatched) return;
    var nativeFocus = input.focus;
    input.focus = function () {
      if (Date.now() < emojiFocusBlockUntil) return;
      return nativeFocus.apply(this, arguments);
    };
    var mark = function (e) {
      var cell = e.target && e.target.closest ? e.target.closest('.emoji-cell') : null;
      if (!cell) return;
      emojiFocusBlockUntil = Date.now() + 800;
    };
    var pop = $('emojiPopoverGrid');
    var modal = $('emojiGrid');
    if (pop) pop.addEventListener('click', mark, true);
    if (modal) modal.addEventListener('click', mark, true);
    input.__focEmojiFocusPatched = true;
  }

  // 图片/视频一键保存到系统相册
  function attachMediaSave(card) {
    if (!android || !android.saveMedia || !card || card.querySelector('.fsave')) return;
    var img = card.querySelector('.imgthumb img');
    var video = card.querySelector('video.vidthumb');
    var media = video || img;
    if (!media) return;
    var src = media.getAttribute('src') || '';
    if (!src) return;
    var nameEl = card.querySelector('.fname');
    var name = video
      ? ((nameEl && nameEl.textContent) || '视频')
      : (img.getAttribute('data-name') || (nameEl && nameEl.textContent) || '图片');
    var kind = video ? 'video' : 'image';
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'fsave';
    btn.textContent = '保存到相册';
    btn.addEventListener('click', function (e) {
      e.preventDefault();
      e.stopPropagation();
      var absolute = src;
      try { absolute = new URL(src, location.href).href; } catch (_) {}
      android.saveMedia(absolute, name, kind);
    });
    card.appendChild(btn);
  }

  function scanMediaCards(root) {
    var scope = root || document;
    if (!scope.querySelectorAll) return;
    var cards = scope.querySelectorAll('.filecard');
    Array.prototype.forEach.call(cards, function(card){
      attachMediaSave(card);
      prepareVideoCard(card);
    });
  }

  function buildViewerSave() {
    if (!android || !android.saveMedia) return;
    var bar = document.querySelector('.img-viewer-bar');
    if (!bar || $('focViewerSave')) return;
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.id = 'focViewerSave';
    btn.className = 'iconbtn foc-viewer-save';
    btn.textContent = '保存';
    btn.addEventListener('click', function () {
      var img = $('imgViewerImg');
      var nameEl = $('imgViewerName');
      var name = nameEl ? (nameEl.textContent || '').trim() : '';
      if (!img || !img.src) return;
      android.saveMedia(img.src, name || '图片', 'image');
    });
    var anchor = $('imgViewerDl');
    if (anchor && anchor.parentNode === bar) bar.insertBefore(btn, anchor);
    else bar.appendChild(btn);
  }

  function hookMediaSave() {
    if (!android || !android.saveMedia) return;
    buildViewerSave();
    scanMediaCards(document);
    var box = $('messages');
    if (box && !box.__focMediaObserved && window.MutationObserver) {
      new MutationObserver(function () { scanMediaCards(box); })
        .observe(box, { childList: true, subtree: true });
      box.__focMediaObserved = true;
    }
  }

  // 弹窗/抽屉/图片查看器打开时，同步压暗系统状态栏与导航栏区域
  var chromeDimmed = false;
  var chromeMediaOpen = false;

  function syncChromeDim() {
    if (!android) return;
    var viewer = $('imgViewer');
    var media = $('focMediaViewer');
    var mediaOpen = !!((viewer && viewer.classList.contains('open')) ||
                       (media && media.classList.contains('open')));
    if (mediaOpen !== chromeMediaOpen) {
      chromeMediaOpen = mediaOpen;
      if (android.setChromeMedia) {
        try { android.setChromeMedia(mediaOpen); } catch (_) {}
      }
    }
    if (!android.setChromeDim) return;
    var dimmed = mediaOpen;
    var modals = document.querySelectorAll('.modal-mask.open');
    if (modals.length) dimmed = true;
    var mask = $('mask');
    if (mask && mask.classList.contains('open')) dimmed = true;
    var sheetMask = $('focSheetMask');
    if (sheetMask && sheetMask.classList.contains('open')) dimmed = true;
    if (dimmed === chromeDimmed) return;
    chromeDimmed = dimmed;
    try { android.setChromeDim(dimmed); } catch (_) {}
  }

  function hookChromeDim() {
    if (!android || !android.setChromeDim) return;
    if (!window.MutationObserver) return;
    var observer = new MutationObserver(syncChromeDim);
    var opts = { attributes: true, attributeFilter: ['class'] };
    Array.prototype.forEach.call(document.querySelectorAll('.modal-mask'), function (el) {
      observer.observe(el, opts);
    });
    ['mask', 'focSheetMask', 'imgViewer', 'focMediaViewer'].forEach(function (id) {
      var el = $(id);
      if (el) observer.observe(el, opts);
    });
    syncChromeDim();
  }

  function syncUnreadBadge() {
    var badge = $('focMsgBadge');
    if (!badge) return;
    var match = /^\((\d+)\)/.exec(document.title || '');
    var count = match ? parseInt(match[1], 10) : 0;
    if (!count) {
      badge.hidden = true;
      badge.textContent = '0';
      return;
    }
    badge.hidden = false;
    badge.textContent = count > 99 ? '99+' : String(count);
  }

  /** 未读数由核心页面写入 document.title（如 "(3) FOC"），这里同步到底部“消息”角标。 */
  function hookUnreadBadge() {
    syncUnreadBadge();
    var title = document.querySelector('title');
    if (title && window.MutationObserver) {
      new MutationObserver(syncUnreadBadge).observe(title, {
        childList: true,
        characterData: true,
        subtree: true
      });
    }
  }

  // 输入框贴底悬浮：按输入框实际高度给消息列表留底部内边距。
  // 聊天记录可以一直铺到页面底部，不再出现输入框上方那条空白带。
  function hookComposerInset() {
    var composer = $('composer');
    var box = $('messages');
    if (!composer || !box) return;
    var lastHeight = -1;
    function sync() {
      // 仅窄屏（手机）为悬浮输入框；平板/桌面输入框仍在文档流中
      if (!window.matchMedia || !window.matchMedia('(max-width: 839px)').matches) {
        if (lastHeight !== -1) {
          lastHeight = -1;
          box.style.paddingBottom = '';
          document.documentElement.style.removeProperty('--foc-composer-h');
        }
        return;
      }
      var visible = composer.offsetParent !== null && composer.offsetHeight > 0;
      var h = visible ? composer.offsetHeight : 0;
      if (h === lastHeight) return;
      lastHeight = h;
      document.documentElement.style.setProperty('--foc-composer-h', (h || 52) + 'px');
      box.style.paddingBottom = visible ? (h + 18) + 'px' : '';
    }
    sync();
    if (window.ResizeObserver) {
      new ResizeObserver(sync).observe(composer);
    }
    var input = $('input');
    if (input) input.addEventListener('input', sync);
    window.addEventListener('resize', sync);
  }

  function init() {
    buildBottomNav();
    buildSettingsSheet();
    buildNetCard();
    buildCardQrButton();
    buildMediaViewer();
    ensureBackButton();
    hookOpenChat();
    hookMessageMenu();
    hookDownloadLinks();
    hookMediaViewerClicks();
    hookTabs();
    hookNetworkStatus();
    hookKeyboardScroll();
    hookComposerInset();
    hookEmojiFocusBlock();
    hookSendKeepFocus();
    hookMediaSave();
    hookChromeDim();
    hookUnreadBadge();
    syncNetCardState();
    syncNetCardVisibility();
    syncTheme();
    if (window.MutationObserver) {
      new MutationObserver(syncTheme).observe(document.documentElement, {
        attributes: true,
        attributeFilter: ['data-theme']
      });
    }
    var input = $('input');
    if (input) {
      input.setAttribute('placeholder', '输入消息…');
    }
    document.documentElement.style.setProperty('--foc-mobile', '1');
  }

  window.FocMobileInit = init;
  window.FocBack = function () {
    // 按窗口层级从最上层开始，每次返回只关闭一层
    var media = $('focMediaViewer');
    if (media && media.classList.contains('open')) {
      closeMediaViewer();
      return true;
    }
    var viewer = $('imgViewer');
    if (viewer && viewer.classList.contains('open')) {
      var viewerClose = $('imgViewerClose');
      if (viewerClose) viewerClose.click();
      else viewer.classList.remove('open');
      return true;
    }

    var modals = document.querySelectorAll('.modal-mask.open');
    if (modals.length) {
      var modal = modals[modals.length - 1];
      if (modal.id === 'uiDialog') {
        var cancel = $('uiDialogCancel');
        if (cancel) cancel.click();
        else modal.classList.remove('open');
      } else {
        var modalClose = modal.querySelector('.close');
        if (modalClose) modalClose.click();
        else modal.classList.remove('open');
      }
      return true;
    }

    var menu = $('msgMenu');
    if (menu && menu.classList.contains('open')) {
      document.body.click();
      return true;
    }

    var sheet = $('focSettingsSheet');
    if (settingsOpen || (sheet && sheet.classList.contains('open'))) {
      closeSettings();
      return true;
    }

    var drawer = $('drawer');
    if (drawer && drawer.classList.contains('open')) {
      var drawerClose = $('drawerClose');
      if (drawerClose) drawerClose.click();
      else drawer.classList.remove('open');
      return true;
    }

    var emoji = $('emojiPopover');
    if (emoji && (emoji.classList.contains('open') || emoji.classList.contains('closing'))) {
      var emojiBtn = $('emojiBtn');
      if (emojiBtn) emojiBtn.click();
      emoji.classList.remove('open');
      emoji.classList.remove('closing');
      return true;
    }

    // 打开会话的延迟触发还在排队时按返回：直接取消，避免退回主页后又弹回聊天页
    if (chatOpenPending && !document.body.classList.contains('chat-open')) {
      chatOpenPending = false;
      clearOpenTimers();
      chatSuppressed = true;
      notifyChatClosed();   // openChat 可能已同步执行，同样需要复位核心 currentPeer
      return true;
    }

    if (document.body.classList.contains('chat-open')) {
      closeChat();
      return true;
    }

    var peers = $('tabPeers');
    if (peers && peers.classList.contains('active')) {
      var contacts = $('tabContacts');
      if (contacts) contacts.click();
      setNavActive('contacts');
      syncNetCardVisibility();
      return true;
    }

    return false;
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
