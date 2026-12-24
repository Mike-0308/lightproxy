(function () {
  'use strict';

  // 挂在轻代理面板的 /api/term 下（原来是独立应用的根路径）
  var BASE = '/api/term';
  var $ = function (sel) { return document.querySelector(sel); };
  var TOKEN_KEY = 'fnwt_token';
  var LS = {
    theme: 'fnwt_theme', font: 'fnwt_font', quick: 'fnwt_quick', files: 'fnwt_files_open'
  };
  var DEFAULT_QUICK = [
    'ls -la', 'df -h', 'free -h', 'uptime', 'docker ps', 'cd /vol1', 'top', 'clear'
  ];

  var state = {
    lockEnabled: false,
    locked: false,
    conns: [],
    sessions: [],
    tabs: [],
    active: null,
    tabSeq: 0,
    files: { conn: '', path: '', entries: [], parent: '', selected: null },
    filesOpen: localStorage.getItem(LS.files) !== '0',
    quick: (function () {
      try {
        var v = JSON.parse(localStorage.getItem(LS.quick));
        return Array.isArray(v) && v.length ? v : DEFAULT_QUICK.slice();
      } catch (e) { return DEFAULT_QUICK.slice(); }
    })(),
    fontSize: parseInt(localStorage.getItem(LS.font) || '14', 10)
  };

  // ---------------------------------------------------------------- utils
  function toast(msg, type) {
    var el = document.createElement('div');
    el.className = 'toast ' + (type || '');
    el.textContent = msg;
    $('#toastWrap').appendChild(el);
    setTimeout(function () { el.remove(); }, type === 'error' ? 5000 : 2800);
  }

  function bytesToB64(str) {
    var bytes = new TextEncoder().encode(str);
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  function b64ToBytes(b64) {
    var bin = atob(b64);
    var arr = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    return arr;
  }

  // 复制：HTTPS / localhost 用 Clipboard API；HTTP 内网下 navigator.clipboard 不可用，
  // 退回 execCommand('copy')（必须在点击/按键的同步调用栈里执行）
  function legacyCopy(text) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.left = '-9999px';
    ta.style.top = '0';
    document.body.appendChild(ta);
    ta.select();
    try { ta.setSelectionRange(0, ta.value.length); } catch (e) {}
    var ok = false;
    try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    ta.remove();
    return ok;
  }

  function copyText(text) {
    if (!text) return Promise.resolve(false);
    if (navigator.clipboard && navigator.clipboard.writeText && window.isSecureContext) {
      return navigator.clipboard.writeText(text).then(function () { return true; })
        .catch(function () { return legacyCopy(text); });
    }
    return Promise.resolve(legacyCopy(text));
  }

  function sendTermInput(tab, text) {
    if (tab && tab.ws && tab.ws.readyState === WebSocket.OPEN && text) {
      tab.ws.send(JSON.stringify({ type: 'input', b64: true, data: bytesToB64(text) }));
      return true;
    }
    return false;
  }

  // 粘贴：安全上下文可直接读剪贴板。HTTP 下浏览器禁止 JS 读取剪贴板，
  // 聚焦终端并提示 Ctrl+V —— xterm.js 自己监听 paste 事件，会把 clipboardData 送进会话
  function pasteInto(tab) {
    if (tab && tab.term) tab.term.focus();
    if (navigator.clipboard && navigator.clipboard.readText && window.isSecureContext) {
      return navigator.clipboard.readText().then(function (text) {
        if (!sendTermInput(tab, text)) toast('终端未连接', 'error');
      }).catch(function () { toast('无法读取剪贴板，请按 Ctrl+V 粘贴', 'error'); });
    }
    toast('请按 Ctrl+V 粘贴');
    return Promise.resolve();
  }

  // 判断焦点是否在可编辑表单里（xterm 的隐藏 helper textarea 不算，
  // 它代表终端本身，Ctrl+V 应交给终端而不是表单）
  function isEditableTarget(node) {
    if (!node || node === document.body || node === document.documentElement) return false;
    if (node.classList && node.classList.contains('xterm-helper-textarea')) return false;
    var tag = node.tagName;
    if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return true;
    return !!(node.isContentEditable || (node.closest && node.closest('[contenteditable="true"]')));
  }

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function fmtSize(n) {
    if (n == null) return '-';
    if (n < 1024) return n + ' B';
    var u = ['K', 'M', 'G', 'T'], i = -1, v = n;
    while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
    return v.toFixed(v < 10 ? 1 : 0) + u[i];
  }

  function fmtTime(ts) {
    if (!ts) return '-';
    var d = new Date(ts * 1000);
    var p = function (x) { return x < 10 ? '0' + x : '' + x; };
    return (d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' + p(d.getHours()) + ':' + p(d.getMinutes());
  }

  function authToken() {
    try { return sessionStorage.getItem(TOKEN_KEY) || ''; } catch (e) { return ''; }
  }

  function setAuthToken(t) {
    try {
      if (t) sessionStorage.setItem(TOKEN_KEY, t);
      else sessionStorage.removeItem(TOKEN_KEY);
    } catch (e) {}
  }

  function api(path, opts) {
    opts = opts || {};
    opts.headers = Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {});
    var tok = authToken();
    if (tok) opts.headers['X-Auth-Token'] = tok;
    return fetch(BASE + path, opts).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (r.status === 401 && path.indexOf('/auth/') !== 0) {
          handleLocked(j.error || '应用已锁定，请输入访问密码');
        }
        if (!r.ok || j.ok === false) {
          var err = new Error(j.error || ('HTTP ' + r.status));
          err.status = r.status;
          throw err;
        }
        return j;
      });
    });
  }

  function wsUrl(params) {
    params = Object.assign({}, params);
    var tok = authToken();
    if (tok) params.token = tok;
    var proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    var q = Object.keys(params).map(function (k) {
      return encodeURIComponent(k) + '=' + encodeURIComponent(params[k]);
    }).join('&');
    return proto + '//' + location.host + BASE + '/ws?' + q;
  }

  // ---------------------------------------------------------------- modal
  function showModal(title, bodyNode, buttons, wide) {
    $('#modalTitle').textContent = title;
    var body = $('#modalBody');
    body.innerHTML = '';
    body.appendChild(bodyNode);
    var foot = $('#modalFoot');
    foot.innerHTML = '';
    (buttons || []).forEach(function (b) {
      var btn = document.createElement('button');
      btn.className = 'btn ' + (b.cls || '');
      btn.textContent = b.label;
      btn.onclick = function () {
        if (b.onClick) {
          if (b.onClick(btn) === false) return;
        }
        closeModal();
      };
      foot.appendChild(btn);
    });
    $('#modal').classList.toggle('wide', !!wide);
    $('#modalBackdrop').classList.remove('hidden');
  }

  function closeModal() { $('#modalBackdrop').classList.add('hidden'); }

  function el(tag, attrs, children) {
    var n = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) { n.setAttribute(k, attrs[k]); });
    (children || []).forEach(function (c) { n.appendChild(typeof c === 'string' ? document.createTextNode(c) : c); });
    return n;
  }

  // ---------------------------------------------------------------- data
  function loadConnections() {
    return api('/connections').then(function (d) {
      state.conns = d.connections || [];
      renderConnections();
      return state.conns;
    }).catch(function (e) { toast('加载连接失败: ' + e.message, 'error'); });
  }

  function loadSessions() {
    return api('/sessions').then(function (d) {
      state.sessions = d.sessions || [];
      renderSessions();
      return state.sessions;
    }).catch(function () {});
  }

  function renderConnections() {
    var box = $('#connList');
    box.innerHTML = '';
    var activeConn = state.active && state.active.conn_id;
    state.conns.forEach(function (c) {
      var icon = c.type === 'local' ? '⌘' : (c.type === 'ssh' ? 'SSH' : 'TEL');
      var item = el('div', { class: 'conn-item' + (activeConn === c.id ? ' active' : ''), title: c.name });
      item.appendChild(el('div', { class: 'conn-icon ' + c.type }, [icon]));
      var meta = el('div', { class: 'conn-meta' }, [
        el('div', { class: 'conn-name' }, [c.name]),
        el('div', { class: 'conn-sub' }, [c.type === 'local' ? (c.shell || '本机 Shell') : (c.user + '@' + c.host + ':' + c.port)])
      ]);
      item.appendChild(meta);
      var tools = el('div', { class: 'conn-tools' });
      var edit = el('button', { title: '编辑' }, ['✎']);
      edit.onclick = function (e) { e.stopPropagation(); showConnForm(c); };
      tools.appendChild(edit);
      item.appendChild(tools);
      item.onclick = function () { openTab(c.id, null); };
      box.appendChild(item);
    });
  }

  function renderSessions() {
    var box = $('#sessionList');
    box.innerHTML = '';
    var bound = {};
    state.tabs.forEach(function (t) { if (t.sid) bound[t.sid] = true; });
    var list = state.sessions.filter(function (s) { return !bound[s.sid]; });
    if (!list.length) {
      box.appendChild(el('div', { class: 'conn-sub', style: 'padding:6px 8px' }, ['暂无后台会话']));
      return;
    }
    list.forEach(function (s) {
      var item = el('div', { class: 'sess-item', title: s.label + ' · ' + s.sid });
      item.appendChild(el('span', { class: 'sess-dot' + (s.alive ? '' : ' dead') }));
      item.appendChild(el('div', { class: 'conn-meta' }, [
        el('div', { class: 'conn-name' }, [s.label]),
        el('div', { class: 'conn-sub' }, [(s.alive ? '运行中 · ' : '已结束 · ') + s.sid])
      ]));
      var x = el('button', { class: 'sess-x', title: '结束会话' }, ['✕']);
      x.onclick = function (e) {
        e.stopPropagation();
        api('/sessions/close', { method: 'POST', body: JSON.stringify({ sid: s.sid }) })
          .then(function () { toast('已结束会话'); loadSessions(); }).catch(function (err) { toast(err.message, 'error'); });
      };
      item.appendChild(x);
      item.onclick = function () { openTab(s.conn_id, s.sid); };
      box.appendChild(item);
    });
  }

  // ---------------------------------------------------------------- tabs & terminal
  function termTheme() {
    return {
      background: '#0b0f18', foreground: '#d5e0f0', cursor: '#4ade80',
      selectionBackground: 'rgba(59,130,246,.35)',
      black: '#1e2433', red: '#f87171', green: '#4ade80', yellow: '#fbbf24',
      blue: '#60a5fa', magenta: '#c084fc', cyan: '#22d3ee', white: '#e2e8f0',
      brightBlack: '#64748b', brightRed: '#fca5a5', brightGreen: '#86efac',
      brightYellow: '#fde047', brightBlue: '#93c5fd', brightMagenta: '#d8b4fe',
      brightCyan: '#67e8f9', brightWhite: '#f8fafc'
    };
  }

  function makeTerminal(host, tab) {
    var term = new Terminal({
      fontFamily: 'Consolas, "Cascadia Mono", "Sarasa Mono SC", "Microsoft YaHei Mono", monospace',
      fontSize: state.fontSize,
      lineHeight: 1.2,
      cursorBlink: true,
      scrollback: 8000,
      allowTransparency: false,
      theme: termTheme()
    });
    var fit = new FitAddon.FitAddon();
    term.loadAddon(fit);
    term.loadAddon(new WebLinksAddon.WebLinksAddon());
    term.open(host);
    try { fit.fit(); } catch (e) {}

    term.onData(function (data) {
      if (tab.ws && tab.ws.readyState === WebSocket.OPEN) {
        tab.ws.send(JSON.stringify({ type: 'input', b64: true, data: bytesToB64(data) }));
      }
    });

    host.addEventListener('contextmenu', function (ev) {
      ev.preventDefault();
      var sel = term.getSelection();
      var menu = el('div', { class: 'toast-wrap', style: 'right:auto;bottom:auto;left:' + ev.clientX + 'px;top:' + ev.clientY + 'px' });
      if (sel) {
        var c = el('div', { class: 'toast', style: 'cursor:pointer' }, ['复制选中文本']);
        c.onclick = function () {
          menu.remove();
          copyText(sel).then(function (ok) { toast(ok ? '已复制' : '复制失败，请按 Ctrl+C', ok ? 'ok' : 'error'); });
        };
        menu.appendChild(c);
      }
      var p = el('div', { class: 'toast', style: 'cursor:pointer' }, ['粘贴 (Ctrl+V)']);
      p.onclick = function () {
        menu.remove();
        pasteInto(tab);
      };
      menu.appendChild(p);
      document.body.appendChild(menu);
      var close = function (e) { if (!menu.contains(e.target)) { menu.remove(); document.removeEventListener('mousedown', close); } };
      setTimeout(function () { document.addEventListener('mousedown', close); }, 0);
    });

    return { term: term, fit: fit };
  }

  function openTab(connId, sid) {
    var conn = state.conns.find(function (c) { return c.id === connId; });
    if (sid) {
      var existing = state.tabs.find(function (t) { return t.sid === sid; });
      if (existing) { activateTab(existing.id); return; }
    }
    if (!conn) {
      var s = state.sessions.find(function (x) { return x.sid === sid; });
      if (s) conn = state.conns.find(function (c) { return c.id === s.conn_id; });
    }
    if (!conn) { toast('连接不存在', 'error'); return; }

    var tab = {
      id: 't' + (++state.tabSeq),
      conn_id: conn.id,
      label: conn.name,
      sid: sid || null,
      ws: null,
      manualClose: false,
      retry: 0,
      retryTimer: null,
      host: null,
      term: null,
      fit: null
    };
    state.tabs.push(tab);
    renderTabs();
    activateTab(tab.id);
    connectTab(tab);
    setFilesConn(conn.id);
  }

  function connectTab(tab) {
    tab.manualClose = false;
    if (tab.retryTimer) { clearTimeout(tab.retryTimer); tab.retryTimer = null; }
    var cols = tab.term ? tab.term.cols : 80;
    var rows = tab.term ? tab.term.rows : 24;
    var params = tab.sid ? { sid: tab.sid, cols: cols, rows: rows } : { conn: tab.conn_id, cols: cols, rows: rows };
    var ws;
    try { ws = new WebSocket(wsUrl(params)); }
    catch (e) { toast('WebSocket 创建失败: ' + e.message, 'error'); return; }
    tab.ws = ws;

    ws.onmessage = function (ev) {
      var msg;
      try { msg = JSON.parse(ev.data); } catch (e) { return; }
      if (msg.type === 'attach') {
        tab.retry = 0;
        if (msg.session && msg.session.sid) {
          tab.sid = msg.session.sid;
          renderTabs();
          loadSessions();
        }
        setStatus('ok', '已连接');
      } else if (msg.type === 'output') {
        if (msg.b64 && tab.term) tab.term.write(b64ToBytes(msg.b64));
      } else if (msg.type === 'status') {
        if (msg.alive === false) {
          setStatus('busy', '会话已结束');
          toast('会话已结束 (exit ' + msg.exit_code + ')', 'error');
          loadSessions();
        }
      } else if (msg.type === 'error') {
        toast(msg.message || '终端错误', 'error');
      }
    };

    ws.onopen = function () {
      if (tab.fit) { try { tab.fit.fit(); } catch (e) {} }
      sendResize(tab);
    };

    ws.onclose = function () {
      if (tab.ws !== ws) return;
      tab.ws = null;
      if (tab.manualClose) return;
      // 会话常驻服务端, 自动带 sid 重连以恢复屏幕
      setStatus('busy', '重连中…');
      tab.retry++;
      var delay = Math.min(8000, 400 * Math.pow(1.7, Math.min(tab.retry, 6)));
      tab.retryTimer = setTimeout(function () {
        if (!tab.manualClose && state.tabs.indexOf(tab) >= 0) connectTab(tab);
      }, delay);
    };
    ws.onerror = function () {};
  }

  function sendResize(tab) {
    if (tab.ws && tab.ws.readyState === WebSocket.OPEN && tab.term) {
      tab.ws.send(JSON.stringify({ type: 'resize', cols: tab.term.cols, rows: tab.term.rows }));
    }
  }

  function setStatus(kind, text) {
    var pill = $('#statusPill');
    pill.className = 'status-pill' + (kind === 'ok' ? '' : ' ' + kind);
    pill.innerHTML = '<i></i>' + esc(text);
  }

  function renderTabs() {
    var bar = $('#tabs');
    bar.innerHTML = '';
    state.tabs.forEach(function (t) {
      var item = el('div', { class: 'tab' + (state.active === t.id ? ' active' : '') });
      item.appendChild(el('span', {}, [t.label + (t.sid ? ' · ' + t.sid.slice(0, 4) : '')]));
      var x = el('button', { class: 'tab-x', title: '仅关闭界面，保留后台会话' }, ['✕']);
      x.onclick = function (e) { e.stopPropagation(); closeTab(t.id); };
      item.appendChild(x);
      item.onclick = function () { activateTab(t.id); };
      bar.appendChild(item);
    });
  }

  function activateTab(id) {
    state.active = id;
    var area = $('#terminalArea');
    area.innerHTML = '';
    state.tabs.forEach(function (t) {
      t.host = null; t.term = null; t.fit = null;
    });
    var tab = state.tabs.find(function (t) { return t.id === id; });
    if (tab) {
      var host = el('div', { class: 'term-host' });
      area.appendChild(host);
      tab.host = host;
      var mt = makeTerminal(host, tab);
      tab.term = mt.term;
      tab.fit = mt.fit;
      sendResize(tab);
      if (tab.conn_id) setFilesConn(tab.conn_id, true);
    } else {
      renderEmpty();
    }
    renderTabs();
    renderConnections();
    renderSessions();
  }

  function renderEmpty() {
    var e = el('div', { class: 'empty-state' });
    e.appendChild(el('div', { class: 'empty-logo' }, ['>_']));
    e.appendChild(el('div', { class: 'empty-title' }, ['选择一个连接开始']));
    e.appendChild(el('div', { class: 'empty-desc' }, ['支持本机 Shell、SSH 与 Telnet；关闭页面后任务继续运行，回来可随时重新接入。']));
    var b = el('button', { class: 'btn primary' }, ['打开本机 Shell']);
    b.onclick = function () { openTab('local', null); };
    e.appendChild(b);
    $('#terminalArea').appendChild(e);
  }

  function closeTab(id) {
    var idx = state.tabs.findIndex(function (t) { return t.id === id; });
    if (idx < 0) return;
    var tab = state.tabs[idx];
    tab.manualClose = true;
    if (tab.retryTimer) clearTimeout(tab.retryTimer);
    if (tab.ws) {
      try { tab.ws.send(JSON.stringify({ type: 'detach' })); } catch (e) {}
      try { tab.ws.close(); } catch (e) {}
    }
    state.tabs.splice(idx, 1);
    if (state.active === id) {
      var next = state.tabs[Math.min(idx, state.tabs.length - 1)];
      activateTab(next ? next.id : null);
    } else {
      renderTabs();
      renderSessions();
    }
    loadSessions();
  }

  function sendQuick(cmd) {
    var tab = state.tabs.find(function (t) { return t.id === state.active; });
    if (!tab || !tab.ws || tab.ws.readyState !== WebSocket.OPEN) {
      toast('请先打开一个终端', 'error'); return;
    }
    tab.ws.send(JSON.stringify({ type: 'input', b64: true, data: bytesToB64(cmd + '\n') }));
    tab.term.focus();
  }

  // ---------------------------------------------------------------- files
  function setFilesConn(connId, keepPath) {
    var conn = state.conns.find(function (c) { return c.id === connId; });
    if (!conn) return;
    if (conn.type === 'telnet') {
      $('#filesConnLabel').textContent = 'Telnet 不支持';
      $('#fileList').innerHTML = '<div class="empty-state" style="height:auto;padding:30px 10px">Telnet 连接不支持文件浏览</div>';
      return;
    }
    if (state.files.conn !== connId || !keepPath) {
      state.files.conn = connId;
      state.files.path = '';
    }
    $('#filesConnLabel').textContent = connId === 'local' ? '本机' : conn.name;
    loadFiles(state.files.path);
  }

  function loadFiles(path) {
    var conn = state.files.conn;
    if (!conn) return;
    var q = 'conn=' + encodeURIComponent(conn) + '&path=' + encodeURIComponent(path || '');
    return api('/files?' + q).then(function (d) {
      state.files.path = d.path;
      state.files.parent = d.parent;
      state.files.entries = d.entries || [];
      state.files.selected = null;
      renderPath();
      renderFiles();
    }).catch(function (e) { toast('读取目录失败: ' + e.message, 'error'); });
  }

  function renderPath() {
    var bar = $('#pathbar');
    bar.innerHTML = '';
    var p = state.files.path || '/';
    var parts = p.split('/').filter(Boolean);
    var cur = '';
    var root = el('span', { class: 'crumb', title: '根目录' }, ['/']);
    root.onclick = function () { loadFiles('/'); };
    bar.appendChild(root);
    parts.forEach(function (part, i) {
      cur += '/' + part;
      var target = cur;
      var c = el('span', { class: 'crumb' }, [part]);
      c.onclick = function () { loadFiles(target); };
      bar.appendChild(c);
      if (i < parts.length - 1) bar.appendChild(document.createTextNode('›'));
    });
  }

  function renderFiles() {
    var list = $('#fileList');
    list.innerHTML = '';
    $('#fileCount').textContent = state.files.entries.length + ' 项';
    state.files.entries.forEach(function (f) {
      var row = el('div', { class: 'frow', title: f.name + (f.link_to ? ' → ' + f.link_to : '') });
      var icon = f.type === 'd' ? '📁' : (f.type === 'l' ? '🔗' : '📄');
      row.appendChild(el('div', { class: 'ficon ' + (f.type === 'd' ? 'dir' : f.type === 'l' ? 'link' : 'file') }, [icon]));
      row.appendChild(el('div', { class: 'fname' }, [f.name]));
      row.appendChild(el('div', { class: 'fsize' }, [f.type === 'd' ? '-' : fmtSize(f.size)]));
      row.appendChild(el('div', { class: 'ftime' }, [fmtTime(f.mtime)]));
      row.appendChild(el('div', { class: 'fperm' }, [f.perm || '']));
      row.ondblclick = function (e) { e.preventDefault(); openEntry(f); };
      row.onclick = function () {
        Array.prototype.forEach.call(list.children, function (x) { x.classList.remove('selected'); });
        row.classList.add('selected');
        state.files.selected = f;
      };
      row.oncontextmenu = function (e) { e.preventDefault(); row.click(); showFileMenu(e, f); };
      list.appendChild(row);
    });
  }

  function joinPath(name) {
    var p = state.files.path || '/';
    return (p === '/' ? '' : p.replace(/\/+$/, '')) + '/' + name;
  }

  function openEntry(f) {
    if (f.type === 'd') {
      loadFiles(joinPath(f.name));
    } else if (f.type === 'l') {
      toast('符号链接: ' + f.link_to);
    } else {
      editFile(joinPath(f.name));
    }
  }

  function showFileMenu(ev, f) {
    var menu = el('div', { class: 'toast-wrap', style: 'right:auto;bottom:auto;left:' + Math.min(ev.clientX, innerWidth - 160) + 'px;top:' + Math.min(ev.clientY, innerHeight - 200) + 'px' });
    var actions = [
      { label: f.type === 'd' ? '打开目录' : '在线编辑', fn: function () { openEntry(f); } },
      { label: '下载', fn: function () { downloadFile(joinPath(f.name)); } },
      { label: '重命名', fn: function () { renameEntry(f); } },
      { label: '删除', fn: function () { deleteEntry(f); }, cls: 'error' }
    ];
    actions.forEach(function (a) {
      var it = el('div', { class: 'toast ' + (a.cls || ''), style: 'cursor:pointer' }, [a.label]);
      it.onclick = function () { menu.remove(); a.fn(); };
      menu.appendChild(it);
    });
    document.body.appendChild(menu);
    var close = function (e) { if (!menu.contains(e.target)) { menu.remove(); document.removeEventListener('mousedown', close); } };
    setTimeout(function () { document.addEventListener('mousedown', close); }, 0);
  }

  function downloadFile(path) {
    var url = BASE + '/files/download?conn=' + encodeURIComponent(state.files.conn) + '&path=' + encodeURIComponent(path);
    var tok = authToken();
    if (tok) url += '&token=' + encodeURIComponent(tok);
    var a = document.createElement('a');
    a.href = url;
    a.download = '';
    document.body.appendChild(a);
    a.click();
    a.remove();
  }

  function uploadFile(file) {
    var fd = new FormData();
    fd.append('file', file, file.name);
    var url = BASE + '/files/upload?conn=' + encodeURIComponent(state.files.conn) + '&path=' + encodeURIComponent(state.files.path);
    var xhr = new XMLHttpRequest();
    xhr.open('POST', url);
    var tok = authToken();
    if (tok) xhr.setRequestHeader('X-Auth-Token', tok);
    xhr.upload.onprogress = function (e) {
      if (e.lengthComputable) {
        $('#uploadHint').textContent = '上传 ' + file.name + ' ' + Math.round(e.loaded / e.total * 100) + '%';
      }
    };
    xhr.onload = function () {
      $('#uploadHint').textContent = '支持拖拽上传';
      try {
        var j = JSON.parse(xhr.responseText);
        if (xhr.status !== 200 || j.ok === false) throw new Error(j.error || '上传失败');
        toast('已上传 ' + file.name, 'ok');
        loadFiles(state.files.path);
      } catch (e) { toast('上传失败: ' + e.message, 'error'); }
    };
    xhr.onerror = function () { $('#uploadHint').textContent = '支持拖拽上传'; toast('上传失败', 'error'); };
    xhr.send(fd);
  }

  function promptModal(title, label, initVal, onOk) {
    var box = el('div');
    box.appendChild(el('div', { class: 'field' }, [
      el('label', {}, [label]),
      el('input', { type: 'text', id: 'promptVal', value: initVal || '' })
    ]));
    showModal(title, box, [
      { label: '取消' },
      { label: '确定', cls: 'primary', onClick: function () {
        var v = $('#promptVal').value.trim();
        if (!v) { toast('请输入名称', 'error'); return false; }
        onOk(v);
      } }
    ]);
    setTimeout(function () { $('#promptVal').focus(); }, 30);
  }

  function editFile(path) {
    api('/files/read?conn=' + encodeURIComponent(state.files.conn) + '&path=' + encodeURIComponent(path))
      .then(function (d) {
        var box = el('div');
        var ta = el('textarea', { class: 'editor-area', id: 'editorText' });
        ta.value = d.content;
        box.appendChild(ta);
        showModal('编辑 ' + path.split('/').pop(), box, [
          { label: '取消' },
          { label: '保存', cls: 'primary', onClick: function () {
            api('/files/write?conn=' + encodeURIComponent(state.files.conn), {
              method: 'POST', body: JSON.stringify({ path: path, content: ta.value })
            }).then(function () { toast('已保存', 'ok'); loadFiles(state.files.path); })
              .catch(function (e) { toast('保存失败: ' + e.message, 'error'); });
          } }
        ], true);
      }).catch(function (e) { toast(e.message, 'error'); });
  }

  function renameEntry(f) {
    promptModal('重命名', '新名称', f.name, function (name) {
      api('/files/rename?conn=' + encodeURIComponent(state.files.conn), {
        method: 'POST', body: JSON.stringify({ old: joinPath(f.name), new: joinPath(name) })
      }).then(function () { toast('已重命名', 'ok'); loadFiles(state.files.path); })
        .catch(function (e) { toast(e.message, 'error'); });
    });
  }

  function deleteEntry(f) {
    if (!confirm('确定删除 ' + f.name + ' 吗？此操作不可恢复。')) return;
    api('/files/delete?conn=' + encodeURIComponent(state.files.conn), {
      method: 'POST', body: JSON.stringify({ path: joinPath(f.name) })
    }).then(function () { toast('已删除', 'ok'); loadFiles(state.files.path); })
      .catch(function (e) { toast(e.message, 'error'); });
  }

  // ---------------------------------------------------------------- connection form
  function showConnForm(conn) {
    conn = conn || { id: '', name: '', type: 'local', host: '', port: 22, user: '', auth: 'none', shell: '', cwd: '' };
    var box = el('div');
    box.innerHTML =
      '<div class="field"><label>名称</label><input id="fName" value="' + esc(conn.name) + '" placeholder="例如：本机 Shell / 我的 NAS"></div>' +
      '<div class="field"><label>连接类型</label><select id="fType">' +
      '<option value="local"' + (conn.type === 'local' ? ' selected' : '') + '>本机 Shell</option>' +
      '<option value="ssh"' + (conn.type === 'ssh' ? ' selected' : '') + '>SSH</option>' +
      '<option value="telnet"' + (conn.type === 'telnet' ? ' selected' : '') + '>Telnet</option></select></div>' +
      '<div id="remoteFields" class="' + (conn.type === 'local' ? 'hidden' : '') + '">' +
      '<div class="row2"><div class="field"><label>主机</label><input id="fHost" value="' + esc(conn.host) + '" placeholder="192.168.31.83"></div>' +
      '<div class="field"><label>端口</label><input id="fPort" type="number" value="' + esc(conn.port || 22) + '"></div></div>' +
      '<div class="field"><label>用户名</label><input id="fUser" value="' + esc(conn.user) + '"></div>' +
      '<div class="field" id="authRow"><label>认证方式</label><select id="fAuth">' +
      '<option value="password"' + (conn.auth === 'password' ? ' selected' : '') + '>密码</option>' +
      '<option value="key"' + (conn.auth === 'key' ? ' selected' : '') + '>SSH 私钥</option></select></div>' +
      '<div class="field" id="pwRow"><label>密码' + (conn.has_password ? '（留空保留原密码）' : '') + '</label><input id="fPass" type="password" autocomplete="new-password"></div>' +
      '<div class="field hidden" id="keyRow"><label>私钥内容' + (conn.has_key ? '（留空保留原密钥）' : '') + '</label><textarea id="fKey" class="code" rows="5" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea></div>' +
      '</div>' +
      '<div class="field" id="localUserRow"><label>以指定系统用户运行（可选，默认 root）</label><input id="fLocalUser" value="' + esc(conn.user || '') + '" placeholder="留空为 root"></div>' +
      '<div class="row2"><div class="field"><label>初始目录（可选）</label><input id="fCwd" value="' + esc(conn.cwd || '') + '" placeholder="/vol1"></div>' +
      '<div class="field" id="shellRow"><label>Shell（可选）</label><input id="fShell" value="' + esc(conn.shell || '') + '" placeholder="/bin/bash -l"></div></div>' +
      '<div class="hint">密码与私钥加密保存在 NAS 应用数据目录，仅飞牛管理员可通过统一网关访问。</div>';

    var q = function (sel) { return box.querySelector(sel); };
    showModal(conn.id ? '编辑连接' : '新增连接', box, [
      { label: '取消' },
      { label: '保存', cls: 'primary', onClick: function () {
        var t = q('#fType').value;
        var payload = {
          id: conn.id || undefined,
          name: q('#fName').value.trim() || '未命名连接',
          type: t,
          host: t === 'local' ? '' : q('#fHost').value.trim(),
          port: parseInt(q('#fPort').value || (t === 'telnet' ? 23 : 22), 10),
          user: t === 'local' ? q('#fLocalUser').value.trim() : q('#fUser').value.trim(),
          auth: t === 'ssh' ? q('#fAuth').value : 'none',
          shell: t === 'local' ? q('#fShell').value.trim() : '',
          cwd: q('#fCwd').value.trim(),
          password: q('#fPass').value,
          private_key: q('#fKey').value
        };
        if (t === 'ssh' && !payload.host) { toast('请填写主机地址', 'error'); return false; }
        if (t === 'ssh' && !payload.user) { toast('请填写用户名', 'error'); return false; }
        api('/connections', { method: 'POST', body: JSON.stringify(payload) })
          .then(function () { toast('连接已保存', 'ok'); loadConnections(); })
          .catch(function (e) { toast('保存失败: ' + e.message, 'error'); });
      } }
    ]);

    var lastType = null;
    function syncType(force) {
      var t = q('#fType').value;
      if (!force && t === lastType) return;
      lastType = t;
      q('#remoteFields').classList.toggle('hidden', t === 'local');
      q('#localUserRow').classList.toggle('hidden', t !== 'local');
      q('#shellRow').classList.toggle('hidden', t !== 'local');
      q('#authRow').classList.toggle('hidden', t === 'telnet');
      q('#pwRow').classList.toggle('hidden', t === 'telnet' || q('#fAuth').value !== 'password');
      q('#keyRow').classList.toggle('hidden', t === 'telnet' || q('#fAuth').value !== 'key');
      q('#fPort').value = (force && conn.port) ? conn.port : (t === 'telnet' ? 23 : 22);
    }
    q('#fType').onchange = function () { syncType(); };
    q('#fAuth').onchange = function () { syncType(); };
    syncType(true);
    setTimeout(function () { q('#fName').focus(); }, 30);
  }

  function showConnManager() {
    var box = el('div');
    var table = el('table', { class: 'modal-table' });
    table.innerHTML = '<thead><tr><th>名称</th><th>类型</th><th>地址</th><th>操作</th></tr></thead>';
    var tbody = el('tbody');
    state.conns.forEach(function (c) {
      var tr = el('tr');
      tr.appendChild(el('td', {}, [c.name]));
      tr.appendChild(el('td', {}, [c.type.toUpperCase()]));
      tr.appendChild(el('td', {}, [c.type === 'local' ? (c.shell || '本机 Shell') : (c.user + '@' + c.host + ':' + c.port)]));
      var op = el('td');
      var edit = el('button', { class: 'btn tiny' }, ['编辑']);
      edit.onclick = function () { showConnForm(c); };
      op.appendChild(edit);
      if (c.id !== 'local') {
        var del = el('button', { class: 'btn tiny danger', style: 'margin-left:6px' }, ['删除']);
        del.onclick = function () {
          if (!confirm('删除连接 ' + c.name + '？')) return;
          api('/connections?id=' + encodeURIComponent(c.id), { method: 'DELETE' })
            .then(function () { toast('已删除', 'ok'); loadConnections(); showConnManager(); })
            .catch(function (e) { toast(e.message, 'error'); });
        };
        op.appendChild(del);
      }
      tr.appendChild(op);
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    box.appendChild(table);
    showModal('连接管理', box, [
      { label: '新增连接', cls: 'primary', onClick: function () { showConnForm(null); return false; } },
      { label: '关闭' }
    ], true);
  }

  function showSessionManager() {
    loadSessions().then(function () {
      var box = el('div');
      var table = el('table', { class: 'modal-table' });
      table.innerHTML = '<thead><tr><th>会话</th><th>状态</th><th>SID</th><th>操作</th></tr></thead>';
      var tbody = el('tbody');
      if (!state.sessions.length) {
        tbody.innerHTML = '<tr><td colspan="4" style="color:var(--text-dim)">暂无会话</td></tr>';
      }
      state.sessions.forEach(function (s) {
        var tr = el('tr');
        tr.appendChild(el('td', {}, [s.label]));
        tr.appendChild(el('td', {}, [s.alive ? '● 运行中' : '○ 已结束']));
        tr.appendChild(el('td', {}, [s.sid]));
        var op = el('td');
        var go = el('button', { class: 'btn tiny primary' }, ['接入']);
        go.onclick = function () { openTab(s.conn_id, s.sid); };
        op.appendChild(go);
        var kill = el('button', { class: 'btn tiny danger', style: 'margin-left:6px' }, ['结束']);
        kill.onclick = function () {
          api('/sessions/close', { method: 'POST', body: JSON.stringify({ sid: s.sid }) })
            .then(function () { toast('已结束会话'); showSessionManager(); loadSessions(); });
        };
        op.appendChild(kill);
        tr.appendChild(op);
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      box.appendChild(table);
      box.appendChild(el('div', { class: 'hint' }, ['关闭标签页只会断开界面，会话与其中运行的进程继续保留；在此可随时重新接入或结束。']));
      showModal('后台会话', box, [{ label: '关闭' }], true);
    });
  }

  function renderQuick() {
    var bar = $('#quickbar');
    bar.innerHTML = '';
    bar.appendChild(el('span', { class: 'qlabel' }, ['快捷指令']));
    state.quick.forEach(function (cmd) {
      var b = el('button', { class: 'qcmd', title: cmd }, [cmd]);
      b.onclick = function () { sendQuick(cmd); };
      bar.appendChild(b);
    });
    var edit = el('button', { class: 'qcmd', title: '自定义快捷指令' }, ['⚙ 自定义']);
    edit.onclick = showQuickManager;
    bar.appendChild(edit);
  }

  function showQuickManager() {
    var box = el('div');
    var ta = el('textarea', { class: 'code', id: 'quickText', rows: 10 });
    ta.value = state.quick.join('\n');
    box.appendChild(el('div', { class: 'field' }, [
      el('label', {}, ['每行一条命令，点击快捷指令发送（末尾自动换行）']),
      ta
    ]));
    showModal('自定义快捷指令', box, [
      { label: '恢复默认', onClick: function () {
        state.quick = DEFAULT_QUICK.slice();
        localStorage.setItem(LS.quick, JSON.stringify(state.quick));
        ta.value = state.quick.join('\n');
        renderQuick();
        return false;
      } },
      { label: '保存', cls: 'primary', onClick: function () {
        var lines = ta.value.split('\n').map(function (s) { return s.trim(); }).filter(Boolean);
        state.quick = lines;
        localStorage.setItem(LS.quick, JSON.stringify(lines));
        renderQuick();
        toast('已保存', 'ok');
      } }
    ]);
  }

  // ---------------------------------------------------------------- theme & layout
  function applyTheme(t) {
    document.documentElement.setAttribute('data-theme', t);
    localStorage.setItem(LS.theme, t);
  }

  function applyFont(delta) {
    state.fontSize = Math.max(10, Math.min(24, state.fontSize + delta));
    localStorage.setItem(LS.font, String(state.fontSize));
    state.tabs.forEach(function (t) {
      if (t.term) {
        t.term.options.fontSize = state.fontSize;
        try { t.fit.fit(); } catch (e) {}
        sendResize(t);
      }
    });
  }

  function setFilesOpen(open) {
    state.filesOpen = open;
    localStorage.setItem(LS.files, open ? '1' : '0');
    $('#filesPanel').classList.toggle('collapsed', !open);
    setTimeout(function () {
      state.tabs.forEach(function (t) { if (t.fit) { try { t.fit.fit(); } catch (e) {} sendResize(t); } });
    }, 30);
  }

  function bindEvents() {
    $('#btnQuickStart').onclick = function () { openTab('local', null); };
    $('#btnAddConn').onclick = function () { showConnForm(null); };
    $('#btnConnections').onclick = showConnManager;
    $('#btnSessions').onclick = showSessionManager;
    $('#btnRefreshSessions').onclick = loadSessions;
    $('#btnQuick').onclick = showQuickManager;
    $('#btnLock').onclick = showLockSettings;
    $('#btnNewTab').onclick = function () {
      var conn = state.conns.find(function (c) { return c.id === 'local'; }) || state.conns[0];
      if (conn) openTab(conn.id, null);
    };
    $('#btnToggleFiles').onclick = function () { setFilesOpen(!state.filesOpen); };
    $('#btnTheme').onclick = function () {
      applyTheme(document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark');
    };
    $('#btnFontPlus').onclick = function () { applyFont(1); };
    $('#btnFontMinus').onclick = function () { applyFont(-1); };
    $('#btnModalClose').onclick = closeModal;
    $('#modalBackdrop').onclick = function (e) { if (e.target === $('#modalBackdrop')) closeModal(); };

    $('#btnFileUp').onclick = function () {
      if (state.files.parent != null) loadFiles(state.files.parent);
    };
    $('#btnFileRefresh').onclick = function () { loadFiles(state.files.path); };
    $('#btnFileMkdir').onclick = function () {
      promptModal('新建文件夹', '文件夹名称', '', function (name) {
        api('/files/mkdir?conn=' + encodeURIComponent(state.files.conn), {
          method: 'POST', body: JSON.stringify({ path: joinPath(name) })
        }).then(function () { toast('已创建', 'ok'); loadFiles(state.files.path); })
          .catch(function (e) { toast(e.message, 'error'); });
      });
    };
    $('#btnFileNew').onclick = function () {
      promptModal('新建文件', '文件名称', '', function (name) {
        api('/files/write?conn=' + encodeURIComponent(state.files.conn), {
          method: 'POST', body: JSON.stringify({ path: joinPath(name), content: '' })
        }).then(function () { toast('已创建', 'ok'); loadFiles(state.files.path); })
          .catch(function (e) { toast(e.message, 'error'); });
      });
    };
    $('#btnFileUpload').onclick = function () { $('#fileInput').click(); };
    $('#fileInput').onchange = function () {
      var files = Array.prototype.slice.call(this.files || []);
      files.forEach(uploadFile);
      this.value = '';
    };

    var fl = $('#fileList');
    fl.addEventListener('dragover', function (e) { e.preventDefault(); fl.classList.add('dragover'); });
    fl.addEventListener('dragleave', function () { fl.classList.remove('dragover'); });
    fl.addEventListener('drop', function (e) {
      e.preventDefault(); fl.classList.remove('dragover');
      var files = Array.prototype.slice.call(e.dataTransfer.files || []);
      files.forEach(uploadFile);
    });

    var dragging = false;
    $('#splitter').onmousedown = function (e) {
      dragging = true;
      e.preventDefault();
      document.body.style.userSelect = 'none';
    };
    document.onmousemove = function (e) {
      if (!dragging) return;
      var content = $('#content');
      var rect = content.getBoundingClientRect();
      var w = Math.max(240, Math.min(rect.width - 260, rect.right - e.clientX));
      $('#filesPanel').style.width = w + 'px';
      $('#filesPanel').style.flexBasis = w + 'px';
      state.tabs.forEach(function (t) { if (t.fit) { try { t.fit.fit(); } catch (err) {} sendResize(t); } });
    };
    document.onmouseup = function () { dragging = false; document.body.style.userSelect = ''; };

    var ro = new ResizeObserver(function () {
      state.tabs.forEach(function (t) {
        if (t.fit && t.host) {
          try { t.fit.fit(); } catch (e) {}
          sendResize(t);
        }
      });
    });
    ro.observe($('#terminalArea'));

    // xterm.js 默认把 Ctrl+V 当控制字符 \x16（quoted-insert）并 preventDefault，
    // 浏览器因此不会发出 paste 事件。这里在 document 捕获阶段拦下 Ctrl+V：
    // 只阻止事件继续传给 xterm，不 preventDefault，让浏览器照常发出原生 paste 事件。
    document.addEventListener('keydown', function (e) {
      if (!(e.ctrlKey || e.metaKey) || e.shiftKey || e.altKey) return;
      if (!e.key || e.key.toLowerCase() !== 'v') return;
      if (isEditableTarget(e.target)) return;
      e.stopImmediatePropagation();
    }, true);

    // 统一接管粘贴：HTTP / HTTPS 都能从原生 paste 事件读到 clipboardData，
    // 捕获阶段处理后阻止 xterm 再处理一次，避免重复输入。
    document.addEventListener('paste', function (e) {
      if (isEditableTarget(e.target)) return;
      var text = e.clipboardData && e.clipboardData.getData('text/plain');
      if (!text) return;
      e.preventDefault();
      e.stopPropagation();
      var tab = state.tabs.find(function (t) { return t.id === state.active; });
      if (!sendTermInput(tab, text)) toast('终端未连接', 'error');
    }, true);

    document.addEventListener('keydown', function (e) {
      if (e.ctrlKey && e.altKey && e.key.toLowerCase() === 'w') {
        e.preventDefault();
        if (state.active) closeTab(state.active);
      } else if (e.ctrlKey && e.shiftKey && e.key.toLowerCase() === 'c') {
        var tab = state.tabs.find(function (t) { return t.id === state.active; });
        if (tab && tab.term) {
          var sel = tab.term.getSelection();
          if (sel) copyText(sel).then(function (ok) { if (!ok) toast('复制失败，请按 Ctrl+C', 'error'); });
        }
      } else if (e.ctrlKey && e.shiftKey && e.key.toLowerCase() === 'v') {
        e.preventDefault();
        var t2 = state.tabs.find(function (t) { return t.id === state.active; });
        pasteInto(t2);
      }
    });
  }

  // ---------------------------------------------------------------- lock
  function showLockError(msg) {
    var err = $('#lockErr');
    var card = $('#lockCard');
    if (msg) {
      err.textContent = msg;
      err.classList.remove('hidden');
      card.classList.remove('shake');
      void card.offsetWidth;
      card.classList.add('shake');
    } else {
      err.textContent = '';
      err.classList.add('hidden');
      card.classList.remove('shake');
    }
  }

  function showLock(sub) {
    state.locked = true;
    document.body.classList.remove('booting');
    document.body.classList.add('locked');
    $('#lockScreen').classList.remove('hidden');
    $('#lockSub').textContent = sub || '请输入访问密码';
    $('#lockForm').classList.remove('hidden');
    showLockError('');
    setTimeout(function () { $('#lockInput').focus(); }, 50);
  }

  function hideLock() {
    state.locked = false;
    document.body.classList.remove('booting', 'locked');
    $('#lockScreen').classList.add('hidden');
    $('#lockInput').value = '';
    showLockError('');
  }

  function handleLocked(msg) {
    setAuthToken('');
    if (state.locked) {
      showLockError(msg);
    } else {
      // 会话失效（过期/被撤销）：刷新进入锁屏，后台 PTY 会话不受影响
      location.reload();
    }
  }

  function submitLock(e) {
    if (e && e.preventDefault) e.preventDefault();
    var input = $('#lockInput');
    var pw = input.value;
    if (!pw) { showLockError('请输入访问密码'); input.focus(); return; }
    var btn = $('#lockSubmit');
    btn.disabled = true;
    api('/auth/login', { method: 'POST', body: JSON.stringify({ password: pw }) })
      .then(function (d) {
        setAuthToken(d.token || '');
        hideLock();
        startApp();
      })
      .catch(function (err) {
        try { input.select(); } catch (e2) {}
        showLockError(err.message || '密码错误');
      })
      .then(function () { btn.disabled = false; });
  }

  function applyAuthResult(d, okMsg) {
    state.lockEnabled = !!d.enabled;
    setAuthToken(d.token || '');
    toast(okMsg, 'ok');
  }

  function showLockSettings() {
    var enabled = !!state.lockEnabled;
    var box = el('div');

    function addField(label, id, placeholder) {
      var inp = el('input', { type: 'password', id: id, placeholder: placeholder || '', autocomplete: 'new-password' });
      box.appendChild(el('div', { class: 'field' }, [el('label', {}, [label]), inp]));
      return inp;
    }

    var cur = null;
    if (enabled) cur = addField('当前密码', 'lockCur', '修改或关闭密码保护时需要验证');
    var np = addField(enabled ? '新密码' : '访问密码', 'lockNew', '至少 4 位');
    var np2 = addField('确认' + (enabled ? '新密码' : '访问密码'), 'lockNew2', '再输入一次');
    box.appendChild(el('div', { class: 'hint' }, [
      enabled
        ? '修改密码后需用新密码重新解锁，已打开的终端标签会断开（后台会话保留）。'
        : '开启后，每次打开应用都需先输入访问密码才能进入终端与文件面板。密码只保存加盐哈希；忘记时可在配置目录（config.json 旁）删除 term_access.json 重置。'
    ]));

    function savePassword(btn) {
      var p1 = np.value, p2 = np2.value;
      if (p1.length < 4) { toast('密码至少 4 位', 'error'); np.focus(); return; }
      if (p1 !== p2) { toast('两次输入的密码不一致', 'error'); np2.focus(); return; }
      var payload = { new_password: p1 };
      if (enabled) payload.current_password = cur.value;
      btn.disabled = true;
      api('/auth/setup', { method: 'POST', body: JSON.stringify(payload) })
        .then(function (d) {
          applyAuthResult(d, enabled ? '密码已修改' : '访问密码已设置');
          closeModal();
        })
        .catch(function (e) {
          toast(e.message || '保存失败', 'error');
          btn.disabled = false;
        });
    }

    function removeLock(btn) {
      if (!cur.value) { toast('请先输入当前密码', 'error'); cur.focus(); return; }
      btn.disabled = true;
      api('/auth/setup', { method: 'POST', body: JSON.stringify({ remove: true, current_password: cur.value }) })
        .then(function (d) {
          applyAuthResult(d, '已关闭密码保护');
          closeModal();
        })
        .catch(function (e) {
          toast(e.message || '关闭失败', 'error');
          btn.disabled = false;
        });
    }

    function lockNow() {
      var done = function () { setAuthToken(''); location.reload(); };
      api('/auth/logout', { method: 'POST' }).then(done).catch(done);
      return false;
    }

    var buttons;
    if (enabled) {
      buttons = [
        { label: '关闭保护', cls: 'danger', onClick: function (b) { removeLock(b); return false; } },
        { label: '立即锁定', onClick: lockNow },
        { label: '修改密码', cls: 'primary', onClick: function (b) { savePassword(b); return false; } }
      ];
    } else {
      buttons = [
        { label: '取消' },
        { label: '设置密码', cls: 'primary', onClick: function (b) { savePassword(b); return false; } }
      ];
    }
    showModal('应用锁', box, buttons);
  }

  // ---------------------------------------------------------------- init
  function startApp() {
    api('/healthz').then(function () {
      $('#backendStatus').textContent = '服务正常 · 轻代理终端';
      setStatus('ok', '已连接');
      return Promise.all([loadConnections(), loadSessions()]);
    }).then(function () {
      // 打开应用时自动恢复最近一个仍存活的后台会话
      var alive = state.sessions.find(function (s) { return s.alive; });
      if (alive) openTab(alive.conn_id, alive.sid);
    }).catch(function (e) {
      $('#backendStatus').textContent = '服务不可用';
      setStatus('off', '未连接');
      toast('无法连接后端服务: ' + e.message, 'error');
    });
  }

  function init() {
    applyTheme(localStorage.getItem(LS.theme) || 'dark');
    setFilesOpen(state.filesOpen);
    renderQuick();
    renderEmpty();
    bindEvents();
    $('#lockForm').onsubmit = submitLock;
    api('/auth/status').then(function (st) {
      state.lockEnabled = !!st.enabled;
      if (st.enabled && !st.unlocked) {
        showLock('应用已锁定，请输入访问密码');
      } else {
        hideLock();
        startApp();
      }
    }).catch(function () {
      // 后端不可用或非管理员：沿用原行为，进入主界面并提示
      hideLock();
      startApp();
    });
  }

  init();
})();
