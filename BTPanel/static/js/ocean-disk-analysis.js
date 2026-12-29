(function () {
  function token() {
    var node = document.getElementById('request_token_head');
    return node ? node.getAttribute('token') || '' : '';
  }

  function apsessPrefix() {
    var match = location.pathname.match(/^\/((?:apsess_)+[A-Za-z0-9]{16,32})(?:\/|$)/);
    if (match) return '/' + match[1];
    try {
      var saved = localStorage.getItem('apsess');
      if (saved && /^[A-Za-z0-9]{16,32}$/.test(saved)) return '/apsess_' + saved;
    } catch (err) { /* ignore */ }
    return '';
  }

  function stripApsess(pathname) {
    return (pathname || '/').replace(/^\/(?:apsess_)+[A-Za-z0-9]{16,32}(?=\/|$)/, '') || '/';
  }

  function withApsess(path) {
    var clean = stripApsess(path);
    if (clean.charAt(0) !== '/') clean = '/' + clean;
    return apsessPrefix() + clean;
  }

  function clear(node) {
    if (!node) return;
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text != null) node.textContent = text;
    return node;
  }

  function fmtSize(bytes) {
    var val = Math.max(0, Number(bytes) || 0);
    var units = ['B', 'KB', 'MB', 'GB', 'TB'];
    var i = 0;
    while (val >= 1024 && i < units.length - 1) {
      val /= 1024;
      i += 1;
    }
    return i === 0 ? (Math.round(val) + ' B') : (val.toFixed(2) + ' ' + units[i]);
  }

  function post(action, payload) {
    var url = withApsess('/v2/ocean_disk_analysis') + '?action=' + encodeURIComponent(action);
    return fetch(url, {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        'Accept': 'application/json',
        'x-http-token': token()
      },
      body: JSON.stringify(payload || {})
    }).then(function (res) {
      return res.text().then(function (text) {
        var parsed;
        try {
          parsed = JSON.parse(text);
        } catch (err) {
          throw new Error('Panel menolak permintaan (HTTP ' + res.status + '). Muat ulang halaman setelah login.');
        }
        if (parsed && (parsed.status === true || parsed.status === 0 || parsed.status === '0')) {
          return {
            ok: true,
            msg: parsed.msg || 'OK',
            data: parsed.data || (parsed.message && typeof parsed.message === 'object' ? parsed.message : {})
          };
        }
        var errMsg = (parsed && (parsed.msg || (typeof parsed.message === 'string' ? parsed.message : ''))) || 'Permintaan gagal';
        return { ok: false, msg: errMsg, data: null };
      });
    });
  }

  function ensureStyle() {
    if (document.getElementById('ocean-disk-style')) return;
    var style = document.createElement('style');
    style.id = 'ocean-disk-style';
    style.textContent = [
      '.od-wrap{font:13px/1.5 "Segoe UI",system-ui,-apple-system,sans-serif;color:#142033;background:#fff;padding:14px 16px 16px;box-sizing:border-box;width:100%;max-width:100%;max-height:calc(100vh - 80px);overflow-y:auto;overflow-x:hidden;overscroll-behavior:contain}',
      '.layui-layer:has(#ocean-disk-root){display:flex !important;flex-direction:column !important;max-width:calc(100vw - 32px) !important;max-height:calc(100vh - 40px) !important;box-sizing:border-box !important;overflow:hidden !important}',
      '.layui-layer:has(#ocean-disk-root) > .layui-layer-title{flex:0 0 auto !important;box-sizing:border-box !important}',
      '.layui-layer:has(#ocean-disk-root) > .layui-layer-content{flex:1 1 auto !important;min-height:0 !important;height:auto !important;max-height:calc(100vh - 96px) !important;overflow-y:auto !important;overflow-x:hidden !important;overscroll-behavior:contain !important;padding:0 !important}',
      '.layui-layer:has(#ocean-disk-root) .od-wrap{max-height:none;overflow:visible}',
      '.od-mounts{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px;margin:0 0 12px}',
      '.od-mount{border:1px solid #e2e8f0;border-radius:10px;padding:10px 12px;background:#f8fafc}',
      '.od-mount-head{display:flex;justify-content:space-between;gap:8px;font-weight:700;font-size:12.5px}',
      '.od-bar{height:7px;background:#e2e8f0;border-radius:999px;overflow:hidden;margin:6px 0 4px}',
      '.od-bar > span{display:block;height:100%;background:#0f766e;border-radius:999px}',
      '.od-bar.warn > span{background:#d97706}',
      '.od-bar.bad > span{background:#dc2626}',
      '.od-sub{font-size:11.5px;color:#64748b}',
      '.od-tabs{display:flex;gap:4px;border-bottom:1px solid #e2e8f0;margin:0 0 12px;overflow-x:auto}',
      '.od-tab{border:0;background:transparent;padding:8px 12px;font:inherit;font-weight:600;color:#475569;cursor:pointer;border-bottom:2px solid transparent;white-space:nowrap}',
      '.od-tab:hover{color:#0f766e}',
      '.od-tab.active{color:#0f766e;border-bottom-color:#0f766e}',
      '.od-alert{border-radius:8px;padding:9px 12px;margin:0 0 10px;font-size:12.5px}',
      '.od-alert.err{background:#fef2f2;border:1px solid #fecaca;color:#991b1b}',
      '.od-alert.ok{background:#f0fdf4;border:1px solid #bbf7d0;color:#166534}',
      '.od-alert.info{background:#f0fdfa;border:1px solid #ccfbf1;color:#115e59}',
      '.od-bar-row{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin:0 0 10px}',
      '.od-group{display:flex;gap:6px;align-items:center;flex-wrap:wrap}',
      '.od-btn{border:1px solid transparent;border-radius:7px;padding:6px 11px;font:inherit;font-size:12px;font-weight:600;cursor:pointer;line-height:1.2}',
      '.od-btn:disabled{opacity:.55;cursor:default}',
      '.od-btn-primary{background:#0f766e;color:#fff}',
      '.od-btn-primary:hover{background:#0d655e}',
      '.od-btn-ghost{background:#f1f5f9;color:#1e293b;border-color:#e2e8f0}',
      '.od-btn-ghost:hover{background:#e2e8f0}',
      '.od-btn-danger{background:#fff;color:#b91c1c;border-color:#fecaca}',
      '.od-btn-danger:hover{background:#fef2f2}',
      '.od-input,.od-select{border:1px solid #cbd5e1;border-radius:7px;padding:6px 9px;font:inherit;font-size:12.5px;background:#fff;color:#0f172a;outline:none}',
      '.od-input:focus,.od-select:focus{border-color:#0f766e}',
      '.od-path-input{min-width:240px;flex:1 1 auto}',
      '.od-cat{border:1px solid #e2e8f0;border-radius:10px;padding:10px 12px;margin:0 0 8px;background:#fff;box-sizing:border-box;max-width:100%}',
      '.od-cat.risk-medium{border-color:#fde68a;background:#fffbeb}',
      '.od-cat-head{display:flex;justify-content:space-between;align-items:flex-start;gap:10px;flex-wrap:wrap}',
      '.od-cat-title{display:flex;align-items:center;gap:7px;font-weight:700;cursor:pointer;flex:1 1 240px;min-width:0;flex-wrap:wrap}',
      '.od-cat-size{font-weight:700;white-space:nowrap;color:#0f172a}',
      '.od-badge{display:inline-flex;align-items:center;font-size:10.5px;font-weight:700;padding:2px 7px;border-radius:999px;background:#e2e8f0;color:#334155}',
      '.od-badge.ok{background:#dcfce7;color:#166534}',
      '.od-badge.warn{background:#fef3c7;color:#92400e}',
      '.od-badge.teal{background:#ccfbf1;color:#115e59}',
      '.od-details{margin:6px 0 0}',
      '.od-details summary{cursor:pointer;font-size:11.5px;color:#0f766e;font-weight:600;user-select:none}',
      '.od-samples{margin:6px 0 0;padding:6px 8px;background:#f8fafc;border-radius:7px;font:11.5px/1.45 ui-monospace,Consolas,monospace;color:#334155;max-height:110px;overflow:auto;word-break:break-all}',
      '.od-table-wrap{border:1px solid #e2e8f0;border-radius:9px;overflow:auto;max-height:min(360px,50vh);max-width:100%}',
      '.od-table{width:100%;border-collapse:collapse;font-size:12px}',
      '.od-table th,.od-table td{padding:7px 9px;border-bottom:1px solid #e2e8f0;text-align:left;vertical-align:middle}',
      '.od-table th{background:#f8fafc;color:#475569;font-weight:700;position:sticky;top:0;z-index:1;white-space:nowrap}',
      '.od-table tr:last-child td{border-bottom:0}',
      '.od-mono{font-family:ui-monospace,Consolas,monospace;word-break:break-all}',
      '.od-pct-bar{height:5px;background:#e2e8f0;border-radius:999px;overflow:hidden;min-width:60px;margin-top:3px}',
      '.od-pct-bar > span{display:block;height:100%;background:#0f766e}',
      '.od-empty{padding:20px 10px;text-align:center;color:#64748b;font-size:12.5px}',
      '.od-quick{display:flex;gap:5px;flex-wrap:wrap;margin:0 0 10px}',
      'html[theme-mode=dark] .od-wrap{background:#181b20;color:#e2e8f0}',
      'html[theme-mode=dark] .od-mount,html[theme-mode=dark] .od-cat,html[theme-mode=dark] .od-table th{background:rgba(255,255,255,.04);border-color:rgba(255,255,255,.1)}',
      'html[theme-mode=dark] .od-cat.risk-medium{background:rgba(217,119,6,.12);border-color:rgba(251,191,36,.35)}',
      'html[theme-mode=dark] .od-cat-size{color:#f8fafc}',
      'html[theme-mode=dark] .od-sub{color:rgba(255,255,255,.64)}',
      'html[theme-mode=dark] .od-tabs,html[theme-mode=dark] .od-table th,html[theme-mode=dark] .od-table td,html[theme-mode=dark] .od-table-wrap{border-color:rgba(255,255,255,.1)}',
      'html[theme-mode=dark] .od-tab{color:rgba(255,255,255,.68)}',
      'html[theme-mode=dark] .od-tab.active{color:#5eead4;border-bottom-color:#5eead4}',
      'html[theme-mode=dark] .od-bar,html[theme-mode=dark] .od-pct-bar{background:rgba(255,255,255,.12)}',
      'html[theme-mode=dark] .od-samples{background:rgba(0,0,0,.25);color:#cbd5e1}',
      'html[theme-mode=dark] .od-details summary{color:#5eead4}',
      'html[theme-mode=dark] .od-input,html[theme-mode=dark] .od-select{background:rgba(0,0,0,.28);color:#f8fafc;border-color:rgba(255,255,255,.16)}',
      'html[theme-mode=dark] .od-btn-ghost{background:rgba(255,255,255,.08);color:#e2e8f0;border-color:rgba(255,255,255,.12)}',
      'html[theme-mode=dark] .od-btn-danger{background:transparent;color:#fca5a5;border-color:rgba(248,113,113,.35)}',
      'html[theme-mode=dark] .od-alert.info{background:rgba(20,184,166,.12);border-color:rgba(94,234,212,.25);color:#ccfbf1}',
      'html[theme-mode=dark] .od-alert.ok{background:rgba(22,163,74,.14);border-color:rgba(74,222,128,.35);color:#bbf7d0}',
      'html[theme-mode=dark] .od-alert.err{background:rgba(220,38,38,.14);border-color:rgba(248,113,113,.35);color:#fecaca}'
    ].join('');
    document.head.appendChild(style);
  }

  function fitLayerModal(container, center) {
    var layer = container && container.closest ? container.closest('.layui-layer') : null;
    if (!layer) return;
    var vw = window.innerWidth || document.documentElement.clientWidth || 1024;
    var vh = window.innerHeight || document.documentElement.clientHeight || 768;
    var targetW = Math.min(820, Math.max(320, vw - 32));
    var maxH = Math.max(260, vh - 40);
    layer.style.display = 'flex';
    layer.style.flexDirection = 'column';
    layer.style.width = targetW + 'px';
    layer.style.maxWidth = (vw - 32) + 'px';
    layer.style.maxHeight = maxH + 'px';
    layer.style.height = 'auto';
    layer.style.boxSizing = 'border-box';
    layer.style.overflow = 'hidden';

    var title = layer.querySelector(':scope > .layui-layer-title');
    var titleH = title ? title.offsetHeight : 42;
    if (title) {
      title.style.flex = '0 0 auto';
    }
    var content = layer.querySelector(':scope > .layui-layer-content');
    if (content) {
      content.style.flex = '1 1 auto';
      content.style.minHeight = '0';
      content.style.height = 'auto';
      content.style.maxHeight = Math.max(180, maxH - titleH) + 'px';
      content.style.overflowY = 'auto';
      content.style.overflowX = 'hidden';
      content.style.padding = '0';
    }
    var rect = layer.getBoundingClientRect();
    var h = Math.min(rect.height || 520, maxH);
    var w = Math.min(rect.width || targetW, vw - 32);
    if (center) {
      layer.style.left = Math.max(16, Math.round((vw - w) / 2)) + 'px';
      layer.style.top = Math.max(20, Math.round((vh - h) / 2)) + 'px';
    } else {
      var curLeft = parseFloat(layer.style.left);
      var curTop = parseFloat(layer.style.top);
      if (isNaN(curLeft)) curLeft = rect.left;
      if (isNaN(curTop)) curTop = rect.top;
      var clampedLeft = Math.min(Math.max(16, curLeft), Math.max(16, vw - w - 16));
      var clampedTop = Math.min(Math.max(16, curTop), Math.max(16, vh - h - 16));
      layer.style.left = Math.round(clampedLeft) + 'px';
      layer.style.top = Math.round(clampedTop) + 'px';
    }
  }

  function bindModalClamp(container) {
    var layer = container && container.closest ? container.closest('.layui-layer') : null;
    if (!layer || layer.dataset.odClampBound === '1') return;
    layer.dataset.odClampBound = '1';
    fitLayerModal(container, true);
    var onResize = function () {
      if (!document.body.contains(layer)) {
        window.removeEventListener('resize', onResize);
        return;
      }
      fitLayerModal(container, false);
    };
    window.addEventListener('resize', onResize);
    var onMouseUp = function () {
      if (!document.body.contains(layer)) {
        window.removeEventListener('mouseup', onMouseUp);
        return;
      }
      fitLayerModal(container, false);
    };
    window.addEventListener('mouseup', onMouseUp);
  }

  function render(container) {
    ensureStyle();
    clear(container);
    bindModalClamp(container);

    var state = {
      tab: 'junk',
      partitions: [],
      quickPaths: ['/', '/www', '/www/wwwroot', '/www/wwwlogs', '/www/backup', '/var/log', '/tmp'],
      junkCategories: [],
      junkSelected: {},
      junkScanned: false,
      junkBusy: false,
      scanPath: '/www',
      scanData: null,
      scanBusy: false,
      largePath: '/www',
      largeMinMb: 10,
      largeData: null,
      largeBusy: false,
      notice: null
    };

    var wrap = el('div', 'od-wrap');
    var mountsHost = el('div', 'od-mounts');
    wrap.appendChild(mountsHost);

    var tabsBar = el('div', 'od-tabs');
    var tabButtons = {};
    [
      ['junk', 'Bersihkan Sampah'],
      ['scan', 'Analisis Folder'],
      ['large', 'File Besar']
    ].forEach(function (pair) {
      var b = el('button', 'od-tab', pair[1]);
      b.type = 'button';
      b.onclick = function () {
        state.tab = pair[0];
        if (pair[0] === 'scan' && !state.scanData && !state.scanBusy) runScan(state.scanPath);
        if (pair[0] === 'large' && !state.largeData && !state.largeBusy) runLarge();
        drawTabs();
        drawBody();
      };
      tabButtons[pair[0]] = b;
      tabsBar.appendChild(b);
    });
    wrap.appendChild(tabsBar);

    var noticeHost = el('div');
    wrap.appendChild(noticeHost);

    var body = el('div');
    wrap.appendChild(body);
    container.appendChild(wrap);

    function setNotice(kind, text) {
      state.notice = text ? { kind: kind, text: text } : null;
      drawNotice();
    }

    function drawNotice() {
      clear(noticeHost);
      if (!state.notice) return;
      noticeHost.appendChild(el('div', 'od-alert ' + state.notice.kind, state.notice.text));
    }

    function drawMounts() {
      clear(mountsHost);
      state.partitions.forEach(function (m) {
        var card = el('div', 'od-mount');
        var head = el('div', 'od-mount-head');
        head.appendChild(el('span', 'od-mono', m.path));
        head.appendChild(el('span', '', m.percent + '%'));
        card.appendChild(head);
        var cls = m.percent >= 90 ? ' bad' : (m.percent >= 75 ? ' warn' : '');
        var bar = el('div', 'od-bar' + cls);
        var fill = document.createElement('span');
        fill.style.width = Math.min(100, Math.max(0, Number(m.percent) || 0)) + '%';
        bar.appendChild(fill);
        card.appendChild(bar);
        card.appendChild(el('div', 'od-sub', 'Terpakai ' + fmtSize(m.used) + ' / ' + fmtSize(m.total) + ' · Sisa ' + fmtSize(m.free)));
        mountsHost.appendChild(card);
      });
    }

    function drawTabs() {
      Object.keys(tabButtons).forEach(function (k) {
        tabButtons[k].classList.toggle('active', state.tab === k);
      });
    }

    function selectedIds() {
      return Object.keys(state.junkSelected).filter(function (k) { return !!state.junkSelected[k]; });
    }

    function drawJunkTab() {
      var bar = el('div', 'od-bar-row');
      var left = el('div', 'od-group');
      var scanBtn = el('button', 'od-btn od-btn-ghost', state.junkBusy ? 'Memindai...' : 'Scan Ulang Sampah');
      scanBtn.type = 'button';
      scanBtn.disabled = state.junkBusy;
      scanBtn.onclick = runJunkScan;
      left.appendChild(scanBtn);

      var selIds = selectedIds();
      var selBytes = 0;
      state.junkCategories.forEach(function (c) {
        if (state.junkSelected[c.id]) selBytes += Number(c.size) || 0;
      });
      left.appendChild(el('span', 'od-sub', 'Dipilih: ' + selIds.length + ' kategori (' + fmtSize(selBytes) + ')'));
      bar.appendChild(left);

      var cleanBtn = el('button', 'od-btn od-btn-primary', 'Bersihkan Terpilih (' + fmtSize(selBytes) + ')');
      cleanBtn.type = 'button';
      cleanBtn.disabled = state.junkBusy || !selIds.length || selBytes === 0;
      cleanBtn.onclick = function () {
        if (!window.confirm('Bersihkan ' + selIds.length + ' kategori sampah terpilih (~' + fmtSize(selBytes) + ')? Log aktif dikosongkan ke 0 B agar layanan web tetap berjalan normal.')) return;
        state.junkBusy = true;
        setNotice('info', 'Sedang membersihkan file sampah terpilih...');
        drawBody();
        post('clean_junk', { categories: selIds }).then(function (res) {
          state.junkBusy = false;
          if (!res.ok) {
            setNotice('err', res.msg);
            drawBody();
            return;
          }
          if (res.data && res.data.partitions) {
            state.partitions = res.data.partitions;
            drawMounts();
          }
          setNotice('ok', res.msg);
          runJunkScan(true);
        }).catch(function (err) {
          state.junkBusy = false;
          setNotice('err', err && err.message ? err.message : 'Gagal membersihkan sampah');
          drawBody();
        });
      };
      bar.appendChild(cleanBtn);
      body.appendChild(bar);

      if (!state.junkScanned && state.junkBusy) {
        body.appendChild(el('div', 'od-empty', 'Memindai cache, log, temp, dan recycle bin...'));
        return;
      }
      if (!state.junkCategories.length) {
        body.appendChild(el('div', 'od-empty', 'Klik "Scan Ulang Sampah" untuk memeriksa ruang yang bisa dibersihkan.'));
        return;
      }

      state.junkCategories.forEach(function (cat) {
        var card = el('div', 'od-cat' + (cat.risk === 'medium' ? ' risk-medium' : ''));
        var head = el('div', 'od-cat-head');
        var label = el('label', 'od-cat-title');
        var cb = document.createElement('input');
        cb.type = 'checkbox';
        cb.checked = !!state.junkSelected[cat.id];
        cb.disabled = state.junkBusy || cat.file_count === 0;
        cb.onchange = function () {
          state.junkSelected[cat.id] = cb.checked;
          drawBody();
        };
        label.appendChild(cb);
        label.appendChild(document.createTextNode(cat.title));
        label.appendChild(el('span', 'od-badge ' + (cat.risk === 'medium' ? 'warn' : 'ok'), cat.risk === 'medium' ? 'Opsional' : 'Aman'));
        if ((cat.modes || []).indexOf('truncate') !== -1) {
          label.appendChild(el('span', 'od-badge teal', 'Kosongkan Log'));
        }
        head.appendChild(label);
        head.appendChild(el('span', 'od-cat-size', fmtSize(cat.size) + ' (' + cat.file_count + ')'));
        card.appendChild(head);
        card.appendChild(el('div', 'od-sub', cat.description));
        if (cat.samples && cat.samples.length) {
          var details = document.createElement('details');
          details.className = 'od-details';
          var summary = document.createElement('summary');
          summary.textContent = 'Lihat contoh file (' + cat.samples.length + (cat.file_count > cat.samples.length ? ' dari ' + cat.file_count : '') + ')';
          details.appendChild(summary);
          var box = el('div', 'od-samples');
          cat.samples.forEach(function (s) {
            box.appendChild(el('div', '', '[' + s.size_human + ' · ' + s.mode + '] ' + s.path));
          });
          details.appendChild(box);
          card.appendChild(details);
        }
        body.appendChild(card);
      });
    }

    function drawQuickBar(onPick) {
      var qbar = el('div', 'od-quick');
      state.quickPaths.forEach(function (p) {
        var b = el('button', 'od-btn od-btn-ghost', p);
        b.type = 'button';
        b.onclick = function () { onPick(p); };
        qbar.appendChild(b);
      });
      body.appendChild(qbar);
    }

    function handlePathAction(item, mode, afterFn) {
      var verb = mode === 'truncate' ? 'Kosongkan file log ke 0 B' : 'Hapus permanen';
      if (!window.confirm(verb + '?\n' + item.path + ' (' + item.size_human + ')')) return;
      post('delete_path', { path: item.path, mode: mode, confirm: true }).then(function (res) {
        if (!res.ok) {
          setNotice('err', res.msg);
          return;
        }
        if (res.data && res.data.partitions) {
          state.partitions = res.data.partitions;
          drawMounts();
        }
        setNotice('ok', res.msg);
        afterFn();
      }).catch(function (err) {
        setNotice('err', err && err.message ? err.message : 'Operasi gagal');
      });
    }

    function drawScanTab() {
      var bar = el('div', 'od-bar-row');
      var form = el('form', 'od-group');
      form.style.flex = '1 1 auto';
      var input = el('input', 'od-input od-path-input');
      input.type = 'text';
      input.value = state.scanPath;
      input.placeholder = '/www';
      var go = el('button', 'od-btn od-btn-primary', state.scanBusy ? 'Memindai...' : 'Scan');
      go.type = 'submit';
      go.disabled = state.scanBusy;
      form.onsubmit = function (ev) {
        ev.preventDefault();
        runScan(input.value.trim() || '/');
      };
      form.appendChild(input);
      form.appendChild(go);
      if (state.scanData && state.scanData.parent) {
        var up = el('button', 'od-btn od-btn-ghost', 'Naik ↑');
        up.type = 'button';
        up.onclick = function () { runScan(state.scanData.parent); };
        form.appendChild(up);
      }
      bar.appendChild(form);
      if (state.scanData) {
        bar.appendChild(el('span', 'od-sub', 'Total: ' + state.scanData.total_human + ' · ' + state.scanData.total_items + ' item'));
      }
      body.appendChild(bar);
      drawQuickBar(function (p) { runScan(p); });

      if (state.scanBusy) {
        body.appendChild(el('div', 'od-empty', 'Menghitung ukuran subfolder di ' + state.scanPath + '...'));
        return;
      }
      if (!state.scanData || !state.scanData.items || !state.scanData.items.length) {
        body.appendChild(el('div', 'od-empty', 'Folder kosong atau belum dipindai.'));
        return;
      }
      var wrapT = el('div', 'od-table-wrap');
      var table = el('table', 'od-table');
      var thead = document.createElement('thead');
      var hr = document.createElement('tr');
      ['Nama / Path', 'Tipe', 'Ukuran', 'Porsi', 'Aksi'].forEach(function (c) {
        hr.appendChild(el('th', '', c));
      });
      thead.appendChild(hr);
      table.appendChild(thead);
      var tbody = document.createElement('tbody');
      state.scanData.items.forEach(function (item) {
        var tr = document.createElement('tr');
        tr.appendChild(el('td', 'od-mono', item.name));
        tr.appendChild(el('td', '', item.type === 'dir' ? 'Folder' : (item.type === 'link' ? 'Symlink' : 'File')));
        tr.appendChild(el('td', '', item.size_human));
        var pTd = document.createElement('td');
        pTd.appendChild(el('span', 'od-sub', item.percent + '%'));
        var pb = el('div', 'od-pct-bar');
        var pf = document.createElement('span');
        pf.style.width = Math.min(100, item.percent) + '%';
        pb.appendChild(pf);
        pTd.appendChild(pb);
        tr.appendChild(pTd);
        var act = document.createElement('td');
        var grp = el('div', 'od-group');
        if (item.type === 'dir') {
          var open = el('button', 'od-btn od-btn-ghost', 'Buka');
          open.type = 'button';
          open.onclick = function () { runScan(item.path); };
          grp.appendChild(open);
        }
        if (item.is_log && item.size > 0) {
          var trBtn = el('button', 'od-btn od-btn-ghost', 'Kosongkan');
          trBtn.type = 'button';
          trBtn.onclick = function () { handlePathAction(item, 'truncate', function () { runScan(state.scanPath); }); };
          grp.appendChild(trBtn);
        }
        if (item.can_delete) {
          var delBtn = el('button', 'od-btn od-btn-danger', 'Hapus');
          delBtn.type = 'button';
          delBtn.onclick = function () { handlePathAction(item, 'delete', function () { runScan(state.scanPath); }); };
          grp.appendChild(delBtn);
        } else {
          grp.appendChild(el('span', 'od-badge', 'Dilindungi'));
        }
        act.appendChild(grp);
        tr.appendChild(act);
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      wrapT.appendChild(table);
      body.appendChild(wrapT);
    }

    function drawLargeTab() {
      var bar = el('div', 'od-bar-row');
      var form = el('form', 'od-group');
      form.style.flex = '1 1 auto';
      var input = el('input', 'od-input od-path-input');
      input.type = 'text';
      input.value = state.largePath;
      var sel = el('select', 'od-select');
      [5, 10, 25, 50, 100, 500].forEach(function (mb) {
        var o = document.createElement('option');
        o.value = String(mb);
        o.textContent = '>= ' + mb + ' MB';
        if (state.largeMinMb === mb) o.selected = true;
        sel.appendChild(o);
      });
      var go = el('button', 'od-btn od-btn-primary', state.largeBusy ? 'Mencari...' : 'Cari File Besar');
      go.type = 'submit';
      go.disabled = state.largeBusy;
      form.onsubmit = function (ev) {
        ev.preventDefault();
        state.largePath = input.value.trim() || '/';
        state.largeMinMb = Number(sel.value) || 10;
        runLarge();
      };
      form.appendChild(input);
      form.appendChild(sel);
      form.appendChild(go);
      bar.appendChild(form);
      body.appendChild(bar);
      drawQuickBar(function (p) { state.largePath = p; runLarge(); });

      if (state.largeBusy) {
        body.appendChild(el('div', 'od-empty', 'Mencari file besar di ' + state.largePath + '...'));
        return;
      }
      if (!state.largeData || !state.largeData.files || !state.largeData.files.length) {
        body.appendChild(el('div', 'od-empty', 'Tidak ditemukan file >= ' + state.largeMinMb + ' MB di ' + state.largePath + '.'));
        return;
      }
      var wrapT = el('div', 'od-table-wrap');
      var table = el('table', 'od-table');
      var thead = document.createElement('thead');
      var hr = document.createElement('tr');
      ['Path File', 'Ukuran', 'Aksi'].forEach(function (c) { hr.appendChild(el('th', '', c)); });
      thead.appendChild(hr);
      table.appendChild(thead);
      var tbody = document.createElement('tbody');
      state.largeData.files.forEach(function (item) {
        var tr = document.createElement('tr');
        tr.appendChild(el('td', 'od-mono', item.path));
        tr.appendChild(el('td', '', item.size_human));
        var act = document.createElement('td');
        var grp = el('div', 'od-group');
        if (item.is_log && item.size > 0) {
          var trBtn = el('button', 'od-btn od-btn-ghost', 'Kosongkan');
          trBtn.type = 'button';
          trBtn.onclick = function () { handlePathAction(item, 'truncate', runLarge); };
          grp.appendChild(trBtn);
        }
        if (item.can_delete) {
          var delBtn = el('button', 'od-btn od-btn-danger', 'Hapus');
          delBtn.type = 'button';
          delBtn.onclick = function () { handlePathAction(item, 'delete', runLarge); };
          grp.appendChild(delBtn);
        } else {
          grp.appendChild(el('span', 'od-badge', 'Dilindungi'));
        }
        act.appendChild(grp);
        tr.appendChild(act);
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      wrapT.appendChild(table);
      body.appendChild(wrapT);
    }

    function drawBody() {
      clear(body);
      if (state.tab === 'junk') drawJunkTab();
      else if (state.tab === 'scan') drawScanTab();
      else drawLargeTab();
      window.requestAnimationFrame(function () { fitLayerModal(container, false); });
    }

    function runOverview() {
      post('get_overview').then(function (res) {
        if (!res.ok) return;
        state.partitions = res.data.partitions || [];
        if (res.data.quick_paths && res.data.quick_paths.length) {
          state.quickPaths = res.data.quick_paths;
          if (state.quickPaths.indexOf(state.scanPath) === -1) state.scanPath = state.quickPaths[0];
          if (state.quickPaths.indexOf(state.largePath) === -1) state.largePath = state.quickPaths[0];
        }
        drawMounts();
      }).catch(function () {});
    }

    function runJunkScan(keepNotice) {
      state.junkBusy = true;
      if (!keepNotice) setNotice('', '');
      drawBody();
      post('scan_junk').then(function (res) {
        state.junkBusy = false;
        state.junkScanned = true;
        if (!res.ok) {
          setNotice('err', res.msg);
          drawBody();
          return;
        }
        state.junkCategories = res.data.categories || [];
        if (res.data.partitions) {
          state.partitions = res.data.partitions;
          drawMounts();
        }
        state.junkSelected = {};
        state.junkCategories.forEach(function (c) {
          if (c.default_checked && c.file_count > 0) state.junkSelected[c.id] = true;
        });
        drawBody();
      }).catch(function (err) {
        state.junkBusy = false;
        setNotice('err', err && err.message ? err.message : 'Gagal memindai sampah');
        drawBody();
      });
    }

    function runScan(path) {
      state.scanPath = path || '/';
      state.scanBusy = true;
      setNotice('', '');
      drawBody();
      post('scan_path', { path: state.scanPath }).then(function (res) {
        state.scanBusy = false;
        if (!res.ok) {
          setNotice('err', res.msg);
          drawBody();
          return;
        }
        state.scanData = res.data;
        state.scanPath = res.data.path || state.scanPath;
        drawBody();
      }).catch(function (err) {
        state.scanBusy = false;
        setNotice('err', err && err.message ? err.message : 'Gagal memindai folder');
        drawBody();
      });
    }

    function runLarge() {
      state.largeBusy = true;
      setNotice('', '');
      drawBody();
      post('largest_files', { path: state.largePath, min_mb: state.largeMinMb }).then(function (res) {
        state.largeBusy = false;
        if (!res.ok) {
          setNotice('err', res.msg);
          drawBody();
          return;
        }
        state.largeData = res.data;
        drawBody();
      }).catch(function (err) {
        state.largeBusy = false;
        setNotice('err', err && err.message ? err.message : 'Gagal mencari file besar');
        drawBody();
      });
    }

    drawTabs();
    runOverview();
    runJunkScan(false);
  }

  window.OceanDiskAnalysis = { render: render };
  var root = document.getElementById('ocean-disk-root');
  if (root) render(root);
})();
