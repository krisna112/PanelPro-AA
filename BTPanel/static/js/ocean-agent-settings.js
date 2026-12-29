(function () {
  var SCOPES = [
    ['files', 'Folder Web', 'Baca, tulis, salin, cari, chmod, dan hapus file situs'],
    ['waf', 'WAF', 'Atur aturan Ocean WAF, hubungkan situs, blokir IP/path/UA, dan baca log WAF'],
    ['deploy', 'Deploy', 'Cek kesehatan situs, database, log, dan hasil deploy'],
    ['service', 'Service', 'Tes, reload, restart Nginx, Apache, PHP, MySQL, Redis, dan panel (bt)'],
    ['terminal', 'Terminal', 'Jalankan perintah shell non-interaktif (klien DB & file rahasia tetap diblokir)'],
    ['admin', 'Full Admin', 'Kontrol penuh seperti admin: panel.call, log panel, file server, dan terminal admin']
  ];

  var SCOPE_LABELS = {
    files: 'Folder Web',
    waf: 'WAF',
    deploy: 'Deploy',
    service: 'Service',
    terminal: 'Terminal',
    admin: 'Full Admin'
  };

  var EXPIRY_OPTIONS = [
    ['0', 'Selamanya (tidak kedaluwarsa)'],
    ['7', '7 hari'],
    ['30', '30 hari'],
    ['90', '90 hari'],
    ['365', '365 hari']
  ];

  var ACTION_GROUPS = [
    ['Umum', 'Tanpa scope khusus', [
      'help', 'overview'
    ]],
    ['WAF (scope: waf)', 'Kendali penuh menu WAF Ocean Panel', [
      'waf.get_config', 'waf.get_logs (site, status, keyword, limit)',
      'waf.preview_config (rules)', 'waf.save_rules (rules, merge=true)',
      'waf.connect_site (site)', 'waf.enable', 'waf.disable',
      'waf.block_ip (ip)', 'waf.unblock_ip (ip)',
      'waf.allow_ip (ip)', 'waf.unallow_ip (ip)',
      'waf.block_path (path)', 'waf.unblock_path (path)',
      'waf.block_agent (agent)', 'waf.unblock_agent (agent)'
    ]],
    ['Deploy (scope: deploy)', 'Inspeksi situs, database, dan kesehatan server', [
      'deploy.check (termasuk ringkasan WAF & tes web server)',
      'sites.list', 'sites.get (name)', 'databases.list', 'logs.tail (path, lines)'
    ]],
    ['Folder Web (scope: files)', 'Operasi file terisolasi (atau penuh dengan scope admin)', [
      'files.list (path)', 'files.read (path, max_bytes)',
      'files.write (path, content | content_base64, backup)',
      'files.append (path, content)', 'files.delete (path, recursive)',
      'files.copy (src, dst, overwrite)', 'files.move (src, dst, overwrite)',
      'files.mkdir (path)', 'files.stat (path)',
      'files.search (path, query, limit)', 'files.chmod (path, mode)'
    ]],
    ['Service (scope: service)', 'Status, uji config, dan restart layanan', [
      'service.status',
      'service.do (name: nginx|apache|openlitespeed|mysql|redis|memcached|pure-ftpd|php|bt, op: status|test|reload|restart|start|stop, version)'
    ]],
    ['Terminal (scope: terminal / admin)', 'Perintah shell untuk diagnosa, perbaikan, dan deploy', [
      'terminal.run (command, cwd, timeout)'
    ]],
    ['Full Admin (scope: admin)', 'Akses penuh kontrol aaPanel & diagnostik error', [
      'panel.status (overview + service + WAF + memory + error terbaru)',
      'panel.logs (source: error|request|agent_api|ocean_guard|task|nginx|nginx_main|apache, lines)',
      'panel.modules',
      'panel.call (module, method, params, version=v2|v1)'
    ]]
  ];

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

  function unwrap(data, httpStatus) {
    if (!data || typeof data !== 'object') {
      return { ok: false, error: 'Respons panel tidak dikenali (HTTP ' + httpStatus + ')' };
    }
    if (data.status === 0 || data.status === '0' || data.status === true) {
      return { ok: true, data: data.message };
    }
    var err = data.message;
    if (err && typeof err === 'object') {
      err = err.result || err.msg || JSON.stringify(err);
    }
    return { ok: false, error: err || data.msg || ('Permintaan gagal (HTTP ' + httpStatus + ')') };
  }

  function post(action, payload) {
    var url = withApsess('/v2/config') + '?action=' + encodeURIComponent(action);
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
        return unwrap(parsed, res.status);
      });
    });
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text != null) node.textContent = text;
    return node;
  }

  function when(seconds) {
    if (!seconds) return 'belum pernah';
    try {
      return new Date(seconds * 1000).toLocaleString();
    } catch (err) {
      return String(seconds);
    }
  }

  function fallbackCopy(text) {
    var area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', 'readonly');
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    try {
      document.execCommand('copy');
    } finally {
      area.remove();
    }
    return Promise.resolve();
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).catch(function () {
        return fallbackCopy(text);
      });
    }
    return fallbackCopy(text);
  }

  function flashButton(btn, label, original) {
    var prev = original || btn.textContent;
    btn.textContent = label;
    btn.disabled = true;
    setTimeout(function () {
      btn.textContent = prev;
      btn.disabled = false;
    }, 1200);
  }

  function ensureStyle() {
    if (document.getElementById('ocean-agent-style')) return;
    var style = document.createElement('style');
    style.id = 'ocean-agent-style';
    style.textContent = [
      '.min-h-48px:has(> .menu-list){height:48px !important;overflow:hidden !important;align-items:center !important}',
      '.min-h-48px:has(> .menu-list) > .menu-list{flex:1 1 auto !important;min-width:0 !important;',
      'flex-wrap:nowrap !important;overflow-x:auto !important;overflow-y:hidden !important;height:48px !important}',
      '.menu-list .menu-item{flex:0 0 auto !important;white-space:nowrap !important}',
      '.menu-list::-webkit-scrollbar{height:4px}',
      '.menu-list::-webkit-scrollbar-thumb{background:rgba(127,127,127,.45);border-radius:4px}',
      '.ocean-agent-panel{width:100%;max-width:1160px;background:#fff;color:#142033;border-radius:14px;',
      'font:13.5px/1.55 "Segoe UI",system-ui,-apple-system,sans-serif;border:1px solid #e2e8f0;overflow:hidden}',
      '.ocean-agent-head{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;padding:20px 24px;border-bottom:1px solid #e2e8f0;flex-wrap:wrap}',
      '.ocean-agent-kicker{margin:0 0 4px;font-size:11px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:#0f766e}',
      '.ocean-agent-head h2{margin:0;font-size:21px;font-weight:700;letter-spacing:-.01em}',
      '.ocean-agent-head p{margin:4px 0 0;color:#475569;max-width:72ch;font-size:13px}',
      '.ocean-agent-head-actions{display:flex;gap:8px;align-items:center;flex-wrap:wrap}',
      '.ocean-agent-stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;padding:16px 24px 0}',
      '.ocean-agent-stat{border:1px solid #e2e8f0;border-radius:10px;padding:12px 14px;background:#f8fafc}',
      '.ocean-agent-stat-label{font-size:11.5px;color:#64748b;font-weight:600;text-transform:uppercase;letter-spacing:.03em}',
      '.ocean-agent-stat-value{font-size:19px;font-weight:700;margin-top:2px;color:#0f172a}',
      '.ocean-agent-stat-sub{font-size:12px;color:#64748b;margin-top:2px}',
      '.ocean-agent-stat.warn{border-color:#fcd34d;background:#fffbeb}',
      '.ocean-agent-stat.warn .ocean-agent-stat-value{color:#92400e}',
      '.ocean-agent-tabs{display:flex;gap:4px;padding:14px 24px 0;border-bottom:1px solid #e2e8f0;overflow-x:auto}',
      '.ocean-agent-tab{border:0;background:transparent;color:#475569;font:inherit;font-weight:600;padding:10px 14px;cursor:pointer;border-bottom:2px solid transparent;white-space:nowrap}',
      '.ocean-agent-tab:hover{color:#0f766e}',
      '.ocean-agent-tab.active{color:#0f766e;border-bottom-color:#0f766e}',
      '.ocean-agent-body{padding:18px 24px 24px}',
      '.ocean-agent-note{background:#f0fdfa;border:1px solid #ccfbf1;color:#115e59;border-radius:10px;padding:12px 14px;margin:0 0 14px;font-size:13px}',
      '.ocean-agent-warn{background:#fffbeb;border:1px solid #fde68a;color:#92400e;border-radius:10px;padding:11px 14px;margin:0 0 12px;font-size:13px}',
      '.ocean-agent-error{background:#fef2f2;border:1px solid #fecaca;color:#991b1b;border-radius:10px;padding:10px 14px;margin:0 0 12px;font-size:13px}',
      '.ocean-agent-success{background:#f0fdf4;border:1px solid #bbf7d0;color:#166534;border-radius:10px;padding:12px 14px;margin:0 0 14px;font-size:13px}',
      '.ocean-agent-toolbar{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin:0 0 14px}',
      '.ocean-agent-toolbar-group{display:flex;gap:8px;align-items:center;flex-wrap:wrap}',
      '.ocean-agent-input,.ocean-agent-select,.ocean-agent-textarea{border:1px solid #cbd5e1;border-radius:8px;padding:8px 11px;font:inherit;background:#fff;color:#0f172a;outline:none;box-sizing:border-box}',
      '.ocean-agent-input:focus,.ocean-agent-select:focus,.ocean-agent-textarea:focus{border-color:#0f766e}',
      '.ocean-agent-search{min-width:220px}',
      '.ocean-agent-form-card{border:1px solid #cbd5e1;border-radius:12px;padding:16px 18px;margin:0 0 16px;background:#f8fafc}',
      '.ocean-agent-form-head{display:flex;justify-content:space-between;align-items:center;gap:10px;margin:0 0 12px}',
      '.ocean-agent-form-head h3{margin:0;font-size:15px;font-weight:700}',
      '.ocean-agent-form{display:grid;gap:12px}',
      '.ocean-agent-grid-2{display:grid;grid-template-columns:1fr 1fr;gap:12px}',
      '.ocean-agent-field label{display:block;font-size:12px;font-weight:600;color:#334155;margin:0 0 4px}',
      '.ocean-agent-field input,.ocean-agent-field select,.ocean-agent-field textarea{width:100%}',
      '.ocean-agent-presets{display:flex;gap:6px;flex-wrap:wrap;align-items:center;font-size:12px;color:#475569}',
      '.ocean-agent-scopes{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px}',
      '.ocean-agent-scope-card{border:1px solid #cbd5e1;border-radius:10px;padding:10px 12px;display:block;background:#fff;cursor:pointer}',
      '.ocean-agent-scope-card:hover{border-color:#5eead4}',
      '.ocean-agent-scope-card:has(input:checked){border-color:#0f766e;background:#f0fdfa}',
      '.ocean-agent-scope-card.danger:has(input:checked){border-color:#d97706;background:#fffbeb}',
      '.ocean-agent-scope-card small{display:block;color:#64748b;margin-top:3px;font-size:11.5px;line-height:1.4}',
      '.ocean-agent-key{border:1px solid #e2e8f0;border-radius:10px;padding:14px 16px;margin:0 0 10px;background:#fff}',
      '.ocean-agent-key-top{display:flex;justify-content:space-between;align-items:flex-start;gap:10px;flex-wrap:wrap}',
      '.ocean-agent-key-title{display:flex;align-items:center;gap:8px;flex-wrap:wrap}',
      '.ocean-agent-key-title b{font-size:15px}',
      '.ocean-agent-badge{display:inline-flex;align-items:center;font-size:11px;font-weight:700;padding:2px 8px;border-radius:999px;background:#e2e8f0;color:#334155}',
      '.ocean-agent-badge.ok{background:#dcfce7;color:#166534}',
      '.ocean-agent-badge.off{background:#f1f5f9;color:#64748b}',
      '.ocean-agent-badge.bad{background:#fee2e2;color:#991b1b}',
      '.ocean-agent-badge.warn{background:#fef3c7;color:#92400e}',
      '.ocean-agent-badge.teal{background:#ccfbf1;color:#115e59}',
      '.ocean-agent-pills{display:flex;gap:6px;flex-wrap:wrap;margin-top:8px}',
      '.ocean-agent-meta{color:#64748b;font-size:12px;margin-top:5px}',
      '.ocean-agent-row{display:flex;gap:7px;flex-wrap:wrap;margin-top:10px}',
      '.ocean-agent-btn{border:1px solid transparent;border-radius:8px;padding:7px 13px;cursor:pointer;font:inherit;font-size:12.5px;font-weight:600;line-height:1.2}',
      '.ocean-agent-btn:disabled{opacity:.55;cursor:default}',
      '.ocean-agent-primary{background:#0f766e;color:#fff}',
      '.ocean-agent-primary:hover{background:#0d655e}',
      '.ocean-agent-ghost{background:#f1f5f9;color:#1e293b;border-color:#e2e8f0}',
      '.ocean-agent-ghost:hover{background:#e2e8f0}',
      '.ocean-agent-danger{background:#fff;color:#b91c1c;border-color:#fecaca}',
      '.ocean-agent-danger:hover{background:#fef2f2}',
      '.ocean-agent-secret{width:100%;box-sizing:border-box;min-height:86px;border:1px solid #cbd5e1;border-radius:8px;padding:10px 12px;font:12px/1.5 ui-monospace,Consolas,monospace;resize:vertical;background:#f8fafc;color:#0f172a}',
      '.ocean-agent-snippet{border:1px solid #e2e8f0;border-radius:10px;padding:12px 14px;margin:0 0 12px;background:#f8fafc}',
      '.ocean-agent-snippet-head{display:flex;justify-content:space-between;align-items:center;gap:8px;margin:0 0 8px}',
      '.ocean-agent-code{margin:0;white-space:pre-wrap;word-break:break-word;font:12px/1.5 ui-monospace,Consolas,monospace;background:#0f172a;color:#e2e8f0;padding:10px 12px;border-radius:8px;overflow-x:auto}',
      '.ocean-agent-table-wrap{border:1px solid #e2e8f0;border-radius:10px;overflow:auto}',
      '.ocean-agent-table{width:100%;border-collapse:collapse;font-size:12.5px}',
      '.ocean-agent-table th,.ocean-agent-table td{padding:9px 11px;border-bottom:1px solid #e2e8f0;text-align:left;vertical-align:top}',
      '.ocean-agent-table th{background:#f8fafc;color:#475569;font-weight:700;white-space:nowrap}',
      '.ocean-agent-table tr:last-child td{border-bottom:0}',
      '.ocean-agent-empty{color:#64748b;padding:18px 8px;text-align:center;font-size:13px}',
      '.ocean-agent-group{border:1px solid #e2e8f0;border-radius:10px;padding:12px 14px;margin:0 0 10px;background:#fff}',
      '.ocean-agent-group h4{margin:0 0 2px;font-size:14px}',
      '.ocean-agent-group-sub{font-size:12px;color:#64748b;margin:0 0 8px}',
      '.ocean-agent-mono{font-family:ui-monospace,Consolas,monospace;font-size:12px}',
      '.ocean-agent-inline{color:inherit}',
      '.ocean-agent-standalone-nav{margin:0 0 12px;display:flex;justify-content:space-between;align-items:center;max-width:1160px}',
      '.ocean-agent-link{color:#0f766e;text-decoration:none;font-weight:600;font-size:13px}',
      '.ocean-agent-link:hover{text-decoration:underline}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-panel{background:rgba(255,255,255,.035);color:inherit;border-color:rgba(255,255,255,.1)}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-head,',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-tabs,',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-table th,',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-table td,',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-table-wrap{border-color:rgba(255,255,255,.1)}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-kicker{color:#5eead4}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-head p,',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-meta,',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-stat-label,',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-stat-sub,',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-group-sub,',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-scope-card small{color:rgba(255,255,255,.64)}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-stat,',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-form-card,',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-snippet,',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-table th{background:rgba(255,255,255,.04);border-color:rgba(255,255,255,.1)}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-stat-value{color:#f8fafc}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-stat.warn{background:rgba(217,119,6,.14);border-color:rgba(251,191,36,.35)}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-stat.warn .ocean-agent-stat-value{color:#fcd34d}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-tab{color:rgba(255,255,255,.68)}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-tab.active{color:#5eead4;border-bottom-color:#5eead4}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-note{background:rgba(20,184,166,.1);border-color:rgba(94,234,212,.25);color:#ccfbf1}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-warn{background:rgba(217,119,6,.14);border-color:rgba(251,191,36,.35);color:#fde68a}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-error{background:rgba(220,38,38,.14);border-color:rgba(248,113,113,.35);color:#fecaca}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-success{background:rgba(22,163,74,.14);border-color:rgba(74,222,128,.35);color:#bbf7d0}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-key,',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-group,',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-scope-card{background:rgba(255,255,255,.03);border-color:rgba(255,255,255,.1)}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-scope-card:has(input:checked){background:rgba(15,118,110,.22);border-color:rgba(94,234,212,.55)}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-scope-card.danger:has(input:checked){background:rgba(217,119,6,.2);border-color:rgba(251,191,36,.55)}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-input,',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-select,',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-textarea,',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-secret{background:rgba(0,0,0,.28);color:#f8fafc;border-color:rgba(255,255,255,.15)}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-field label{color:rgba(255,255,255,.78)}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-ghost{background:rgba(255,255,255,.08);color:inherit;border-color:rgba(255,255,255,.12)}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-danger{background:transparent;color:#fca5a5;border-color:rgba(248,113,113,.35)}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-badge{background:rgba(255,255,255,.12);color:#e2e8f0}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-badge.ok{background:rgba(22,163,74,.25);color:#bbf7d0}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-badge.bad{background:rgba(220,38,38,.25);color:#fecaca}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-badge.warn{background:rgba(217,119,6,.25);color:#fde68a}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-badge.teal{background:rgba(15,118,110,.3);color:#99f6e4}',
      '@media(max-width:960px){.ocean-agent-stats{grid-template-columns:repeat(2,minmax(0,1fr))}.ocean-agent-scopes{grid-template-columns:repeat(2,minmax(0,1fr))}}',
      '@media(max-width:680px){.ocean-agent-stats,.ocean-agent-scopes,.ocean-agent-grid-2{grid-template-columns:1fr}.ocean-agent-head,.ocean-agent-stats,.ocean-agent-tabs,.ocean-agent-body{padding-left:14px;padding-right:14px}}'
    ].join('');
    document.head.appendChild(style);
  }

  function fallbackPrompt(url) {
    var endpoint = url || (location.origin + '/agent');
    return [
      'Kamu punya akses otomasi ke server web Ocean Panel / aaPanel ini lewat Agent API.',
      'URL: ' + endpoint,
      'Header: Authorization: Bearer <tempel kunci di sini> (atau X-Ocean-Key: <tempel kunci di sini>)',
      'Metode: POST JSON. Mulai dengan {"action":"deploy.check"} (atau {"action":"panel.status"} jika Full Admin aktif).',
      'Izin/Action:',
      '- Umum: help, overview',
      '- Deploy: deploy.check, sites.list, sites.get, databases.list, logs.tail',
      '- WAF (scope waf): waf.get_config, waf.get_logs, waf.preview_config, waf.save_rules (merge=true didukung), waf.connect_site, waf.enable, waf.disable, waf.block_ip, waf.unblock_ip, waf.allow_ip, waf.unallow_ip, waf.block_path, waf.unblock_path, waf.block_agent, waf.unblock_agent',
      '- File (scope files): files.list, files.read, files.write, files.append, files.delete, files.copy, files.move, files.mkdir, files.stat, files.search, files.chmod',
      '- Service (scope service): service.status, service.do (nginx, apache, openlitespeed, mysql, redis, memcached, pure-ftpd, php, bt)',
      '- Terminal (scope terminal/admin): terminal.run (command, cwd, timeout)',
      '- Full Admin (scope admin): panel.status, panel.logs, panel.modules, panel.call (module, method, params, version=v2|v1)',
      'Jangan membagikan kunci ini.'
    ].join('\n');
  }

  function buildSnippets(endpoint, keySample) {
    var k = keySample || 'opk_TEMPEL_KUNCI_ANDA';
    return [
      [
        'Cek Kesehatan Server & WAF (deploy.check)',
        'curl -sS -X POST ' + endpoint + ' \\\n  -H "Authorization: Bearer ' + k + '" \\\n  -H "Content-Type: application/json" \\\n  -d \'{"action":"deploy.check"}\''
      ],
      [
        'WAF: Lihat Konfigurasi & Log Serangan',
        'curl -sS -X POST ' + endpoint + ' \\\n  -H "Authorization: Bearer ' + k + '" \\\n  -H "Content-Type: application/json" \\\n  -d \'{"action":"waf.get_logs","status":"blocked","limit":50}\''
      ],
      [
        'WAF: Blokir IP & Hubungkan Situs',
        'curl -sS -X POST ' + endpoint + ' \\\n  -H "Authorization: Bearer ' + k + '" \\\n  -H "Content-Type: application/json" \\\n  -d \'{"action":"waf.block_ip","ip":"203.0.113.10"}\'\n\ncurl -sS -X POST ' + endpoint + ' \\\n  -H "Authorization: Bearer ' + k + '" \\\n  -H "Content-Type: application/json" \\\n  -d \'{"action":"waf.connect_site","site":"domain.com"}\''
      ],
      [
        'Full Admin: Diagnosa Error Panel & Nginx',
        'curl -sS -X POST ' + endpoint + ' \\\n  -H "Authorization: Bearer ' + k + '" \\\n  -H "Content-Type: application/json" \\\n  -d \'{"action":"panel.logs","source":"error","lines":80}\'\n\ncurl -sS -X POST ' + endpoint + ' \\\n  -H "Authorization: Bearer ' + k + '" \\\n  -H "Content-Type: application/json" \\\n  -d \'{"action":"service.do","name":"nginx","op":"reload"}\''
      ],
      [
        'Full Admin: Kontrol Modul aaPanel (panel.call)',
        'curl -sS -X POST ' + endpoint + ' \\\n  -H "Authorization: Bearer ' + k + '" \\\n  -H "Content-Type: application/json" \\\n  -d \'{"action":"panel.call","module":"site","method":"get_site_types","params":{}}\''
      ],
      [
        'Python Helper',
        'import requests\n\nURL = "' + endpoint + '"\nKEY = "' + k + '"\n\ndef ocean(action, **payload):\n    r = requests.post(URL, headers={"Authorization": f"Bearer {KEY}"}, json={"action": action, **payload}, timeout=60)\n    return r.json()\n\nprint(ocean("panel.status"))'
      ]
    ];
  }

  function render(container, inline) {
    ensureStyle();
    clear(container);

    var state = {
      tab: 'tokens',
      keys: [],
      apiUrl: location.origin + '/agent',
      waf: {},
      legacy: {},
      help: null,
      prompt: fallbackPrompt(location.origin + '/agent'),
      search: '',
      showForm: false,
      editingId: null,
      freshKey: null,
      testResult: null,
      logs: [],
      logsLoaded: false,
      logFilterKey: '',
      logFilterAction: '',
      logFilterStatus: ''
    };

    var panel = el('section', 'ocean-agent-panel');

    if (document.getElementById('ocean-agent-root') === container) {
      var nav = el('div', 'ocean-agent-standalone-nav');
      var back = el('a', 'ocean-agent-link', '<- Kembali ke Pengaturan Panel');
      back.href = withApsess('/setting/all');
      nav.appendChild(back);
      nav.appendChild(el('span', 'ocean-agent-meta', 'Ocean Panel Automation API'));
      container.appendChild(nav);
    }

    var head = el('div', 'ocean-agent-head');
    var titles = el('div');
    titles.appendChild(el('p', 'ocean-agent-kicker', 'Otomasi & Admin API'));
    titles.appendChild(el('h2', '', 'API Token'));
    titles.appendChild(el('p', '', 'Kelola kunci otomasi untuk AI, CI/CD, atau skrip admin: mencakup WAF, deploy, manajemen file, service, terminal, dan Full Admin aaPanel.'));
    head.appendChild(titles);

    var headActions = el('div', 'ocean-agent-head-actions');
    var testBtn = el('button', 'ocean-agent-btn ocean-agent-ghost', 'Uji Koneksi');
    testBtn.type = 'button';
    var refreshBtn = el('button', 'ocean-agent-btn ocean-agent-ghost', 'Refresh');
    refreshBtn.type = 'button';
    var newBtn = el('button', 'ocean-agent-btn ocean-agent-primary', '+ Buat Token');
    newBtn.type = 'button';
    headActions.appendChild(testBtn);
    headActions.appendChild(refreshBtn);
    headActions.appendChild(newBtn);
    if (!inline) {
      var close = el('button', 'ocean-agent-btn ocean-agent-ghost', 'Tutup');
      close.type = 'button';
      close.onclick = function () {
        var overlay = document.getElementById('ocean-agent-overlay');
        if (overlay) overlay.remove();
      };
      headActions.appendChild(close);
    }
    head.appendChild(headActions);
    panel.appendChild(head);

    var statsRow = el('div', 'ocean-agent-stats');
    panel.appendChild(statsRow);

    var tabBar = el('div', 'ocean-agent-tabs');
    var tabButtons = {};
    [
      ['tokens', 'Token'],
      ['guide', 'Panduan & Contoh'],
      ['logs', 'Audit Log'],
      ['actions', 'Aksi Tersedia']
    ].forEach(function (pair) {
      var b = el('button', 'ocean-agent-tab', pair[1]);
      b.type = 'button';
      b.onclick = function () {
        state.tab = pair[0];
        if (pair[0] === 'logs' && !state.logsLoaded) loadLogs();
        drawTabs();
        drawBody();
      };
      tabButtons[pair[0]] = b;
      tabBar.appendChild(b);
    });
    panel.appendChild(tabBar);

    var body = el('div', 'ocean-agent-body');
    var errorBox = el('div', 'ocean-agent-error');
    errorBox.style.display = 'none';
    body.appendChild(errorBox);
    var content = el('div');
    body.appendChild(content);
    panel.appendChild(body);

    if (inline) container.classList.add('ocean-agent-inline');
    container.appendChild(panel);

    function showError(text) {
      errorBox.style.display = text ? 'block' : 'none';
      errorBox.textContent = text || '';
    }

    function drawStats() {
      clear(statsRow);
      var total = state.keys.length;
      var active = state.keys.filter(function (k) { return k.enabled && !k.expired; }).length;
      var adminActive = state.keys.filter(function (k) {
        return k.enabled && !k.expired && (k.scopes || []).indexOf('admin') !== -1;
      }).length;
      var wafCount = state.keys.filter(function (k) {
        var sc = k.scopes || [];
        return k.enabled && !k.expired && (sc.indexOf('waf') !== -1 || sc.indexOf('admin') !== -1);
      }).length;

      function addCard(label, value, sub, cls) {
        var card = el('div', 'ocean-agent-stat' + (cls ? ' ' + cls : ''));
        card.appendChild(el('div', 'ocean-agent-stat-label', label));
        card.appendChild(el('div', 'ocean-agent-stat-value', value));
        card.appendChild(el('div', 'ocean-agent-stat-sub', sub));
        statsRow.appendChild(card);
      }

      addCard('Token Aktif', active + ' / ' + total, total ? 'Disimpan sebagai hash SHA-256' : 'Belum ada token dibuat', '');
      addCard(
        'Otomasi WAF',
        state.waf.enabled ? 'Aktif' : 'Nonaktif',
        (state.waf.total_rules || 0) + ' aturan · ' + (state.waf.connected_sites || 0) + '/' + (state.waf.total_sites || 0) + ' situs · ' + wafCount + ' token',
        ''
      );
      addCard(
        'Full Admin Token',
        String(adminActive),
        adminActive > 0 ? 'Memiliki kontrol penuh aaPanel' : 'Tidak ada token Full Admin aktif',
        adminActive > 0 ? 'warn' : ''
      );
      addCard(
        'Legacy MD5 API',
        state.legacy.open ? 'Aktif' : 'Nonaktif',
        'Terpisah dari Agent Token (' + (state.legacy.ip_count || 0) + ' IP rule)',
        ''
      );
    }

    function drawTabs() {
      Object.keys(tabButtons).forEach(function (key) {
        tabButtons[key].classList.toggle('active', state.tab === key);
      });
    }

    function renderFreshBanner(host) {
      if (!state.freshKey) return;
      var box = el('div', 'ocean-agent-success');
      box.appendChild(el('b', '', 'Kunci baru siap — salin sekarang. Panel hanya menampilkannya sekali.'));
      var area = document.createElement('textarea');
      area.className = 'ocean-agent-secret';
      area.readOnly = true;
      area.style.marginTop = '8px';
      area.value = state.freshKey.key || '';
      box.appendChild(area);
      var actions = el('div', 'ocean-agent-row');
      var cKey = el('button', 'ocean-agent-btn ocean-agent-primary', 'Salin Kunci');
      cKey.type = 'button';
      cKey.onclick = function () {
        copyText(area.value).then(function () { flashButton(cKey, 'Tersalin', 'Salin Kunci'); });
      };
      var cCurl = el('button', 'ocean-agent-btn ocean-agent-ghost', 'Salin Contoh cURL');
      cCurl.type = 'button';
      cCurl.onclick = function () {
        var cmd = 'curl -sS -X POST ' + state.apiUrl + ' -H "Authorization: Bearer ' + area.value + '" -H "Content-Type: application/json" -d \'{"action":"deploy.check"}\'';
        copyText(cmd).then(function () { flashButton(cCurl, 'Tersalin', 'Salin Contoh cURL'); });
      };
      var cPrompt = el('button', 'ocean-agent-btn ocean-agent-ghost', 'Salin Instruksi AI');
      cPrompt.type = 'button';
      cPrompt.onclick = function () {
        var p = state.freshKey.prompt || state.prompt;
        copyText(p).then(function () { flashButton(cPrompt, 'Tersalin', 'Salin Instruksi AI'); });
      };
      var dismiss = el('button', 'ocean-agent-btn ocean-agent-ghost', 'Sudah Disalin');
      dismiss.type = 'button';
      dismiss.onclick = function () {
        state.freshKey = null;
        drawBody();
      };
      actions.appendChild(cKey);
      actions.appendChild(cCurl);
      actions.appendChild(cPrompt);
      actions.appendChild(dismiss);
      box.appendChild(actions);
      host.appendChild(box);
    }

    function renderTestBanner(host) {
      if (!state.testResult) return;
      var t = state.testResult;
      var box = el('div', 'ocean-agent-note');
      var running = (t.services || []).filter(function (s) { return s.running; }).length;
      box.appendChild(el('b', '', 'Uji koneksi internal berhasil'));
      box.appendChild(el('div', '', 'Endpoint: ' + (t.api || state.apiUrl) + ' · Panel v' + ((t.overview || {}).panel_version || '-') + ' · Webserver: ' + ((t.overview || {}).webserver || '-')));
      box.appendChild(el('div', '', 'WAF: ' + ((t.waf || {}).enabled ? 'Aktif' : 'Nonaktif') + ' (' + ((t.waf || {}).total_rules || 0) + ' aturan) · Service aktif: ' + running + '/' + (t.services || []).length + ' · ' + (t.actions_count || 0) + ' aksi · ' + (t.modules_count || 0) + ' modul panel'));
      var closeT = el('button', 'ocean-agent-btn ocean-agent-ghost', 'Tutup');
      closeT.type = 'button';
      closeT.style.marginTop = '8px';
      closeT.onclick = function () { state.testResult = null; drawBody(); };
      box.appendChild(closeT);
      host.appendChild(box);
    }

    function renderForm(host) {
      if (!state.showForm) return;
      var editing = null;
      if (state.editingId) {
        state.keys.forEach(function (k) { if (k.id === state.editingId) editing = k; });
      }
      var card = el('div', 'ocean-agent-form-card');
      var fHead = el('div', 'ocean-agent-form-head');
      fHead.appendChild(el('h3', '', editing ? ('Edit Token: ' + (editing.name || editing.prefix)) : 'Buat API Token Baru'));
      var cancelTop = el('button', 'ocean-agent-btn ocean-agent-ghost', 'Batal');
      cancelTop.type = 'button';
      cancelTop.onclick = function () { state.showForm = false; state.editingId = null; drawBody(); };
      fHead.appendChild(cancelTop);
      card.appendChild(fHead);

      var form = el('form', 'ocean-agent-form');
      var row1 = el('div', 'ocean-agent-grid-2');

      var fName = el('div', 'ocean-agent-field');
      fName.appendChild(el('label', '', 'Nama Token'));
      var nameInput = el('input', 'ocean-agent-input');
      nameInput.type = 'text';
      nameInput.maxLength = 40;
      nameInput.placeholder = 'Contoh: Cursor Admin, Deploy Bot, WAF Monitor';
      nameInput.value = editing ? (editing.name || '') : 'Admin Automation';
      fName.appendChild(nameInput);
      row1.appendChild(fName);

      var fExp = el('div', 'ocean-agent-field');
      fExp.appendChild(el('label', '', editing ? 'Ubah Masa Berlaku (kosong = pertahankan)' : 'Masa Berlaku'));
      var expSelect = el('select', 'ocean-agent-select');
      if (editing) {
        var keep = document.createElement('option');
        keep.value = '';
        keep.textContent = editing.expires ? ('Pertahankan (' + when(editing.expires) + ')') : 'Pertahankan (Selamanya)';
        expSelect.appendChild(keep);
      }
      EXPIRY_OPTIONS.forEach(function (opt) {
        var o = document.createElement('option');
        o.value = opt[0];
        o.textContent = opt[1];
        expSelect.appendChild(o);
      });
      fExp.appendChild(expSelect);
      row1.appendChild(fExp);
      form.appendChild(row1);

      var presets = el('div', 'ocean-agent-presets');
      presets.appendChild(document.createTextNode('Preset izin: '));
      var checkboxes = {};
      function applyPreset(list) {
        Object.keys(checkboxes).forEach(function (sc) {
          checkboxes[sc].checked = list.indexOf(sc) !== -1;
        });
        syncWarn();
      }
      [
        ['Standar + WAF', ['files', 'waf', 'deploy', 'service']],
        ['WAF Saja', ['waf']],
        ['Full Admin', ['files', 'waf', 'deploy', 'service', 'terminal', 'admin']]
      ].forEach(function (p) {
        var pb = el('button', 'ocean-agent-btn ocean-agent-ghost', p[0]);
        pb.type = 'button';
        pb.onclick = function () { applyPreset(p[1]); };
        presets.appendChild(pb);
      });
      form.appendChild(presets);

      var scopesGrid = el('div', 'ocean-agent-scopes');
      var warnBox = el('div', 'ocean-agent-warn');
      function syncWarn() {
        var hasAdmin = checkboxes.admin && checkboxes.admin.checked;
        var hasTerm = checkboxes.terminal && checkboxes.terminal.checked;
        if (hasAdmin) {
          warnBox.style.display = 'block';
          warnBox.textContent = 'Peringatan: izin Full Admin memberi akses penuh seperti admin (panel.call, log panel, file sensitif seperti .env, dan terminal admin). Disarankan batasi dengan IP Allowlist dan masa berlaku.';
        } else if (hasTerm) {
          warnBox.style.display = 'block';
          warnBox.textContent = 'Catatan: izin Terminal memungkinkan perintah shell non-interaktif (klien database & file rahasia tetap diblokir kecuali Full Admin juga dicentang).';
        } else {
          warnBox.style.display = 'none';
        }
      }

      var initialScopes = editing ? (editing.scopes || []) : ['files', 'waf', 'deploy', 'service'];
      SCOPES.forEach(function (item) {
        var label = el('label', 'ocean-agent-scope-card' + (item[0] === 'admin' ? ' danger' : ''));
        var box = document.createElement('input');
        box.type = 'checkbox';
        box.value = item[0];
        box.checked = initialScopes.indexOf(item[0]) !== -1;
        box.onchange = syncWarn;
        checkboxes[item[0]] = box;
        label.appendChild(box);
        label.appendChild(document.createTextNode(' ' + item[1]));
        label.appendChild(el('small', '', item[2]));
        scopesGrid.appendChild(label);
      });
      form.appendChild(scopesGrid);
      syncWarn();
      form.appendChild(warnBox);

      var row2 = el('div', 'ocean-agent-grid-2');
      var fIp = el('div', 'ocean-agent-field');
      fIp.appendChild(el('label', '', 'IP Allowlist (opsional, 1 IP / CIDR / range per baris)'));
      var ipArea = el('textarea', 'ocean-agent-textarea');
      ipArea.rows = 3;
      ipArea.placeholder = 'Kosongkan untuk semua IP\nContoh:\n203.0.113.10\n10.0.0.0/24';
      ipArea.value = editing ? (editing.ip_allowlist || []).join('\n') : '';
      fIp.appendChild(ipArea);
      row2.appendChild(fIp);

      var fNote = el('div', 'ocean-agent-field');
      fNote.appendChild(el('label', '', 'Catatan (opsional)'));
      var noteInput = el('textarea', 'ocean-agent-textarea');
      noteInput.rows = 3;
      noteInput.maxLength = 120;
      noteInput.placeholder = 'Misal: Dipakai untuk otomasi perbaikan Nginx, WAF, dan deploy situs produksi';
      noteInput.value = editing ? (editing.note || '') : '';
      fNote.appendChild(noteInput);
      row2.appendChild(fNote);
      form.appendChild(row2);

      var btnRow = el('div', 'ocean-agent-row');
      var submit = el('button', 'ocean-agent-btn ocean-agent-primary', editing ? 'Simpan Perubahan' : 'Buat Token');
      submit.type = 'submit';
      var cancel = el('button', 'ocean-agent-btn ocean-agent-ghost', 'Batal');
      cancel.type = 'button';
      cancel.onclick = function () { state.showForm = false; state.editingId = null; drawBody(); };
      btnRow.appendChild(submit);
      btnRow.appendChild(cancel);
      form.appendChild(btnRow);

      form.onsubmit = function (event) {
        event.preventDefault();
        var chosen = [];
        Object.keys(checkboxes).forEach(function (sc) {
          if (checkboxes[sc].checked) chosen.push(sc);
        });
        if (!chosen.length) {
          showError('Pilih minimal satu izin.');
          return;
        }
        submit.disabled = true;
        showError('');
        var payload = {
          name: nameInput.value,
          scopes: chosen,
          ip_allowlist: ipArea.value,
          note: noteInput.value
        };
        if (editing) {
          payload.id = editing.id;
          if (expSelect.value !== '') payload.expires_days = expSelect.value;
          post('agent_key_update', payload).then(function (res) {
            submit.disabled = false;
            if (!res.ok) { showError(res.error); return; }
            state.showForm = false;
            state.editingId = null;
            load();
          }).catch(function (err) { submit.disabled = false; fail(err); });
        } else {
          payload.expires_days = expSelect.value || '0';
          post('agent_key_create', payload).then(function (res) {
            submit.disabled = false;
            if (!res.ok) { showError(res.error); return; }
            state.freshKey = res.data;
            if (res.data && res.data.prompt) state.prompt = res.data.prompt;
            state.showForm = false;
            load();
          }).catch(function (err) { submit.disabled = false; fail(err); });
        }
      };

      card.appendChild(form);
      host.appendChild(card);
    }

    function drawTokensTab() {
      var note = el('div', 'ocean-agent-note');
      note.appendChild(el('b', '', 'Endpoint Automation API: '));
      note.appendChild(el('span', 'ocean-agent-mono', state.apiUrl));
      note.appendChild(el('div', '', 'Kirim POST JSON dengan header Authorization: Bearer <token> atau X-Ocean-Key: <token>. Manajemen token hanya bisa dilakukan lewat login browser panel ini.'));
      content.appendChild(note);

      renderFreshBanner(content);
      renderTestBanner(content);
      renderForm(content);

      var toolbar = el('div', 'ocean-agent-toolbar');
      var search = el('input', 'ocean-agent-input ocean-agent-search');
      search.type = 'text';
      search.placeholder = 'Cari nama, prefix, atau catatan...';
      search.value = state.search;
      search.oninput = function () {
        state.search = search.value;
        drawKeyList(listHost);
      };
      toolbar.appendChild(search);

      var right = el('div', 'ocean-agent-toolbar-group');
      if (state.search) {
        var clr = el('button', 'ocean-agent-btn ocean-agent-ghost', 'Reset Filter');
        clr.type = 'button';
        clr.onclick = function () { state.search = ''; drawTokensTab(); };
        right.appendChild(clr);
      }
      toolbar.appendChild(right);
      content.appendChild(toolbar);

      var listHost = el('div');
      content.appendChild(listHost);
      drawKeyList(listHost);
    }

    function drawKeyList(host) {
      clear(host);
      var q = state.search.trim().toLowerCase();
      var rows = state.keys.filter(function (row) {
        if (!q) return true;
        var hay = [row.name, row.prefix, row.note, (row.scopes || []).join(' ')].join(' ').toLowerCase();
        return hay.indexOf(q) !== -1;
      });
      if (!rows.length) {
        host.appendChild(el('div', 'ocean-agent-empty', state.keys.length ? 'Tidak ada token yang cocok dengan pencarian.' : 'Belum ada API Token. Klik "+ Buat Token" untuk membuat kunci otomasi.'));
        return;
      }
      rows.forEach(function (row) {
        var card = el('div', 'ocean-agent-key');
        var top = el('div', 'ocean-agent-key-top');
        var title = el('div', 'ocean-agent-key-title');
        title.appendChild(el('b', '', row.name || 'AI'));
        title.appendChild(el('span', 'ocean-agent-mono ocean-agent-meta', row.prefix || ''));
        if (row.expired) {
          title.appendChild(el('span', 'ocean-agent-badge bad', 'Kedaluwarsa'));
        } else if (row.enabled) {
          title.appendChild(el('span', 'ocean-agent-badge ok', 'Aktif'));
        } else {
          title.appendChild(el('span', 'ocean-agent-badge off', 'Nonaktif'));
        }
        if ((row.scopes || []).indexOf('admin') !== -1) {
          title.appendChild(el('span', 'ocean-agent-badge warn', 'Full Admin'));
        }
        top.appendChild(title);
        card.appendChild(top);

        var pills = el('div', 'ocean-agent-pills');
        (row.scopes || []).forEach(function (sc) {
          var cls = sc === 'admin' ? 'warn' : (sc === 'waf' ? 'teal' : '');
          pills.appendChild(el('span', 'ocean-agent-badge' + (cls ? ' ' + cls : ''), SCOPE_LABELS[sc] || sc));
        });
        card.appendChild(pills);

        if (row.note) {
          card.appendChild(el('div', 'ocean-agent-meta', 'Catatan: ' + row.note));
        }
        var ipText = (row.ip_allowlist && row.ip_allowlist.length) ? row.ip_allowlist.join(', ') : 'Semua IP';
        var expText = row.expires ? when(row.expires) : 'Selamanya';
        card.appendChild(el('div', 'ocean-agent-meta', 'Dibuat: ' + when(row.created) + ' · Terakhir dipakai: ' + when(row.last_used) + ' · Berlaku: ' + expText));
        card.appendChild(el('div', 'ocean-agent-meta', 'IP Allowlist: ' + ipText));

        var actions = el('div', 'ocean-agent-row');
        var editBtn = el('button', 'ocean-agent-btn ocean-agent-ghost', 'Edit');
        editBtn.type = 'button';
        editBtn.onclick = function () {
          state.editingId = row.id;
          state.showForm = true;
          drawBody();
        };
        var regenBtn = el('button', 'ocean-agent-btn ocean-agent-ghost', 'Putar Ulang');
        regenBtn.type = 'button';
        regenBtn.onclick = function () {
          if (!window.confirm('Putar ulang kunci "' + (row.name || row.prefix) + '"? Kunci lama langsung tidak berlaku.')) return;
          post('agent_key_regenerate', { id: row.id }).then(function (res) {
            if (!res.ok) { showError(res.error); return; }
            state.freshKey = res.data;
            if (res.data && res.data.prompt) state.prompt = res.data.prompt;
            load();
          }).catch(fail);
        };
        var toggleBtn = el('button', 'ocean-agent-btn ocean-agent-ghost', row.enabled ? 'Nonaktifkan' : 'Aktifkan');
        toggleBtn.type = 'button';
        toggleBtn.onclick = function () {
          post('agent_key_set', { id: row.id, enabled: row.enabled ? 0 : 1 }).then(function (res) {
            if (!res.ok) { showError(res.error); return; }
            load();
          }).catch(fail);
        };
        var logBtn = el('button', 'ocean-agent-btn ocean-agent-ghost', 'Log');
        logBtn.type = 'button';
        logBtn.onclick = function () {
          state.logFilterKey = row.id;
          state.tab = 'logs';
          drawTabs();
          loadLogs();
        };
        var revokeBtn = el('button', 'ocean-agent-btn ocean-agent-danger', 'Cabut');
        revokeBtn.type = 'button';
        revokeBtn.onclick = function () {
          if (!window.confirm('Cabut permanen kunci "' + (row.name || row.prefix) + '"? Alat yang memakainya langsung kehilangan akses.')) return;
          post('agent_key_revoke', { id: row.id }).then(function (res) {
            if (!res.ok) { showError(res.error); return; }
            load();
          }).catch(fail);
        };
        actions.appendChild(editBtn);
        actions.appendChild(regenBtn);
        actions.appendChild(toggleBtn);
        actions.appendChild(logBtn);
        actions.appendChild(revokeBtn);
        card.appendChild(actions);
        host.appendChild(card);
      });
    }

    function drawGuideTab() {
      var promptCard = el('div', 'ocean-agent-snippet');
      var pHead = el('div', 'ocean-agent-snippet-head');
      pHead.appendChild(el('b', '', 'Instruksi Sistem untuk AI Agent (sudah termasuk WAF & Full Admin)'));
      var cpBtn = el('button', 'ocean-agent-btn ocean-agent-primary', 'Salin Instruksi');
      cpBtn.type = 'button';
      var promptArea = el('textarea', 'ocean-agent-secret');
      promptArea.readOnly = true;
      promptArea.rows = 12;
      promptArea.value = state.prompt || fallbackPrompt(state.apiUrl);
      cpBtn.onclick = function () {
        copyText(promptArea.value).then(function () { flashButton(cpBtn, 'Tersalin', 'Salin Instruksi'); });
      };
      pHead.appendChild(cpBtn);
      promptCard.appendChild(pHead);
      promptCard.appendChild(promptArea);
      content.appendChild(promptCard);

      buildSnippets(state.apiUrl, state.freshKey ? state.freshKey.key : '').forEach(function (item) {
        var card = el('div', 'ocean-agent-snippet');
        var sHead = el('div', 'ocean-agent-snippet-head');
        sHead.appendChild(el('b', '', item[0]));
        var btn = el('button', 'ocean-agent-btn ocean-agent-ghost', 'Salin');
        btn.type = 'button';
        btn.onclick = function () {
          copyText(item[1]).then(function () { flashButton(btn, 'Tersalin', 'Salin'); });
        };
        sHead.appendChild(btn);
        card.appendChild(sHead);
        card.appendChild(el('pre', 'ocean-agent-code', item[1]));
        content.appendChild(card);
      });
    }

    function drawLogsTab() {
      var toolbar = el('div', 'ocean-agent-toolbar');
      var left = el('div', 'ocean-agent-toolbar-group');

      var keySel = el('select', 'ocean-agent-select');
      var allOpt = document.createElement('option');
      allOpt.value = '';
      allOpt.textContent = 'Semua Kunci';
      keySel.appendChild(allOpt);
      state.keys.forEach(function (k) {
        var o = document.createElement('option');
        o.value = k.id;
        o.textContent = (k.name || k.prefix) + ' (' + k.id + ')';
        if (state.logFilterKey === k.id) o.selected = true;
        keySel.appendChild(o);
      });
      keySel.onchange = function () { state.logFilterKey = keySel.value; loadLogs(); };

      var statusSel = el('select', 'ocean-agent-select');
      [['', 'Semua Status'], ['ok', 'Sukses'], ['fail', 'Gagal']].forEach(function (pair) {
        var o = document.createElement('option');
        o.value = pair[0];
        o.textContent = pair[1];
        if (state.logFilterStatus === pair[0]) o.selected = true;
        statusSel.appendChild(o);
      });
      statusSel.onchange = function () { state.logFilterStatus = statusSel.value; loadLogs(); };

      var actInput = el('input', 'ocean-agent-input');
      actInput.type = 'text';
      actInput.placeholder = 'Filter action (mis. waf., panel.)';
      actInput.value = state.logFilterAction;

      var go = el('button', 'ocean-agent-btn ocean-agent-ghost', 'Muat Log');
      go.type = 'button';
      go.onclick = function () { state.logFilterAction = actInput.value; loadLogs(); };

      left.appendChild(keySel);
      left.appendChild(statusSel);
      left.appendChild(actInput);
      left.appendChild(go);
      toolbar.appendChild(left);
      content.appendChild(toolbar);

      if (!state.logs.length) {
        content.appendChild(el('div', 'ocean-agent-empty', 'Belum ada aktivitas Audit Log API untuk filter ini.'));
        return;
      }

      var wrap = el('div', 'ocean-agent-table-wrap');
      var table = el('table', 'ocean-agent-table');
      var thead = document.createElement('thead');
      var hr = document.createElement('tr');
      ['Waktu', 'Kunci', 'Aksi', 'Target', 'IP', 'Status'].forEach(function (col) {
        hr.appendChild(el('th', '', col));
      });
      thead.appendChild(hr);
      table.appendChild(thead);

      var tbody = document.createElement('tbody');
      var nameById = {};
      state.keys.forEach(function (k) { nameById[k.id] = k.name || k.prefix; });
      state.logs.forEach(function (row) {
        var tr = document.createElement('tr');
        tr.appendChild(el('td', '', when(row.time)));
        tr.appendChild(el('td', 'ocean-agent-mono', row.key ? (nameById[row.key] ? nameById[row.key] + ' (' + row.key + ')' : row.key) : '-'));
        tr.appendChild(el('td', 'ocean-agent-mono', row.action || '-'));
        tr.appendChild(el('td', 'ocean-agent-mono', row.target || '-'));
        tr.appendChild(el('td', 'ocean-agent-mono', row.ip || '-'));
        var stTd = document.createElement('td');
        stTd.appendChild(el('span', 'ocean-agent-badge ' + (row.ok ? 'ok' : 'bad'), row.ok ? 'OK' : 'Gagal'));
        tr.appendChild(stTd);
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      wrap.appendChild(table);
      content.appendChild(wrap);
    }

    function drawActionsTab() {
      ACTION_GROUPS.forEach(function (grp) {
        var card = el('div', 'ocean-agent-group');
        card.appendChild(el('h4', '', grp[0]));
        card.appendChild(el('div', 'ocean-agent-group-sub', grp[1]));
        var pills = el('div', 'ocean-agent-pills');
        grp[2].forEach(function (act) {
          pills.appendChild(el('span', 'ocean-agent-badge ocean-agent-mono', act));
        });
        card.appendChild(pills);
        content.appendChild(card);
      });
      var mods = (state.help && state.help.panel_modules) || [];
      if (mods.length) {
        var modCard = el('div', 'ocean-agent-group');
        modCard.appendChild(el('h4', '', 'Modul panel.call yang Didukung (' + mods.length + ')'));
        modCard.appendChild(el('div', 'ocean-agent-group-sub', 'Dapat dipanggil dengan scope Full Admin. Manajemen API token (agent_key_* / set_token) tetap diblokir lewat API demi keamanan.'));
        var mp = el('div', 'ocean-agent-pills');
        mods.forEach(function (m) {
          mp.appendChild(el('span', 'ocean-agent-badge teal ocean-agent-mono', m));
        });
        modCard.appendChild(mp);
        content.appendChild(modCard);
      }
    }

    function drawBody() {
      clear(content);
      if (state.tab === 'tokens') drawTokensTab();
      else if (state.tab === 'guide') drawGuideTab();
      else if (state.tab === 'logs') drawLogsTab();
      else drawActionsTab();
    }

    function fail(err) {
      showError(err && err.message ? err.message : 'Tidak bisa menghubungi panel');
    }

    function load() {
      showError('');
      return post('agent_key_list').then(function (result) {
        if (!result.ok) {
          showError(result.error);
          return;
        }
        var payload = result.data || {};
        state.keys = payload.keys || [];
        state.apiUrl = payload.api || (location.origin + '/agent');
        state.waf = payload.waf || {};
        state.legacy = payload.legacy_api || {};
        state.help = payload.help || null;
        if (payload.prompt && !state.freshKey) state.prompt = payload.prompt;
        drawStats();
        drawTabs();
        drawBody();
      }).catch(fail);
    }

    function loadLogs() {
      showError('');
      return post('agent_key_logs', {
        key_id: state.logFilterKey,
        filter_action: state.logFilterAction,
        status: state.logFilterStatus,
        limit: 120
      }).then(function (result) {
        if (!result.ok) { showError(result.error); return; }
        state.logs = (result.data && result.data.logs) || [];
        state.logsLoaded = true;
        drawBody();
      }).catch(fail);
    }

    newBtn.onclick = function () {
      state.tab = 'tokens';
      state.editingId = null;
      state.showForm = true;
      drawTabs();
      drawBody();
    };
    refreshBtn.onclick = function () {
      if (state.tab === 'logs') loadLogs();
      else load();
    };
    testBtn.onclick = function () {
      testBtn.disabled = true;
      showError('');
      post('agent_key_test').then(function (res) {
        testBtn.disabled = false;
        if (!res.ok) { showError(res.error); return; }
        state.testResult = res.data;
        state.tab = 'tokens';
        drawTabs();
        drawBody();
      }).catch(function (err) {
        testBtn.disabled = false;
        fail(err);
      });
    };

    drawStats();
    drawTabs();
    drawBody();
    load();
  }

  var SERVICE_LABELS = {
    service: 1, layanan: 1, dienst: 1, 'dịch vụ': 1, 'сервіси': 1,
    '服务': 1, '服務': 1, 'الخدمة': 1, 'ບໍລິການ': 1
  };

  function labelOf(node) {
    return (node.textContent || '').replace(/\s+/g, ' ').trim().toLowerCase();
  }

  function onSettings() {
    return /^\/setting(\/|$)/.test(stripApsess(location.pathname));
  }

  function directItems(list) {
    var found = [];
    var child = list.firstElementChild;
    while (child) {
      if (child.classList && child.classList.contains('menu-item')) found.push(child);
      child = child.nextElementSibling;
    }
    return found;
  }

  function copyScope(from, to) {
    for (var i = 0; i < from.attributes.length; i++) {
      var attr = from.attributes[i];
      if (attr.name.indexOf('data-v-') === 0) to.setAttribute(attr.name, attr.value);
    }
  }

  function reveal(list, item) {
    var edge = item.offsetLeft + item.offsetWidth + 16;
    if (edge > list.scrollLeft + list.clientWidth) list.scrollLeft = edge - list.clientWidth;
    else if (item.offsetLeft < list.scrollLeft) list.scrollLeft = Math.max(0, item.offsetLeft - 12);
  }

  function showFallback(list, tab) {
    var page = list.closest('.p-16px');
    if (!page) return;
    var card = list.closest('.mb-12px') || list.parentElement;
    var children = page.children;
    for (var i = 0; i < children.length; i++) {
      var child = children[i];
      if (child === card || child.id === 'ocean-api-token-host') continue;
      if (!child.hasAttribute('data-ocean-token-hidden')) {
        child.setAttribute('data-ocean-token-hidden', child.style.display || '');
      }
      child.style.display = 'none';
    }
    var host = document.getElementById('ocean-api-token-host');
    if (!host) {
      host = document.createElement('div');
      host.id = 'ocean-api-token-host';
      page.appendChild(host);
      render(host, true);
    }
    host.style.display = '';
    var items = directItems(list);
    for (var j = 0; j < items.length; j++) items[j].classList.remove('active');
    tab.classList.add('active');
  }

  function hideFallback(list) {
    var page = list && list.closest ? list.closest('.p-16px') : document.querySelector('.p-16px');
    if (!page) return;
    var hidden = page.querySelectorAll('[data-ocean-token-hidden]');
    for (var i = 0; i < hidden.length; i++) {
      hidden[i].style.display = hidden[i].getAttribute('data-ocean-token-hidden');
      hidden[i].removeAttribute('data-ocean-token-hidden');
    }
    var host = document.getElementById('ocean-api-token-host');
    if (host) host.style.display = 'none';
  }

  function makeTab(list, service) {
    var tab = document.createElement('div');
    tab.className = (service.className || 'menu-item').replace(/\bactive\b/g, '').replace(/\s+/g, ' ').trim();
    tab.setAttribute('data-ocean-api-tab', '1');
    copyScope(service, tab);
    tab.textContent = 'API Token';
    tab.addEventListener('click', function (event) {
      event.preventDefault();
      event.stopPropagation();
      showFallback(list, tab);
    });
    return tab;
  }

  function bindList(list) {
    if (list.dataset.oceanTokenBound) return;
    list.dataset.oceanTokenBound = '1';
    list.addEventListener('click', function (event) {
      var item = event.target.closest ? event.target.closest('.menu-item') : null;
      if (!item || item.getAttribute('data-ocean-api-tab') === '1') return;
      hideFallback(list);
    });
  }

  function pinTokenTab() {
    if (!onSettings()) {
      hideFallback(null);
      return;
    }
    var lists = document.querySelectorAll('.menu-list');
    for (var i = 0; i < lists.length; i++) {
      var list = lists[i];
      bindList(list);
      var items = directItems(list);
      var service = null;
      var tokenTab = null;
      for (var j = 0; j < items.length; j++) {
        var name = labelOf(items[j]);
        if (!service && SERVICE_LABELS[name]) service = items[j];
        if (!tokenTab && (name === 'api token' || name === 'agent api' || items[j].getAttribute('data-ocean-api-tab') === '1')) {
          tokenTab = items[j];
        }
      }
      if (tokenTab && tokenTab.getAttribute('data-ocean-api-tab') !== '1') {
        var extra = list.querySelector('[data-ocean-api-tab]');
        if (extra) extra.remove();
        reveal(list, tokenTab);
        continue;
      }
      if (!service) continue;
      if (!tokenTab) tokenTab = makeTab(list, service);
      if (service.nextElementSibling !== tokenTab) list.insertBefore(tokenTab, service.nextSibling);
      reveal(list, tokenTab);
    }
  }

  function watchTokenTab() {
    var queued = false;
    function schedule() {
      if (queued) return;
      queued = true;
      window.requestAnimationFrame(function () {
        queued = false;
        pinTokenTab();
      });
    }
    if (!window.__oceanTokenWatch) {
      window.__oceanTokenWatch = true;
      var push = history.pushState;
      var replace = history.replaceState;
      history.pushState = function () {
        var result = push.apply(this, arguments);
        schedule();
        return result;
      };
      history.replaceState = function () {
        var result = replace.apply(this, arguments);
        schedule();
        return result;
      };
      window.addEventListener('popstate', schedule);
    }
    if (document.body) {
      new MutationObserver(function () {
        if (onSettings()) schedule();
      }).observe(document.body, { childList: true, subtree: true });
    }
    schedule();
  }

  window.OceanAgentSettings = { render: function (container) { render(container, true); } };
  ensureStyle();
  var root = document.getElementById('ocean-agent-root');
  if (root) render(root, true);
  else watchTokenTab();
})();
