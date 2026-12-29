(function () {
  var ROOT_ID = 'ocean-waf-root';
  var STYLE_ID = 'ocean-waf-style';
  var SVG_NS = 'http://www.w3.org/2000/svg';
  var REFRESH_INTERVAL = 60;
  var CHART_COLORS = ['#20a53a', '#3b82f6', '#f59e0b', '#ef5350', '#8b5cf6', '#14b8a6', '#64748b'];

  var TABS = [
    { id: 'overview', label: 'Ringkasan', icon: 'dashboard' },
    { id: 'site', label: 'Situs Web', icon: 'globe' },
    { id: 'block', label: 'Blokade', icon: 'shield-alert' },
    { id: 'rules', label: 'Daftar Hitam/Putih', icon: 'list' },
    { id: 'custom', label: 'Aturan Khusus', icon: 'sliders' },
    { id: 'setting', label: 'Global', icon: 'settings' }
  ];

  var RULE_CATS = [
    {
      key: 'blocked_ips',
      label: 'Blacklist IP',
      kind: 'deny',
      placeholder: 'Contoh: 203.0.113.8 atau 203.0.113.0/24',
      hint: 'IP atau CIDR di blacklist akan ditolak. Whitelist IP dievaluasi terlebih dahulu sehingga dapat mengecualikan IP tertentu.',
      examples: ['Single IP: 192.168.10.6', 'Subnet CIDR: 192.168.1.0/24', 'Subnet /16: 172.16.0.0/16']
    },
    {
      key: 'allowed_ips',
      label: 'Whitelist IP',
      kind: 'allow',
      placeholder: 'Contoh: 127.0.0.1 atau 10.0.0.0/8',
      hint: 'IP atau CIDR yang selalu diizinkan sebelum aturan deny dijalankan (tanpa menambahkan deny all).',
      examples: ['IP Kantor: 203.0.113.10', 'Jaringan internal: 10.0.0.0/8']
    },
    {
      key: 'blocked_agents',
      label: 'Blacklist UA',
      kind: 'deny',
      placeholder: 'Contoh: sqlmap, nikto, nmap',
      hint: 'Potongan User-Agent (case-insensitive) yang akan diblokir kecuali cocok dengan Whitelist UA atau Whitelist URL.',
      examples: ['Scanner: sqlmap, nikto, nuclei', 'Crawler agresif: masscan, dirbuster'],
      presetKey: 'agents'
    },
    {
      key: 'allowed_agents',
      label: 'Whitelist UA',
      kind: 'allow',
      placeholder: 'Contoh: Googlebot, Bingbot, UptimeRobot',
      hint: 'User-Agent tepercaya yang dibebaskan dari filter Blacklist UA dan kata kunci query string.',
      examples: ['Mesin pencari: Googlebot, Bingbot', 'Monitoring: UptimeRobot']
    },
    {
      key: 'blocked_paths',
      label: 'Blacklist URL',
      kind: 'deny',
      placeholder: 'Contoh: /.env, /.git, /wp-config.php',
      hint: 'Path diawali "/" dan tidak boleh hanya "/". Diterapkan dengan directive Nginx location ^~ atau pengecekan $uri bila bertumpuk dengan Whitelist URL.',
      examples: ['File rahasia: /.env, /.git, /wp-config.php', 'Endpoint rawan: /xmlrpc.php, /phpmyadmin'],
      presetKey: 'paths'
    },
    {
      key: 'allowed_paths',
      label: 'Whitelist URL',
      kind: 'allow',
      placeholder: 'Contoh: /api/health, /webhook/stripe',
      hint: 'Path yang dibebaskan dari Blacklist UA, filter Query String, dan Blacklist URL yang bertumpuk.',
      examples: ['Health check: /api/health', 'Webhook: /webhook/payment']
    }
  ];

  var ICON_PATHS = {
    'shield': 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z',
    'shield-check': 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z M9 12l2 2 4-4',
    'shield-alert': 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z M12 8v4 M12 16h.01',
    'dashboard': 'M3 3h7v9H3z M14 3h7v5h-7z M14 12h7v9h-7z M3 16h7v5H3z',
    'globe': 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z M2 12h20 M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z',
    'list': 'M8 6h13 M8 12h13 M8 18h13 M3 6h.01 M3 12h.01 M3 18h.01',
    'sliders': 'M4 21v-7 M4 10V3 M12 21v-9 M12 8V3 M20 21v-5 M20 12V3 M1 14h6 M9 8h6 M17 16h6',
    'settings': 'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.604.852.997 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z',
    'refresh': 'M23 4v6h-6 M1 20v-6h6 M3.51 9a9 9 0 0 1 14.85-3.36L23 10 M1 14l4.64 4.36A9 9 0 0 0 20.49 15',
    'search': 'M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16z M21 21l-4.35-4.35',
    'plus': 'M12 5v14 M5 12h14',
    'trash': 'M3 6h18 M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6 M10 11v6 M14 11v6 M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2',
    'copy': 'M9 9h11v11H9z M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1',
    'download': 'M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4 M7 10l5 5 5-5 M12 15V3',
    'upload': 'M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4 M17 8l-5-5-5 5 M12 3v12',
    'check': 'M20 6L9 17l-5-5',
    'alert': 'M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z M12 9v4 M12 17h.01',
    'home': 'M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z M9 22V12h6v10',
    'link': 'M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71 M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71'
  };

  var state = {
    activeTab: 'overview',
    ruleCat: 'blocked_ips',
    ruleSearch: '',
    siteSearch: '',
    showBulk: false,
    loading: false,
    saving: false,
    dirty: false,
    config: null,
    draft: null,
    logs: null,
    logFilter: { site: '', status: '', keyword: '', limit: 100 },
    previewText: '',
    toast: null,
    toastTimer: null,
    autoRefresh: true,
    countdown: REFRESH_INTERVAL,
    countdownTimer: null,
    siderObserver: null,
    confirmReset: false
  };

  var NATIVE_PUSH_STATE = history.pushState ? history.pushState.bind(history) : null;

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

  function onWaf() {
    return /^\/waf(\/|$)/.test(stripApsess(location.pathname));
  }

  function tabFromPath() {
    var match = stripApsess(location.pathname).match(/^\/waf\/([a-z-]+)/);
    var raw = match ? match[1] : 'overview';
    for (var i = 0; i < TABS.length; i++) {
      if (TABS[i].id === raw) return raw;
    }
    return 'overview';
  }

  function setTabUrl(tab) {
    var target = withApsess('/waf/' + tab);
    if (location.pathname !== target && NATIVE_PUSH_STATE) {
      NATIVE_PUSH_STATE({ oceanWafTab: tab }, '', target);
    }
  }

  function unwrapMsg(res, fallback) {
    if (!res || typeof res !== 'object') return fallback;
    if (res.msg) return res.msg;
    if (res.message && typeof res.message === 'object') {
      return res.message.msg || res.message.result || fallback;
    }
    if (typeof res.message === 'string') return res.message;
    return fallback;
  }

  function post(action, payload) {
    var body = Object.assign({}, payload || {}, { action: action });
    var url = withApsess('/v2/ocean_waf') + '?action=' + encodeURIComponent(action);
    return fetch(url, {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        'Accept': 'application/json',
        'x-http-token': token()
      },
      body: JSON.stringify(body)
    }).then(function (res) {
      return res.text().then(function (text) {
        try {
          return JSON.parse(text);
        } catch (err) {
          throw new Error('Panel menolak permintaan (HTTP ' + res.status + '). Muat ulang halaman setelah login.');
        }
      });
    });
  }

  function cloneRules(src) {
    src = src || {};
    function arr(key) {
      return Array.isArray(src[key]) ? src[key].slice() : [];
    }
    return {
      enabled: !!src.enabled,
      blocked_ips: arr('blocked_ips'),
      allowed_ips: arr('allowed_ips'),
      blocked_paths: arr('blocked_paths'),
      allowed_paths: arr('allowed_paths'),
      blocked_agents: arr('blocked_agents'),
      allowed_agents: arr('allowed_agents'),
      block_extensions: arr('block_extensions'),
      block_methods: arr('block_methods'),
      blocked_query_keywords: arr('blocked_query_keywords'),
      response_code: [403, 404, 444].indexOf(Number(src.response_code)) !== -1 ? Number(src.response_code) : 403,
      security_headers: !!src.security_headers,
      all_sites: src.all_sites !== false,
      sites: arr('sites')
    };
  }

  function countActiveRules(rules) {
    if (!rules) return 0;
    return (
      rules.blocked_ips.length +
      rules.allowed_ips.length +
      rules.blocked_paths.length +
      rules.allowed_paths.length +
      rules.blocked_agents.length +
      rules.allowed_agents.length +
      rules.block_extensions.length +
      rules.block_methods.length +
      rules.blocked_query_keywords.length +
      (rules.security_headers ? 1 : 0)
    );
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text != null) node.textContent = text;
    return node;
  }

  function svgEl(tag, attrs) {
    var node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        node.setAttribute(k, String(attrs[k]));
      });
    }
    return node;
  }

  function icon(name, size) {
    var s = size || 16;
    var svg = svgEl('svg', {
      width: s,
      height: s,
      viewBox: '0 0 24 24',
      fill: 'none',
      stroke: 'currentColor',
      'stroke-width': 1.9,
      'stroke-linecap': 'round',
      'stroke-linejoin': 'round',
      'aria-hidden': 'true'
    });
    var d = ICON_PATHS[name] || ICON_PATHS.shield;
    d.split(' M').forEach(function (part, idx) {
      var seg = idx === 0 ? part : 'M' + part;
      svg.appendChild(svgEl('path', { d: seg }));
    });
    return svg;
  }

  function notify(kind, text) {
    state.toast = { kind: kind, text: text };
    if (state.toastTimer) window.clearTimeout(state.toastTimer);
    renderToast();
    state.toastTimer = window.setTimeout(function () {
      state.toast = null;
      renderToast();
    }, kind === 'err' ? 6500 : 3800);
  }

  function ensureStyle() {
    if (document.getElementById(STYLE_ID)) return;
    var style = document.createElement('style');
    style.id = STYLE_ID;
    style.textContent = [
      ':root{--ow-primary:var(--color-primary,#20a53a);--ow-primary-soft:rgba(32,165,58,.1);',
      '--ow-danger:var(--color-error,#ef5350);--ow-danger-soft:rgba(239,83,80,.1);',
      '--ow-warn:var(--color-warning,#f59e0b);--ow-warn-soft:rgba(245,158,11,.12);',
      '--ow-info:#3b82f6;--ow-info-soft:rgba(59,130,246,.1);',
      '--ow-bg:var(--color-bg-1,#f5f7f6);--ow-card:var(--color-bg-2,#ffffff);',
      '--ow-border:var(--color-border,#e5e8e6);--ow-th:var(--color-table-th,#f7f9f8);',
      '--ow-hover:var(--color-table-td-hover,#f4f8f5);',
      '--ow-text:var(--color-text-5,#1f2937);--ow-text-2:var(--color-text-4,#4b5563);',
      '--ow-muted:var(--color-text-3,#7b8794);--ow-shadow:0 2px 8px rgba(20,29,39,.035)}',
      'html[theme-mode=dark]{--ow-bg:#14171c;--ow-card:#1b1f26;--ow-border:#2c323d;',
      '--ow-th:#21262e;--ow-hover:#232a34;--ow-text:#eceff4;--ow-text-2:#c7d0db;',
      '--ow-muted:#8c96a5;--ow-shadow:0 2px 10px rgba(0,0,0,.22)}',
      '.ow-page{position:fixed;z-index:3500;top:0;right:0;bottom:0;left:200px;overflow:auto;',
      'background:var(--ow-bg);color:var(--ow-text);',
      'font:13px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}',
      '.ow-shell{max-width:1520px;margin:0 auto;padding:16px 18px 86px}',
      /* Toolbar */
      '.ow-toolbar{display:flex;align-items:center;justify-content:space-between;gap:14px;flex-wrap:wrap;',
      'min-height:58px;padding:10px 16px;background:var(--ow-card);border:1px solid var(--ow-border);',
      'border-radius:10px;box-shadow:var(--ow-shadow);margin-bottom:12px}',
      '.ow-brand{display:flex;align-items:center;gap:10px;min-width:0;flex-wrap:wrap}',
      '.ow-brand-ico{width:34px;height:34px;border-radius:8px;display:grid;place-items:center;',
      'background:var(--ow-primary-soft);color:var(--ow-primary);flex:none}',
      '.ow-brand-ico.off{background:var(--ow-danger-soft);color:var(--ow-danger)}',
      '.ow-title{font-size:17px;font-weight:700;color:var(--ow-text);margin:0;letter-spacing:-.2px}',
      '.ow-pill{display:inline-flex;align-items:center;gap:6px;height:24px;padding:0 9px;border-radius:999px;',
      'font-size:11.5px;font-weight:600;white-space:nowrap}',
      '.ow-pill.ok{background:var(--ow-primary-soft);color:var(--ow-primary)}',
      '.ow-pill.off{background:var(--ow-danger-soft);color:var(--ow-danger)}',
      '.ow-pill.warn{background:var(--ow-warn-soft);color:#b45309}',
      'html[theme-mode=dark] .ow-pill.warn{color:#fbbf24}',
      '.ow-pill.info{background:var(--ow-info-soft);color:var(--ow-info)}',
      '.ow-pill.muted{background:var(--ow-th);color:var(--ow-muted);border:1px solid var(--ow-border)}',
      '.ow-dot{width:6px;height:6px;border-radius:50%;background:currentColor;flex:none}',
      '.ow-actions{display:flex;align-items:center;gap:10px;flex-wrap:wrap}',
      '.ow-master-wrap{display:flex;align-items:center;gap:8px;font-size:12.5px;font-weight:600;color:var(--ow-text-2)}',
      /* Switch */
      '.ow-switch{position:relative;display:inline-flex;align-items:center;width:40px;height:22px;',
      'border:0;border-radius:999px;background:#cbd5e1;padding:0;cursor:pointer;transition:background .18s;flex:none}',
      'html[theme-mode=dark] .ow-switch{background:#3a4250}',
      '.ow-switch.on{background:var(--ow-primary)}',
      '.ow-switch:disabled{opacity:.55;cursor:not-allowed}',
      '.ow-switch-knob{position:absolute;left:3px;width:16px;height:16px;border-radius:50%;',
      'background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.22);transition:transform .18s}',
      '.ow-switch.on .ow-switch-knob{transform:translateX(18px)}',
      '.ow-switch.sm{width:34px;height:19px}',
      '.ow-switch.sm .ow-switch-knob{width:13px;height:13px}',
      '.ow-switch.sm.on .ow-switch-knob{transform:translateX(15px)}',
      /* Tabs */
      '.ow-tabs{display:flex;align-items:center;gap:4px;padding:0 10px;background:var(--ow-card);',
      'border:1px solid var(--ow-border);border-radius:10px;margin-bottom:14px;overflow-x:auto;',
      'box-shadow:var(--ow-shadow)}',
      '.ow-tab{position:relative;display:inline-flex;align-items:center;gap:7px;height:44px;padding:0 14px;',
      'border:0;background:transparent;color:var(--ow-text-2);font:500 13px/1 inherit;cursor:pointer;',
      'white-space:nowrap;transition:color .15s}',
      '.ow-tab:hover{color:var(--ow-primary)}',
      '.ow-tab.active{color:var(--ow-primary);font-weight:600}',
      '.ow-tab.active:after{content:"";position:absolute;left:10px;right:10px;bottom:0;height:2.5px;',
      'background:var(--ow-primary);border-radius:2px 2px 0 0}',
      '.ow-tab-badge{display:inline-flex;align-items:center;justify-content:center;min-width:18px;height:17px;',
      'padding:0 5px;border-radius:999px;background:var(--ow-th);color:var(--ow-muted);font-size:11px;font-weight:600}',
      '.ow-tab.active .ow-tab-badge{background:var(--ow-primary-soft);color:var(--ow-primary)}',
      /* Buttons */
      '.ow-btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;height:32px;padding:0 12px;',
      'border-radius:6px;border:1px solid var(--ow-border);background:var(--ow-card);color:var(--ow-text-2);',
      'font:500 12.5px/1 inherit;cursor:pointer;text-decoration:none;white-space:nowrap;transition:all .15s}',
      '.ow-btn:hover{border-color:var(--ow-primary);color:var(--ow-primary)}',
      '.ow-btn:disabled{opacity:.55;cursor:not-allowed}',
      '.ow-btn.primary{background:var(--ow-primary);border-color:var(--ow-primary);color:#fff}',
      '.ow-btn.primary:hover{filter:brightness(1.06);color:#fff}',
      '.ow-btn.danger{background:var(--ow-danger-soft);border-color:rgba(239,83,80,.35);color:var(--ow-danger)}',
      '.ow-btn.danger:hover{background:var(--ow-danger);color:#fff;border-color:var(--ow-danger)}',
      '.ow-btn.sm{height:26px;padding:0 9px;font-size:12px}',
      '.ow-btn.link{border:0;background:transparent;color:var(--ow-primary);height:auto;padding:2px 4px}',
      '.ow-btn.link:hover{text-decoration:underline}',
      /* Alerts */
      '.ow-alert{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;',
      'padding:11px 14px;border-radius:9px;border:1px solid var(--ow-border);margin-bottom:14px;font-size:12.5px}',
      '.ow-alert-left{display:flex;align-items:center;gap:9px;min-width:0}',
      '.ow-alert.danger{background:var(--ow-danger-soft);border-color:rgba(239,83,80,.32);color:var(--ow-danger)}',
      '.ow-alert.info{background:var(--ow-primary-soft);border-color:rgba(32,165,58,.24);color:var(--ow-text-2)}',
      '.ow-alert.warn{background:var(--ow-warn-soft);border-color:rgba(245,158,11,.35);color:#92400e}',
      'html[theme-mode=dark] .ow-alert.warn{color:#fcd34d}',
      /* Cards */
      '.ow-card{background:var(--ow-card);border:1px solid var(--ow-border);border-radius:9px;',
      'box-shadow:var(--ow-shadow);overflow:hidden;min-width:0}',
      '.ow-card-head{display:flex;align-items:center;justify-content:space-between;gap:10px;',
      'min-height:44px;padding:0 16px;border-bottom:1px solid var(--ow-border)}',
      '.ow-card-title{display:flex;align-items:center;gap:8px;font-size:14px;font-weight:600;color:var(--ow-text);margin:0}',
      '.ow-card-title:before{content:"";width:3px;height:14px;border-radius:2px;background:var(--ow-primary);flex:none}',
      '.ow-card-meta{font-size:11.5px;color:var(--ow-muted);white-space:nowrap}',
      '.ow-card-body{padding:14px 16px}',
      '.ow-card-body.flush{padding:0}',
      /* Grids */
      '.ow-kpi-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:14px}',
      '.ow-kpi{background:var(--ow-card);border:1px solid var(--ow-border);border-radius:9px;',
      'padding:14px 16px;box-shadow:var(--ow-shadow);min-width:0}',
      '.ow-kpi.danger{background:linear-gradient(135deg,var(--ow-card) 45%,var(--ow-danger-soft))}',
      '.ow-kpi.ok{background:linear-gradient(135deg,var(--ow-card) 45%,var(--ow-primary-soft))}',
      '.ow-kpi-label{font-size:12px;color:var(--ow-text-2);font-weight:500}',
      '.ow-kpi-val{font-size:28px;font-weight:700;letter-spacing:-.6px;line-height:1.25;margin-top:4px;',
      'font-variant-numeric:tabular-nums;color:var(--ow-text)}',
      '.ow-kpi.danger .ow-kpi-val{color:var(--ow-danger)}',
      '.ow-kpi.ok .ow-kpi-val{color:var(--ow-primary)}',
      '.ow-kpi-sub{font-size:11.5px;color:var(--ow-muted);margin-top:5px}',
      '.ow-grid-2{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.15fr);gap:14px;margin-bottom:14px}',
      '.ow-grid-3{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;margin-bottom:14px}',
      '.ow-grid-eq{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px;margin-bottom:14px}',
      /* Donut chart */
      '.ow-donut-wrap{display:grid;grid-template-columns:200px minmax(0,1fr);align-items:center;gap:18px;padding:10px 4px}',
      '.ow-donut-box{position:relative;width:196px;height:196px;margin:0 auto}',
      '.ow-donut-core{position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);text-align:center;',
      'width:124px;pointer-events:none}',
      '.ow-donut-core-lbl{font-size:11px;color:var(--ow-muted)}',
      '.ow-donut-core-num{font-size:28px;font-weight:700;line-height:1.15;font-variant-numeric:tabular-nums;margin:2px 0}',
      '.ow-donut-core-st{display:inline-flex;align-items:center;gap:5px;font-size:10.5px;color:var(--ow-muted)}',
      '.ow-legend{display:flex;flex-direction:column;gap:4px;min-width:0;max-height:208px;overflow:auto}',
      '.ow-legend-row{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:6px 8px;',
      'border-radius:6px;transition:background .15s}',
      '.ow-legend-row:hover{background:var(--ow-hover)}',
      '.ow-legend-left{display:flex;align-items:center;gap:8px;min-width:0}',
      '.ow-legend-dot{width:9px;height:9px;border-radius:50%;flex:none}',
      '.ow-legend-name{font-size:12.5px;color:var(--ow-text);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}',
      '.ow-legend-val{font-size:12.5px;font-weight:600;font-variant-numeric:tabular-nums;white-space:nowrap}',
      '.ow-legend-pct{color:var(--ow-muted);font-weight:400;margin-left:6px;font-size:11px}',
      /* Hourly chart */
      '.ow-bar-chart{width:100%;height:206px;display:block}',
      /* Top rankings */
      '.ow-rank-list{list-style:none;margin:0;padding:4px 12px 10px}',
      '.ow-rank-row{position:relative;display:grid;grid-template-columns:22px minmax(0,1fr) auto;',
      'align-items:center;gap:8px;min-height:34px;padding:4px 6px;border-bottom:1px solid var(--ow-border);overflow:hidden}',
      '.ow-rank-row:last-child{border-bottom:0}',
      '.ow-rank-bar{position:absolute;top:4px;bottom:4px;left:0;border-radius:3px;',
      'background:linear-gradient(90deg,var(--ow-primary-soft),transparent);pointer-events:none;z-index:0}',
      '.ow-rank-no,.ow-rank-name,.ow-rank-right{position:relative;z-index:1}',
      '.ow-rank-no{width:20px;height:20px;border-radius:4px;display:grid;place-items:center;',
      'font-size:10.5px;font-weight:700;background:var(--ow-th);color:var(--ow-muted)}',
      '.ow-rank-no.top{background:var(--ow-primary-soft);color:var(--ow-primary)}',
      '.ow-rank-name{font-size:12px;color:var(--ow-text);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;',
      'font-family:ui-monospace,SFMono-Regular,Consolas,monospace}',
      '.ow-rank-right{display:flex;align-items:center;gap:6px;font-size:11.5px;color:var(--ow-muted);font-variant-numeric:tabular-nums}',
      /* Tables */
      '.ow-table-wrap{overflow:auto;width:100%}',
      '.ow-table{width:100%;border-collapse:collapse;font-size:12.5px}',
      '.ow-table th{background:var(--ow-th);color:var(--ow-text-2);font-weight:600;text-align:left;',
      'padding:9px 12px;border-bottom:1px solid var(--ow-border);white-space:nowrap}',
      '.ow-table td{padding:9px 12px;border-bottom:1px solid var(--ow-border);color:var(--ow-text);vertical-align:middle}',
      '.ow-table tbody tr:last-child td{border-bottom:0}',
      '.ow-table tbody tr:hover td{background:var(--ow-hover)}',
      '.ow-mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px}',
      '.ow-ellipsis{max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}',
      '.ow-empty{padding:34px 16px;text-align:center;color:var(--ow-muted);font-size:12.5px}',
      /* Inputs */
      '.ow-input,.ow-select,.ow-textarea{height:32px;padding:0 10px;border-radius:6px;',
      'border:1px solid var(--ow-border);background:var(--ow-card);color:var(--ow-text);',
      'font:12.5px/1.4 inherit;outline:none;transition:border-color .15s}',
      '.ow-input:focus,.ow-select:focus,.ow-textarea:focus{border-color:var(--ow-primary)}',
      '.ow-textarea{height:auto;min-height:110px;padding:8px 10px;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;width:100%;box-sizing:border-box}',
      '.ow-filter-bar{display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:12px 14px;',
      'border-bottom:1px solid var(--ow-border)}',
      '.ow-grow{flex:1;min-width:180px}',
      /* Rules split layout */
      '.ow-rules-layout{display:grid;grid-template-columns:220px minmax(0,1fr);gap:14px;align-items:start}',
      '.ow-cat-list{display:flex;flex-direction:column;gap:4px;padding:8px}',
      '.ow-cat-btn{display:flex;align-items:center;justify-content:space-between;gap:8px;width:100%;height:38px;',
      'padding:0 12px;border:1px solid transparent;border-radius:6px;background:transparent;',
      'color:var(--ow-text-2);font:500 13px/1 inherit;cursor:pointer;text-align:left;transition:all .15s}',
      '.ow-cat-btn:hover{background:var(--ow-hover);color:var(--ow-primary)}',
      '.ow-cat-btn.active{background:var(--ow-primary-soft);border-color:rgba(32,165,58,.35);color:var(--ow-primary);font-weight:600}',
      '.ow-cat-btn.active.deny{background:var(--ow-danger-soft);border-color:rgba(239,83,80,.35);color:var(--ow-danger)}',
      '.ow-add-row{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:10px}',
      '.ow-examples{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px;font-size:11.5px;color:var(--ow-muted)}',
      '.ow-example-chip{padding:2px 8px;border-radius:4px;background:var(--ow-th);border:1px solid var(--ow-border)}',
      /* Custom chips */
      '.ow-chips{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:12px}',
      '.ow-chip{display:inline-flex;align-items:center;gap:6px;height:30px;padding:0 11px;border-radius:6px;',
      'border:1px solid var(--ow-border);background:var(--ow-th);color:var(--ow-text-2);',
      'font:500 12px/1 ui-monospace,SFMono-Regular,Consolas,monospace;cursor:pointer;transition:all .15s}',
      '.ow-chip.on{background:var(--ow-primary-soft);border-color:var(--ow-primary);color:var(--ow-primary)}',
      /* Priority chain */
      '.ow-priority{display:flex;flex-wrap:wrap;align-items:center;gap:6px;font-size:12px}',
      '.ow-priority-item{padding:4px 9px;border-radius:5px;background:var(--ow-th);border:1px solid var(--ow-border);font-weight:500}',
      '.ow-priority-sep{color:var(--ow-muted);font-weight:700}',
      /* Code preview */
      '.ow-code{margin:0;padding:12px 14px;background:#0f172a;color:#e2e8f0;border-radius:7px;',
      'font:12px/1.55 ui-monospace,SFMono-Regular,Consolas,monospace;overflow:auto;max-height:360px;white-space:pre}',
      /* Radio options */
      '.ow-radio-row{display:flex;gap:8px;flex-wrap:wrap}',
      '.ow-radio-card{flex:1;min-width:170px;display:flex;flex-direction:column;gap:3px;padding:10px 12px;',
      'border-radius:7px;border:1px solid var(--ow-border);background:var(--ow-card);cursor:pointer;text-align:left}',
      '.ow-radio-card.active{border-color:var(--ow-primary);background:var(--ow-primary-soft)}',
      '.ow-radio-card strong{font-size:13px;color:var(--ow-text)}',
      '.ow-radio-card small{font-size:11.5px;color:var(--ow-muted)}',
      /* Sticky save bar */
      '.ow-savebar{position:fixed;z-index:3510;left:200px;right:0;bottom:0;display:flex;',
      'align-items:center;justify-content:space-between;gap:12px;padding:10px 20px;',
      'background:var(--ow-card);border-top:1px solid var(--ow-border);box-shadow:0 -4px 16px rgba(0,0,0,.08)}',
      '.ow-savebar.hidden{display:none}',
      /* Toast */
      '.ow-toast{position:fixed;z-index:3600;top:16px;right:20px;max-width:420px;',
      'display:flex;align-items:center;gap:8px;padding:10px 14px;border-radius:8px;',
      'border:1px solid var(--ow-border);background:var(--ow-card);color:var(--ow-text);',
      'box-shadow:0 8px 24px rgba(15,23,42,.15);font-size:12.5px;font-weight:500}',
      '.ow-toast.ok{border-color:var(--ow-primary);color:var(--ow-primary)}',
      '.ow-toast.err{border-color:var(--ow-danger);color:var(--ow-danger)}',
      '.ow-toast.hidden{display:none}',
      /* Refresh ring */
      '.ow-refresh-pill{display:inline-flex;align-items:center;gap:6px;height:32px;padding:0 10px;',
      'border-radius:6px;border:1px solid var(--ow-border);background:var(--ow-card);color:var(--ow-muted);',
      'font-size:12px;cursor:pointer;font-variant-numeric:tabular-nums}',
      '.ow-refresh-pill.active{color:var(--ow-primary);border-color:rgba(32,165,58,.35)}',
      /* Responsive */
      '@media(max-width:1280px){.ow-kpi-grid{grid-template-columns:repeat(2,minmax(0,1fr))}',
      '.ow-grid-3{grid-template-columns:repeat(2,minmax(0,1fr))}}',
      '@media(max-width:980px){.ow-grid-2,.ow-grid-3,.ow-grid-eq,.ow-rules-layout{grid-template-columns:minmax(0,1fr)}',
      '.ow-donut-wrap{grid-template-columns:minmax(0,1fr)}}',
      '@media(max-width:860px){.ow-page,.ow-savebar{left:0!important}.ow-kpi-grid{grid-template-columns:minmax(0,1fr)}}'
    ].join('');
    document.head.appendChild(style);
  }

  function syncSidebarOffset() {
    var root = document.getElementById(ROOT_ID);
    if (!root) return;
    var left = 200;
    if (window.innerWidth <= 860) {
      left = 0;
    } else {
      var sider = document.querySelector('.n-layout-sider, aside');
      if (sider) {
        var rect = sider.getBoundingClientRect();
        if (rect.width >= 48 && rect.width <= 360) {
          left = Math.round(rect.right);
        }
      }
    }
    root.style.left = left + 'px';
    var bar = root.querySelector('.ow-savebar');
    if (bar) bar.style.left = left + 'px';
  }

  function ensureRoot() {
    var root = document.getElementById(ROOT_ID);
    if (!root) {
      root = el('div', 'ow-page');
      root.id = ROOT_ID;
      document.body.appendChild(root);
    }
    syncSidebarOffset();
    if (!state.siderObserver && window.ResizeObserver) {
      var sider = document.querySelector('.n-layout-sider, aside');
      if (sider) {
        state.siderObserver = new window.ResizeObserver(syncSidebarOffset);
        state.siderObserver.observe(sider);
      }
    }
    return root;
  }

  function hide() {
    var root = document.getElementById(ROOT_ID);
    if (root) root.remove();
    if (state.countdownTimer) {
      window.clearInterval(state.countdownTimer);
      state.countdownTimer = null;
    }
    if (state.siderObserver) {
      state.siderObserver.disconnect();
      state.siderObserver = null;
    }
  }

  function startCountdown() {
    if (state.countdownTimer) return;
    state.countdownTimer = window.setInterval(function () {
      if (!onWaf() || !state.autoRefresh || document.hidden || state.dirty || state.saving) return;
      state.countdown -= 1;
      if (state.countdown <= 0) {
        state.countdown = REFRESH_INTERVAL;
        if (state.activeTab === 'block') {
          loadLogs(true);
        } else if (state.activeTab === 'overview' || state.activeTab === 'site') {
          loadConfig(true);
        }
      } else {
        var span = document.getElementById('ow-countdown-text');
        if (span) span.textContent = state.countdown + 'd';
      }
    }, 1000);
  }

  function renderToast() {
    var root = document.getElementById(ROOT_ID);
    if (!root) return;
    var existing = root.querySelector('.ow-toast');
    if (existing) existing.remove();
    if (!state.toast) return;
    var box = el('div', 'ow-toast ' + (state.toast.kind === 'ok' ? 'ok' : 'err'));
    box.appendChild(icon(state.toast.kind === 'ok' ? 'check' : 'alert', 15));
    box.appendChild(el('span', '', state.toast.text));
    root.appendChild(box);
  }

  function makeSwitch(checked, onToggle, small, disabled) {
    var btn = el('button', 'ow-switch' + (checked ? ' on' : '') + (small ? ' sm' : ''));
    btn.type = 'button';
    btn.setAttribute('role', 'switch');
    btn.setAttribute('aria-checked', checked ? 'true' : 'false');
    btn.disabled = !!disabled;
    btn.appendChild(el('span', 'ow-switch-knob'));
    btn.addEventListener('click', function () {
      if (btn.disabled) return;
      onToggle(!checked);
    });
    return btn;
  }

  function card(title, metaNode, bodyNode, flush) {
    var box = el('div', 'ow-card');
    var head = el('div', 'ow-card-head');
    head.appendChild(el('h3', 'ow-card-title', title));
    if (metaNode) head.appendChild(metaNode);
    box.appendChild(head);
    var body = el('div', 'ow-card-body' + (flush ? ' flush' : ''));
    if (bodyNode) body.appendChild(bodyNode);
    box.appendChild(body);
    return box;
  }

  function markDirty() {
    state.dirty = true;
    state.confirmReset = false;
  }

  function quickBlockIp(ip) {
    if (!ip || !state.draft) return;
    var norm = ip.indexOf('/') === -1 ? ip + '/32' : ip;
    if (state.draft.blocked_ips.indexOf(norm) !== -1 || state.draft.blocked_ips.indexOf(ip) !== -1) {
      notify('ok', ip + ' sudah ada di Blacklist IP.');
      return;
    }
    state.draft.blocked_ips.push(ip);
    markDirty();
    notify('ok', ip + ' ditambahkan ke Blacklist IP. Klik Simpan & Terapkan.');
    render();
  }

  function saveDraft(extraMsg) {
    if (!state.draft || state.saving) return;
    state.saving = true;
    render();
    post('save_rules', state.draft).then(function (res) {
      if (!res || res.status === false || res.status === -1) {
        notify('err', unwrapMsg(res, 'Aturan ditolak oleh server.'));
        return;
      }
      state.dirty = false;
      var skipped = res.data && res.data.skipped ? res.data.skipped : [];
      var msg = extraMsg || res.msg || 'Aturan Ocean WAF diterapkan.';
      if (skipped.length) {
        msg += ' (' + skipped.length + ' situs belum terhubung ke extension: ' + skipped.join(', ') + '.)';
      }
      notify('ok', msg);
      return loadConfig(true);
    }).catch(function (err) {
      notify('err', err.message || 'Gagal menghubungi panel.');
    }).then(function () {
      state.saving = false;
      render();
    });
  }

  function loadConfig(silent) {
    if (!silent) {
      state.loading = true;
      render();
    }
    return post('get_config', {}).then(function (res) {
      if (!res || res.status === false || res.status === -1) {
        throw new Error(unwrapMsg(res, 'Gagal memuat konfigurasi WAF.'));
      }
      state.config = res.data || {};
      if (!state.dirty || !state.draft) {
        state.draft = cloneRules(state.config.rules);
      }
      state.previewText = state.config.snippet_preview || '';
      state.countdown = REFRESH_INTERVAL;
      state.loading = false;
      render();
      if (state.activeTab === 'block' && !state.logs) {
        loadLogs(false);
      }
    }).catch(function (err) {
      state.loading = false;
      renderError(err.message || 'Gagal memuat Ocean WAF.');
    });
  }

  function loadLogs(silent) {
    if (!silent && state.logs) {
      render();
    }
    return post('get_logs', state.logFilter).then(function (res) {
      if (!res || res.status === false || res.status === -1) {
        throw new Error(unwrapMsg(res, 'Gagal membaca log Nginx.'));
      }
      state.logs = res.data || { events: [], total_events: 0, stats: {} };
      state.countdown = REFRESH_INTERVAL;
      if (onWaf()) render();
    }).catch(function (err) {
      notify('err', err.message || 'Gagal membaca log blokir.');
    });
  }

  function refreshPreview() {
    post('preview_config', state.draft || {}).then(function (res) {
      if (!res || res.status === false || res.status === -1) {
        notify('err', unwrapMsg(res, 'Gagal membuat pratinjau.'));
        return;
      }
      state.previewText = (res.data && res.data.snippet) || '';
      render();
    }).catch(function (err) {
      notify('err', err.message || 'Gagal membuat pratinjau.');
    });
  }

  function connectSite(siteName) {
    post('connect_site', { site: siteName }).then(function (res) {
      if (!res || res.status === false || res.status === -1) {
        notify('err', unwrapMsg(res, 'Gagal menghubungkan situs.'));
        return;
      }
      notify('ok', res.msg || 'Situs dihubungkan.');
      loadConfig(true);
    }).catch(function (err) {
      notify('err', err.message || 'Gagal menghubungi panel.');
    });
  }

  function renderError(text) {
    ensureStyle();
    var root = ensureRoot();
    root.textContent = '';
    var shell = el('div', 'ow-shell');
    var box = el('div', 'ow-alert danger');
    var left = el('div', 'ow-alert-left');
    left.appendChild(icon('alert', 16));
    left.appendChild(el('span', '', text));
    box.appendChild(left);
    var retry = el('button', 'ow-btn sm', 'Coba lagi');
    retry.type = 'button';
    retry.addEventListener('click', function () { loadConfig(false); });
    box.appendChild(retry);
    shell.appendChild(box);
    root.appendChild(shell);
  }

  function renderToolbar() {
    var data = state.config || {};
    var rules = state.draft || cloneRules({});
    var bar = el('div', 'ow-toolbar');

    var brand = el('div', 'ow-brand');
    var ico = el('div', 'ow-brand-ico' + (rules.enabled ? '' : ' off'));
    ico.appendChild(icon(rules.enabled ? 'shield-check' : 'shield-alert', 19));
    brand.appendChild(ico);
    brand.appendChild(el('h1', 'ow-title', 'Ocean WAF'));

    var stPill = el('span', 'ow-pill ' + (rules.enabled ? 'ok' : 'off'));
    stPill.appendChild(el('span', 'ow-dot'));
    stPill.appendChild(el('span', '', rules.enabled ? 'Perlindungan Aktif' : 'Nonaktif'));
    brand.appendChild(stPill);

    var ngPill = el('span', 'ow-pill ' + (data.nginx_running ? 'info' : 'warn'));
    ngPill.appendChild(el('span', '', data.nginx_running ? 'Nginx Berjalan' : (data.nginx ? 'Nginx Terpasang' : 'Nginx Tidak Ditemukan')));
    brand.appendChild(ngPill);

    brand.appendChild(el('span', 'ow-pill muted', 'Native Nginx · Tanpa Lua'));
    bar.appendChild(brand);

    var actions = el('div', 'ow-actions');
    var master = el('div', 'ow-master-wrap');
    master.appendChild(el('span', '', 'Sakelar WAF'));
    master.appendChild(makeSwitch(rules.enabled, function (val) {
      state.draft.enabled = val;
      saveDraft(val ? 'Ocean WAF diaktifkan.' : 'Ocean WAF dinonaktifkan.');
    }, false, state.saving));
    actions.appendChild(master);

    var autoBtn = el('button', 'ow-refresh-pill' + (state.autoRefresh ? ' active' : ''));
    autoBtn.type = 'button';
    autoBtn.title = 'Klik untuk jeda/lanjutkan auto-refresh setiap 60 detik';
    autoBtn.appendChild(icon('refresh', 13));
    var cd = el('span', '', state.autoRefresh ? state.countdown + 'd' : 'Jeda');
    cd.id = 'ow-countdown-text';
    autoBtn.appendChild(cd);
    autoBtn.addEventListener('click', function () {
      state.autoRefresh = !state.autoRefresh;
      state.countdown = REFRESH_INTERVAL;
      render();
    });
    actions.appendChild(autoBtn);

    var refreshBtn = el('button', 'ow-btn');
    refreshBtn.type = 'button';
    refreshBtn.appendChild(icon('refresh', 14));
    refreshBtn.appendChild(el('span', '', 'Muat Ulang'));
    refreshBtn.addEventListener('click', function () {
      if (state.activeTab === 'block') loadLogs(false);
      else loadConfig(false);
    });
    actions.appendChild(refreshBtn);

    var home = el('a', 'ow-btn');
    home.href = withApsess('/');
    home.appendChild(icon('home', 14));
    home.appendChild(el('span', '', 'Beranda'));
    actions.appendChild(home);

    bar.appendChild(actions);
    return bar;
  }

  function renderTabs() {
    var data = state.config || {};
    var sites = data.sites || [];
    var rules = state.draft || cloneRules({});
    var bar = el('div', 'ow-tabs');
    TABS.forEach(function (tab) {
      var btn = el('button', 'ow-tab' + (state.activeTab === tab.id ? ' active' : ''));
      btn.type = 'button';
      btn.appendChild(icon(tab.icon, 15));
      btn.appendChild(el('span', '', tab.label));
      if (tab.id === 'site' && sites.length) {
        btn.appendChild(el('span', 'ow-tab-badge', String(sites.length)));
      } else if (tab.id === 'rules') {
        var rcount = rules.blocked_ips.length + rules.allowed_ips.length +
          rules.blocked_paths.length + rules.allowed_paths.length +
          rules.blocked_agents.length + rules.allowed_agents.length;
        if (rcount) btn.appendChild(el('span', 'ow-tab-badge', String(rcount)));
      } else if (tab.id === 'custom') {
        var ccount = rules.block_extensions.length + rules.block_methods.length +
          rules.blocked_query_keywords.length + (rules.security_headers ? 1 : 0);
        if (ccount) btn.appendChild(el('span', 'ow-tab-badge', String(ccount)));
      }
      btn.addEventListener('click', function () {
        state.activeTab = tab.id;
        setTabUrl(tab.id);
        if (tab.id === 'block' && !state.logs) loadLogs(false);
        if (tab.id === 'setting') refreshPreview();
        render();
      });
      bar.appendChild(btn);
    });
    return bar;
  }

  function makeDonut(items, total, enabled) {
    var wrap = el('div', 'ow-donut-wrap');
    var box = el('div', 'ow-donut-box');
    var size = 196;
    var cx = size / 2;
    var cy = size / 2;
    var radius = 78;
    var circ = 2 * Math.PI * radius;
    var svg = svgEl('svg', { width: size, height: size, viewBox: '0 0 ' + size + ' ' + size });
    svg.appendChild(svgEl('circle', {
      cx: cx, cy: cy, r: radius, fill: 'none',
      stroke: 'var(--ow-th)', 'stroke-width': 20
    }));
    if (total > 0 && items.length) {
      var offset = 0;
      items.forEach(function (it, idx) {
        var frac = it.count / total;
        var len = Math.max(frac * circ, 1.5);
        var seg = svgEl('circle', {
          cx: cx, cy: cy, r: radius, fill: 'none',
          stroke: CHART_COLORS[idx % CHART_COLORS.length],
          'stroke-width': 20,
          'stroke-dasharray': len + ' ' + circ,
          'stroke-dashoffset': -offset,
          transform: 'rotate(-90 ' + cx + ' ' + cy + ')'
        });
        var t = svgEl('title');
        t.textContent = it.type + ': ' + it.count + ' (' + Math.round(frac * 100) + '%)';
        seg.appendChild(t);
        svg.appendChild(seg);
        offset += len;
      });
    }
    box.appendChild(svg);

    var core = el('div', 'ow-donut-core');
    core.appendChild(el('div', 'ow-donut-core-lbl', 'Total Blokir'));
    core.appendChild(el('div', 'ow-donut-core-num', String(total)));
    var st = el('div', 'ow-donut-core-st');
    var d = el('span', 'ow-dot');
    d.style.color = enabled ? 'var(--ow-primary)' : 'var(--ow-danger)';
    st.appendChild(d);
    st.appendChild(el('span', '', enabled ? 'Proteksi aktif' : 'Proteksi nonaktif'));
    core.appendChild(st);
    box.appendChild(core);
    wrap.appendChild(box);

    var legend = el('div', 'ow-legend');
    if (!items.length) {
      legend.appendChild(el('div', 'ow-empty', 'Belum ada event blokir pada log Nginx yang dipindai.'));
    } else {
      items.forEach(function (it, idx) {
        var row = el('div', 'ow-legend-row');
        var left = el('div', 'ow-legend-left');
        var dot = el('span', 'ow-legend-dot');
        dot.style.background = CHART_COLORS[idx % CHART_COLORS.length];
        left.appendChild(dot);
        left.appendChild(el('span', 'ow-legend-name', it.type));
        var val = el('div', 'ow-legend-val', String(it.count));
        var pct = total > 0 ? Math.round((it.count * 100) / total) : 0;
        val.appendChild(el('span', 'ow-legend-pct', pct + '%'));
        row.appendChild(left);
        row.appendChild(val);
        legend.appendChild(row);
      });
    }
    wrap.appendChild(legend);
    return wrap;
  }

  function makeHourlyChart(hours) {
    hours = hours || [];
    var w = 640;
    var h = 206;
    var padL = 34;
    var padR = 14;
    var padT = 16;
    var padB = 28;
    var innerW = w - padL - padR;
    var innerH = h - padT - padB;
    var maxVal = 1;
    hours.forEach(function (pt) { if (pt.count > maxVal) maxVal = pt.count; });

    var svg = svgEl('svg', { class: 'ow-bar-chart', viewBox: '0 0 ' + w + ' ' + h, preserveAspectRatio: 'none' });
    [0, 0.5, 1].forEach(function (frac) {
      var y = padT + innerH * (1 - frac);
      svg.appendChild(svgEl('line', {
        x1: padL, y1: y, x2: w - padR, y2: y,
        stroke: 'var(--ow-border)', 'stroke-width': 1, 'stroke-dasharray': frac === 0 ? '' : '3 3'
      }));
      var lbl = svgEl('text', {
        x: padL - 6, y: y + 4, 'text-anchor': 'end',
        fill: 'var(--ow-muted)', 'font-size': 10
      });
      lbl.textContent = String(Math.round(maxVal * frac));
      svg.appendChild(lbl);
    });

    var step = innerW / Math.max(hours.length, 1);
    var barW = Math.max(step - 6, 4);
    hours.forEach(function (pt, idx) {
      var x = padL + idx * step + 3;
      var bh = pt.count > 0 ? Math.max((pt.count / maxVal) * innerH, 3) : 0;
      var y = padT + innerH - bh;
      var rect = svgEl('rect', {
        x: x, y: y, width: barW, height: bh, rx: 3,
        fill: pt.count > 0 ? 'var(--ow-primary)' : 'transparent'
      });
      var t = svgEl('title');
      t.textContent = pt.hour + ' — ' + pt.count + ' blokir';
      rect.appendChild(t);
      svg.appendChild(rect);
      if (idx % 3 === 0 || idx === 23) {
        var tx = svgEl('text', {
          x: x + barW / 2, y: h - 9, 'text-anchor': 'middle',
          fill: 'var(--ow-muted)', 'font-size': 10
        });
        tx.textContent = pt.hour.slice(0, 2);
        svg.appendChild(tx);
      }
    });
    return svg;
  }

  function makeRankCard(title, rows, keyName, emptyText, withBlockBtn) {
    var list = el('ul', 'ow-rank-list');
    if (!rows || !rows.length) {
      return card(title, el('span', 'ow-card-meta', 'TOP 10'), el('div', 'ow-empty', emptyText), true);
    }
    var maxCount = rows[0].count || 1;
    rows.forEach(function (row, idx) {
      var li = el('li', 'ow-rank-row');
      var bar = el('div', 'ow-rank-bar');
      bar.style.width = Math.max(6, Math.round((row.count / maxCount) * 100)) + '%';
      li.appendChild(bar);
      li.appendChild(el('span', 'ow-rank-no' + (idx < 3 ? ' top' : ''), String(idx + 1)));
      var name = el('span', 'ow-rank-name', row[keyName]);
      name.title = row[keyName];
      li.appendChild(name);
      var right = el('div', 'ow-rank-right');
      right.appendChild(el('span', '', row.count + ' (' + row.ratio + '%)'));
      if (withBlockBtn) {
        var b = el('button', 'ow-btn danger sm', 'Blokir');
        b.type = 'button';
        b.addEventListener('click', function () { quickBlockIp(row[keyName]); });
        right.appendChild(b);
      }
      li.appendChild(right);
      list.appendChild(li);
    });
    return card(title, el('span', 'ow-card-meta', 'TOP 10'), list, true);
  }

  function renderOverview() {
    var frag = document.createDocumentFragment();
    var data = state.config || {};
    var rules = state.draft || cloneRules({});
    var stats = data.overview_stats || {};
    var sites = data.sites || [];
    var protectedCount = sites.filter(function (s) { return s.included && s.enabled; }).length;
    var unconnectedCount = sites.filter(function (s) { return !s.included; }).length;

    if (!rules.enabled) {
      var alert = el('div', 'ow-alert danger');
      var left = el('div', 'ow-alert-left');
      left.appendChild(icon('alert', 16));
      left.appendChild(el('span', '', 'Perlindungan WAF sedang dinonaktifkan. Situs Anda tidak terlindungi aturan Ocean WAF saat ini.'));
      alert.appendChild(left);
      var enableBtn = el('button', 'ow-btn primary sm', 'Aktifkan perlindungan sekarang');
      enableBtn.type = 'button';
      enableBtn.addEventListener('click', function () {
        state.draft.enabled = true;
        saveDraft('Perlindungan Ocean WAF diaktifkan.');
      });
      alert.appendChild(enableBtn);
      frag.appendChild(alert);
    } else if (unconnectedCount > 0) {
      var warn = el('div', 'ow-alert warn');
      var wl = el('div', 'ow-alert-left');
      wl.appendChild(icon('link', 15));
      wl.appendChild(el('span', '', unconnectedCount + ' situs belum memuat folder extension Nginx sehingga belum ikut terlindungi.'));
      warn.appendChild(wl);
      var goSite = el('button', 'ow-btn sm', 'Kelola Situs');
      goSite.type = 'button';
      goSite.addEventListener('click', function () {
        state.activeTab = 'site';
        setTabUrl('site');
        render();
      });
      warn.appendChild(goSite);
      frag.appendChild(warn);
    }

    var kpis = el('div', 'ow-kpi-grid');
    function kpi(label, val, sub, cls) {
      var c = el('div', 'ow-kpi' + (cls ? ' ' + cls : ''));
      c.appendChild(el('div', 'ow-kpi-label', label));
      c.appendChild(el('div', 'ow-kpi-val', String(val)));
      c.appendChild(el('div', 'ow-kpi-sub', sub));
      return c;
    }
    kpis.appendChild(kpi('Blokir Hari Ini', stats.today_blocked || 0, 'Dari ' + (stats.log_sources || 0) + ' berkas log akses Nginx', (stats.today_blocked || 0) > 0 ? 'danger' : ''));
    kpis.appendChild(kpi('Total Blokir (Log Dipindai)', stats.total_blocked || 0, (stats.total_requests_scanned || 0) + ' permintaan terakhir dipindai', ''));
    kpis.appendChild(kpi('Situs Terlindungi', protectedCount + ' / ' + sites.length, unconnectedCount ? unconnectedCount + ' situs belum terhubung extension' : 'Semua situs terhubung', protectedCount > 0 && rules.enabled ? 'ok' : ''));
    kpis.appendChild(kpi('Total Aturan Aktif', countActiveRules(rules), 'Respons blokir HTTP ' + rules.response_code + (rules.security_headers ? ' · Header aktif' : ''), ''));
    frag.appendChild(kpis);

    var primary = el('div', 'ow-grid-2');
    primary.appendChild(card(
      'Tipe Blokir',
      el('span', 'ow-card-meta', 'Distribusi log nyata'),
      makeDonut(stats.by_type || [], stats.total_blocked || 0, rules.enabled),
      false
    ));
    primary.appendChild(card(
      'Tren Blokir Hari Ini (Per Jam)',
      el('span', 'ow-card-meta', '00:00 – 23:00'),
      makeHourlyChart(stats.by_hour || []),
      false
    ));
    frag.appendChild(primary);

    var ranks = el('div', 'ow-grid-3');
    ranks.appendChild(makeRankCard('IP Penyerang', stats.top_ips || [], 'ip', 'Belum ada IP terblokir.', true));
    ranks.appendChild(makeRankCard('Situs Terdampak', stats.top_sites || [], 'site', 'Belum ada situs terblokir.', false));
    ranks.appendChild(makeRankCard('URL / Path Diserang', stats.top_paths || [], 'path', 'Belum ada path terblokir.', false));
    frag.appendChild(ranks);

    var more = el('button', 'ow-btn link', 'Lihat semua log >>');
    more.type = 'button';
    more.addEventListener('click', function () {
      state.activeTab = 'block';
      setTabUrl('block');
      if (!state.logs) loadLogs(false);
      render();
    });
    frag.appendChild(card('Kejadian Blokir Terbaru', more, buildEventsTable(stats.latest || [], true), true));
    return frag;
  }

  function renderSites() {
    var data = state.config || {};
    var sites = data.sites || [];
    var rules = state.draft || cloneRules({});
    var q = state.siteSearch.trim().toLowerCase();
    var filtered = sites.filter(function (s) {
      return !q || s.name.toLowerCase().indexOf(q) !== -1;
    });

    var wrap = el('div');
    var bar = el('div', 'ow-filter-bar');
    var search = el('input', 'ow-input ow-grow');
    search.id = 'ow-site-search';
    search.placeholder = 'Cari nama situs Nginx...';
    search.value = state.siteSearch;
    search.addEventListener('input', function () {
      state.siteSearch = search.value;
      render();
    });
    bar.appendChild(search);

    var enableAll = el('button', 'ow-btn sm', 'Lindungi Semua Situs');
    enableAll.type = 'button';
    enableAll.addEventListener('click', function () {
      state.draft.all_sites = true;
      state.draft.sites = [];
      markDirty();
      render();
    });
    bar.appendChild(enableAll);

    var disableAll = el('button', 'ow-btn sm', 'Lepas Semua');
    disableAll.type = 'button';
    disableAll.addEventListener('click', function () {
      state.draft.all_sites = false;
      state.draft.sites = [];
      markDirty();
      render();
    });
    bar.appendChild(disableAll);
    wrap.appendChild(bar);

    var tw = el('div', 'ow-table-wrap');
    if (!filtered.length) {
      tw.appendChild(el('div', 'ow-empty', sites.length ? 'Tidak ada situs cocok dengan pencarian.' : 'Belum ada situs Nginx di /www/server/panel/vhost/nginx.'));
    } else {
      var tbl = el('table', 'ow-table');
      var thead = el('thead');
      var hr = el('tr');
      ['Nama Situs', 'Status Extension', 'Berkas Aturan', 'Total Blokir (Log)', 'Proteksi', 'Aksi'].forEach(function (h) {
        hr.appendChild(el('th', '', h));
      });
      thead.appendChild(hr);
      tbl.appendChild(thead);
      var tbody = el('tbody');
      filtered.forEach(function (site) {
        var tr = el('tr');
        tr.appendChild(el('td', 'ow-mono', site.name));

        var extTd = el('td');
        if (site.included) {
          extTd.appendChild(el('span', 'ow-pill ok', 'Terhubung'));
        } else {
          var box = el('div');
          box.style.display = 'flex';
          box.style.alignItems = 'center';
          box.style.gap = '6px';
          box.appendChild(el('span', 'ow-pill warn', 'Belum terhubung'));
          var conn = el('button', 'ow-btn sm', 'Hubungkan');
          conn.type = 'button';
          conn.addEventListener('click', function () { connectSite(site.name); });
          box.appendChild(conn);
          extTd.appendChild(box);
        }
        tr.appendChild(extTd);

        var fileTd = el('td');
        fileTd.appendChild(el('span', 'ow-pill ' + (site.conf_applied ? 'info' : 'muted'), site.conf_applied ? 'Diterapkan' : 'Belum ditulis'));
        tr.appendChild(fileTd);

        tr.appendChild(el('td', 'ow-mono', String(site.blocked_count || 0)));

        var swTd = el('td');
        var isOn = rules.all_sites || rules.sites.indexOf(site.name) !== -1;
        swTd.appendChild(makeSwitch(isOn, function (next) {
          var current = [];
          if (state.draft.all_sites) {
            current = sites.map(function (s) { return s.name; });
          } else {
            current = state.draft.sites.slice();
          }
          if (next) {
            if (current.indexOf(site.name) === -1) current.push(site.name);
          } else {
            current = current.filter(function (n) { return n !== site.name; });
          }
          state.draft.all_sites = current.length === sites.length;
          state.draft.sites = state.draft.all_sites ? [] : current;
          markDirty();
          render();
        }, true, false));
        tr.appendChild(swTd);

        var actTd = el('td');
        var logBtn = el('button', 'ow-btn sm', 'Log');
        logBtn.type = 'button';
        logBtn.addEventListener('click', function () {
          state.logFilter.site = site.name;
          state.activeTab = 'block';
          setTabUrl('block');
          loadLogs(false);
        });
        actTd.appendChild(logBtn);
        tr.appendChild(actTd);
        tbody.appendChild(tr);
      });
      tbl.appendChild(tbody);
      tw.appendChild(tbl);
    }
    wrap.appendChild(tw);

    return card(
      'Daftar Situs Web',
      el('span', 'ow-card-meta', 'Setiap situs yang terhubung memuat extension/<site>/ocean-waf.conf'),
      wrap,
      true
    );
  }

  function buildEventsTable(events, compact) {
    var tw = el('div', 'ow-table-wrap');
    if (!events || !events.length) {
      tw.appendChild(el('div', 'ow-empty', 'Belum ada catatan blokir pada log Nginx yang dipindai.'));
      return tw;
    }
    var tbl = el('table', 'ow-table');
    var thead = el('thead');
    var hr = el('tr');
    var headers = compact
      ? ['Waktu', 'IP Klien', 'Situs', 'Status', 'Tipe', 'URL']
      : ['Waktu', 'IP Klien', 'Situs', 'Status', 'Tipe', 'Metode & URL', 'User-Agent', 'Aksi'];
    headers.forEach(function (h) { hr.appendChild(el('th', '', h)); });
    thead.appendChild(hr);
    tbl.appendChild(thead);

    var tbody = el('tbody');
    events.forEach(function (ev) {
      var tr = el('tr');
      tr.appendChild(el('td', 'ow-mono', ev.time));
      tr.appendChild(el('td', 'ow-mono', ev.ip));
      tr.appendChild(el('td', 'ow-mono', ev.site));
      var stTd = el('td');
      stTd.appendChild(el('span', 'ow-pill ' + (ev.status === 404 ? 'warn' : 'off'), String(ev.status)));
      tr.appendChild(stTd);
      var tyTd = el('td');
      tyTd.appendChild(el('span', 'ow-pill muted', ev.rule_type));
      tr.appendChild(tyTd);
      var urlTd = el('td', 'ow-mono ow-ellipsis', compact ? ev.uri : (ev.method + ' ' + ev.uri));
      urlTd.title = ev.method + ' ' + ev.uri;
      tr.appendChild(urlTd);
      if (!compact) {
        var uaTd = el('td', 'ow-ellipsis', ev.ua || '-');
        uaTd.title = ev.ua || '';
        tr.appendChild(uaTd);
        var actTd = el('td');
        var blk = el('button', 'ow-btn danger sm', 'Blokir IP');
        blk.type = 'button';
        blk.addEventListener('click', function () { quickBlockIp(ev.ip); });
        actTd.appendChild(blk);
        tr.appendChild(actTd);
      }
      tbody.appendChild(tr);
    });
    tbl.appendChild(tbody);
    tw.appendChild(tbl);
    return tw;
  }

  function renderBlockLogs() {
    var frag = document.createDocumentFragment();
    var note = el('div', 'ow-alert info');
    var nl = el('div', 'ow-alert-left');
    nl.appendChild(icon('shield', 15));
    nl.appendChild(el('span', '', 'Data dibaca langsung dari 512 KB terakhir log akses Nginx setiap situs (status 403, 405, 444, atau 404 file sensitif).'));
    note.appendChild(nl);
    frag.appendChild(note);

    var wrap = el('div');
    var bar = el('div', 'ow-filter-bar');
    var siteSel = el('select', 'ow-select');
    siteSel.appendChild(el('option', '', 'Semua situs')).value = '';
    var siteNames = (state.logs && state.logs.sites) || ((state.config && state.config.sites) || []).map(function (s) { return s.name; });
    siteNames.forEach(function (n) {
      var opt = el('option', '', n);
      opt.value = n;
      if (state.logFilter.site === n) opt.selected = true;
      siteSel.appendChild(opt);
    });
    bar.appendChild(siteSel);

    var statusSel = el('select', 'ow-select');
    [['', 'Semua status'], ['403', 'HTTP 403'], ['404', 'HTTP 404'], ['405', 'HTTP 405'], ['444', 'HTTP 444']].forEach(function (p) {
      var opt = el('option', '', p[1]);
      opt.value = p[0];
      if (state.logFilter.status === p[0]) opt.selected = true;
      statusSel.appendChild(opt);
    });
    bar.appendChild(statusSel);

    var kw = el('input', 'ow-input ow-grow');
    kw.placeholder = 'Cari IP, situs, URL, User-Agent, atau tipe...';
    kw.value = state.logFilter.keyword;
    bar.appendChild(kw);

    var apply = el('button', 'ow-btn primary sm', 'Filter Log');
    apply.type = 'button';
    apply.addEventListener('click', function () {
      state.logFilter.site = siteSel.value;
      state.logFilter.status = statusSel.value;
      state.logFilter.keyword = kw.value;
      loadLogs(false);
    });
    bar.appendChild(apply);

    var reset = el('button', 'ow-btn sm', 'Reset');
    reset.type = 'button';
    reset.addEventListener('click', function () {
      state.logFilter = { site: '', status: '', keyword: '', limit: 100 };
      loadLogs(false);
    });
    bar.appendChild(reset);
    wrap.appendChild(bar);

    var events = state.logs ? (state.logs.events || []) : [];
    var total = state.logs ? (state.logs.total_events || 0) : 0;
    wrap.appendChild(buildEventsTable(events, false));

    frag.appendChild(card('Riwayat Blokir Nginx', el('span', 'ow-card-meta', total + ' kecocokan'), wrap, true));
    return frag;
  }

  function renderRules() {
    var rules = state.draft || cloneRules({});
    var presets = (state.config && state.config.presets) || {};
    var cat = RULE_CATS[0];
    for (var i = 0; i < RULE_CATS.length; i++) {
      if (RULE_CATS[i].key === state.ruleCat) cat = RULE_CATS[i];
    }

    var layout = el('div', 'ow-rules-layout');

    var nav = el('div', 'ow-cat-list');
    RULE_CATS.forEach(function (item) {
      var btn = el('button', 'ow-cat-btn ' + item.kind + (item.key === cat.key ? ' active' : ''));
      btn.type = 'button';
      btn.appendChild(el('span', '', item.label));
      btn.appendChild(el('span', 'ow-pill ' + (item.key === cat.key ? (item.kind === 'deny' ? 'off' : 'ok') : 'muted'), String((rules[item.key] || []).length)));
      btn.addEventListener('click', function () {
        state.ruleCat = item.key;
        state.ruleSearch = '';
        state.showBulk = false;
        render();
      });
      nav.appendChild(btn);
    });
    layout.appendChild(card('Kategori Daftar', null, nav, true));

    var panel = el('div');
    var addRow = el('div', 'ow-add-row');
    var input = el('input', 'ow-input ow-grow');
    input.placeholder = cat.placeholder;
    addRow.appendChild(input);

    function addItems(rawList) {
      var added = 0;
      rawList.forEach(function (v) {
        var text = String(v || '').trim();
        if (!text) return;
        if (rules[cat.key].indexOf(text) === -1) {
          rules[cat.key].push(text);
          added += 1;
        }
      });
      if (added > 0) {
        markDirty();
        render();
      }
    }

    var addBtn = el('button', 'ow-btn primary', 'Tambah');
    addBtn.type = 'button';
    addBtn.addEventListener('click', function () {
      var vals = input.value.split(/[,\n]+/);
      addItems(vals);
    });
    input.addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter') {
        ev.preventDefault();
        addItems(input.value.split(/[,\n]+/));
      }
    });
    addRow.appendChild(addBtn);

    if (cat.presetKey && presets[cat.presetKey]) {
      var pBtn = el('button', 'ow-btn', 'Tambahkan Preset');
      pBtn.type = 'button';
      pBtn.addEventListener('click', function () {
        addItems(presets[cat.presetKey] || []);
        notify('ok', 'Preset ditambahkan ke ' + cat.label + '.');
      });
      addRow.appendChild(pBtn);
    }

    var bulkBtn = el('button', 'ow-btn', state.showBulk ? 'Tutup Import' : 'Import Massal');
    bulkBtn.type = 'button';
    bulkBtn.addEventListener('click', function () {
      state.showBulk = !state.showBulk;
      render();
    });
    addRow.appendChild(bulkBtn);
    panel.appendChild(addRow);

    if (state.showBulk) {
      var bulkBox = el('div');
      bulkBox.style.marginBottom = '12px';
      var ta = el('textarea', 'ow-textarea');
      ta.placeholder = 'Tempel satu entri per baris atau dipisahkan koma...';
      bulkBox.appendChild(ta);
      var applyBulk = el('button', 'ow-btn primary sm', 'Masukkan Semua');
      applyBulk.type = 'button';
      applyBulk.style.marginTop = '6px';
      applyBulk.addEventListener('click', function () {
        addItems(ta.value.split(/[,\n]+/));
        state.showBulk = false;
      });
      bulkBox.appendChild(applyBulk);
      panel.appendChild(bulkBox);
    }

    panel.appendChild(el('div', 'ow-card-meta', cat.hint));
    var ex = el('div', 'ow-examples');
    (cat.examples || []).forEach(function (t) { ex.appendChild(el('span', 'ow-example-chip', t)); });
    panel.appendChild(ex);

    var searchRow = el('div', 'ow-add-row');
    searchRow.style.marginTop = '12px';
    var sr = el('input', 'ow-input ow-grow');
    sr.id = 'ow-rule-search';
    sr.placeholder = 'Cari dalam ' + cat.label + '...';
    sr.value = state.ruleSearch;
    sr.addEventListener('input', function () {
      state.ruleSearch = sr.value;
      render();
    });
    searchRow.appendChild(sr);
    if (rules[cat.key].length) {
      var clr = el('button', 'ow-btn danger sm', 'Kosongkan');
      clr.type = 'button';
      clr.addEventListener('click', function () {
        rules[cat.key] = [];
        markDirty();
        render();
      });
      searchRow.appendChild(clr);
    }
    panel.appendChild(searchRow);

    var q = state.ruleSearch.trim().toLowerCase();
    var rows = rules[cat.key].filter(function (v) { return !q || v.toLowerCase().indexOf(q) !== -1; });
    var tw = el('div', 'ow-table-wrap');
    tw.style.border = '1px solid var(--ow-border)';
    tw.style.borderRadius = '7px';
    if (!rows.length) {
      tw.appendChild(el('div', 'ow-empty', rules[cat.key].length ? 'Tidak ada entri cocok.' : 'Daftar ' + cat.label + ' masih kosong.'));
    } else {
      var tbl = el('table', 'ow-table');
      var tbody = el('tbody');
      rows.forEach(function (val) {
        var tr = el('tr');
        var vTd = el('td', 'ow-mono', val);
        tr.appendChild(vTd);
        var bTd = el('td');
        bTd.style.width = '110px';
        bTd.style.textAlign = 'right';
        var pill = el('span', 'ow-pill ' + (cat.kind === 'deny' ? 'off' : 'ok'), cat.kind === 'deny' ? 'Blokir' : 'Izinkan');
        pill.style.marginRight = '8px';
        bTd.appendChild(pill);
        var del = el('button', 'ow-btn sm', 'Hapus');
        del.type = 'button';
        del.addEventListener('click', function () {
          rules[cat.key] = rules[cat.key].filter(function (item) { return item !== val; });
          markDirty();
          render();
        });
        bTd.appendChild(del);
        tr.appendChild(bTd);
        tbody.appendChild(tr);
      });
      tbl.appendChild(tbody);
      tw.appendChild(tbl);
    }
    panel.appendChild(tw);

    layout.appendChild(card(cat.label, el('span', 'ow-card-meta', rules[cat.key].length + ' entri'), panel, false));
    return layout;
  }

  function renderCustom() {
    var frag = document.createDocumentFragment();
    var rules = state.draft || cloneRules({});
    var presets = (state.config && state.config.presets) || {};

    var grid = el('div', 'ow-grid-eq');

    // Extensions card
    var extBody = el('div');
    var extChips = el('div', 'ow-chips');
    var extList = (presets.extensions || []).slice();
    rules.block_extensions.forEach(function (e) { if (extList.indexOf(e) === -1) extList.push(e); });
    extList.forEach(function (ext) {
      var active = rules.block_extensions.indexOf(ext) !== -1;
      var c = el('button', 'ow-chip' + (active ? ' on' : ''), '.' + ext);
      c.type = 'button';
      c.addEventListener('click', function () {
        if (active) rules.block_extensions = rules.block_extensions.filter(function (x) { return x !== ext; });
        else rules.block_extensions.push(ext);
        markDirty();
        render();
      });
      extChips.appendChild(c);
    });
    extBody.appendChild(extChips);
    var extAdd = el('div', 'ow-add-row');
    var extIn = el('input', 'ow-input ow-grow');
    extIn.placeholder = 'Tambah ekstensi khusus tanpa titik, mis: bak, dump';
    function addExt() {
      var v = extIn.value.trim().toLowerCase().replace(/^\*?\./, '');
      if (v && rules.block_extensions.indexOf(v) === -1) {
        rules.block_extensions.push(v);
        markDirty();
        render();
      }
    }
    var extBtn = el('button', 'ow-btn sm', 'Tambah');
    extBtn.type = 'button';
    extBtn.addEventListener('click', addExt);
    extIn.addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter') { ev.preventDefault(); addExt(); }
    });
    extAdd.appendChild(extIn);
    extAdd.appendChild(extBtn);
    extBody.appendChild(extAdd);
    extBody.appendChild(el('div', 'ow-card-meta', 'Diterapkan via Nginx location ~* \\.(ext1|ext2)$.'));
    grid.appendChild(card('Blokir Ekstensi File Sensitif', el('span', 'ow-card-meta', rules.block_extensions.length + ' aktif'), extBody, false));

    // HTTP methods card
    var methBody = el('div');
    var methChips = el('div', 'ow-chips');
    var validMethods = presets.valid_methods || ['TRACE', 'TRACK', 'DELETE', 'PUT', 'PATCH', 'OPTIONS', 'CONNECT', 'HEAD'];
    validMethods.forEach(function (m) {
      var active = rules.block_methods.indexOf(m) !== -1;
      var c = el('button', 'ow-chip' + (active ? ' on' : ''), m);
      c.type = 'button';
      c.addEventListener('click', function () {
        if (active) rules.block_methods = rules.block_methods.filter(function (x) { return x !== m; });
        else rules.block_methods.push(m);
        markDirty();
        render();
      });
      methChips.appendChild(c);
    });
    methBody.appendChild(methChips);
    methBody.appendChild(el('div', 'ow-card-meta', 'Metode yang dicentang ditolak dengan HTTP 405 Method Not Allowed. Hati-hati dengan PUT/DELETE/OPTIONS untuk REST API.'));
    grid.appendChild(card('Blokir Metode HTTP', el('span', 'ow-card-meta', rules.block_methods.length + ' aktif'), methBody, false));
    frag.appendChild(grid);

    // Query string filter card
    var kwBody = el('div');
    var kwAdd = el('div', 'ow-add-row');
    var kwIn = el('input', 'ow-input ow-grow');
    kwIn.placeholder = 'Contoh: union select, information_schema, ../, <script';
    function addKw() {
      var v = kwIn.value.trim();
      if (v && rules.blocked_query_keywords.indexOf(v) === -1) {
        rules.blocked_query_keywords.push(v);
        markDirty();
        render();
      }
    }
    var kwBtn = el('button', 'ow-btn primary sm', 'Tambah');
    kwBtn.type = 'button';
    kwBtn.addEventListener('click', addKw);
    kwIn.addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter') { ev.preventDefault(); addKw(); }
    });
    var kwPreset = el('button', 'ow-btn sm', 'Tambahkan Preset SQLi/XSS');
    kwPreset.type = 'button';
    kwPreset.addEventListener('click', function () {
      (presets.keywords || []).forEach(function (k) {
        if (rules.blocked_query_keywords.indexOf(k) === -1) rules.blocked_query_keywords.push(k);
      });
      markDirty();
      render();
    });
    kwAdd.appendChild(kwIn);
    kwAdd.appendChild(kwBtn);
    kwAdd.appendChild(kwPreset);
    kwBody.appendChild(kwAdd);
    var kwChips = el('div', 'ow-chips');
    if (!rules.blocked_query_keywords.length) {
      kwChips.appendChild(el('span', 'ow-card-meta', 'Belum ada kata kunci query string yang difilter.'));
    } else {
      rules.blocked_query_keywords.forEach(function (k) {
        var c = el('button', 'ow-chip on', k + '  ×');
        c.type = 'button';
        c.title = 'Klik untuk menghapus';
        c.addEventListener('click', function () {
          rules.blocked_query_keywords = rules.blocked_query_keywords.filter(function (x) { return x !== k; });
          markDirty();
          render();
        });
        kwChips.appendChild(c);
      });
    }
    kwBody.appendChild(kwChips);
    frag.appendChild(card('Filter Kata Kunci Query String', el('span', 'ow-card-meta', rules.blocked_query_keywords.length + ' aktif'), kwBody, false));

    // Security headers card
    var hdrWrap = el('div');
    hdrWrap.style.marginTop = '14px';
    var hdrBody = el('div');
    hdrBody.style.display = 'flex';
    hdrBody.style.alignItems = 'center';
    hdrBody.style.justifyContent = 'space-between';
    hdrBody.style.gap = '12px';
    var hdrText = el('div');
    hdrText.appendChild(el('div', '', 'Tambahkan X-Content-Type-Options: nosniff, X-Frame-Options: SAMEORIGIN, dan Referrer-Policy: strict-origin-when-cross-origin.'));
    hdrText.appendChild(el('div', 'ow-card-meta', 'Aman untuk situs standar; matikan bila situs memang harus di-embed ke iframe domain lain.'));
    hdrBody.appendChild(hdrText);
    hdrBody.appendChild(makeSwitch(rules.security_headers, function (val) {
      rules.security_headers = val;
      markDirty();
      render();
    }, false, false));
    hdrWrap.appendChild(card('Header Keamanan HTTP', null, hdrBody, false));
    frag.appendChild(hdrWrap);
    return frag;
  }

  function renderSettings() {
    var frag = document.createDocumentFragment();
    var rules = state.draft || cloneRules({});

    // Response code & master switch
    var codeRow = el('div', 'ow-radio-row');
    [
      { code: 403, title: 'HTTP 403 Forbidden', desc: 'Respons standar Nginx saat permintaan ditolak.' },
      { code: 404, title: 'HTTP 404 Not Found', desc: 'Menyamarkan keberadaan path/file sensitif.' },
      { code: 444, title: 'HTTP 444 Close', desc: 'Tutup koneksi TCP diam-diam tanpa mengirim body.' }
    ].forEach(function (item) {
      var btn = el('button', 'ow-radio-card' + (rules.response_code === item.code ? ' active' : ''));
      btn.type = 'button';
      btn.appendChild(el('strong', '', item.title));
      btn.appendChild(el('small', '', item.desc));
      btn.addEventListener('click', function () {
        rules.response_code = item.code;
        markDirty();
        render();
      });
      codeRow.appendChild(btn);
    });
    frag.appendChild(card('Kode Respons Blokir', null, codeRow, false));

    // Priority card
    var pWrap = el('div');
    pWrap.style.marginTop = '14px';
    var chain = el('div', 'ow-priority');
    ['Whitelist IP', 'Blacklist IP', 'Whitelist UA', 'Whitelist URL', 'Metode HTTP', 'Blacklist UA', 'Query String', 'Blacklist URL', 'Ekstensi File'].forEach(function (step, idx) {
      if (idx > 0) chain.appendChild(el('span', 'ow-priority-sep', '>'));
      chain.appendChild(el('span', 'ow-priority-item', step));
    });
    pWrap.appendChild(card('Urutan Prioritas Evaluasi', el('span', 'ow-card-meta', 'Top-down di blok server {}'), chain, false));
    frag.appendChild(pWrap);

    // Config preview
    var prevWrap = el('div');
    prevWrap.style.marginTop = '14px';
    var prevActions = el('div');
    prevActions.style.display = 'flex';
    prevActions.style.gap = '6px';
    var rePrev = el('button', 'ow-btn sm', 'Perbarui Pratinjau');
    rePrev.type = 'button';
    rePrev.addEventListener('click', refreshPreview);
    var copyBtn = el('button', 'ow-btn sm', 'Salin');
    copyBtn.type = 'button';
    copyBtn.addEventListener('click', function () {
      if (navigator.clipboard && state.previewText) {
        navigator.clipboard.writeText(state.previewText).then(function () {
          notify('ok', 'Konfigurasi disalin ke clipboard.');
        });
      }
    });
    prevActions.appendChild(rePrev);
    prevActions.appendChild(copyBtn);
    var code = el('pre', 'ow-code', state.previewText || '# WAF sedang nonaktif — ocean-waf.conf akan dihapus saat diterapkan.');
    prevWrap.appendChild(card('Pratinjau Nginx (ocean-waf.conf)', prevActions, code, false));
    frag.appendChild(prevWrap);

    // Export / Import / Reset
    var ioWrap = el('div');
    ioWrap.style.marginTop = '14px';
    var ioRow = el('div', 'ow-actions');
    var expBtn = el('button', 'ow-btn', 'Ekspor Aturan JSON');
    expBtn.type = 'button';
    expBtn.addEventListener('click', function () {
      var blob = new Blob([JSON.stringify(rules, null, 2)], { type: 'application/json' });
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = url;
      a.download = 'ocean-waf-rules.json';
      a.click();
      URL.revokeObjectURL(url);
    });
    ioRow.appendChild(expBtn);

    var fileIn = document.createElement('input');
    fileIn.type = 'file';
    fileIn.accept = '.json,application/json';
    fileIn.style.display = 'none';
    fileIn.addEventListener('change', function () {
      var f = fileIn.files && fileIn.files[0];
      if (!f) return;
      var reader = new FileReader();
      reader.onload = function () {
        try {
          var parsed = JSON.parse(String(reader.result || '{}'));
          state.draft = cloneRules(parsed);
          markDirty();
          notify('ok', 'Berkas aturan dimuat. Periksa lalu klik Simpan & Terapkan.');
          render();
        } catch (err) {
          notify('err', 'Berkas JSON tidak valid.');
        }
      };
      reader.readAsText(f);
    });
    var impBtn = el('button', 'ow-btn', 'Impor Aturan JSON');
    impBtn.type = 'button';
    impBtn.addEventListener('click', function () { fileIn.click(); });
    ioRow.appendChild(impBtn);
    ioRow.appendChild(fileIn);

    var rstBtn = el('button', 'ow-btn danger', state.confirmReset ? 'Konfirmasi Reset Default' : 'Pulihkan Default');
    rstBtn.type = 'button';
    rstBtn.addEventListener('click', function () {
      if (!state.confirmReset) {
        state.confirmReset = true;
        render();
        return;
      }
      state.confirmReset = false;
      state.draft = cloneRules({});
      markDirty();
      notify('ok', 'Konfigurasi dikembalikan ke default. Klik Simpan & Terapkan.');
      render();
    });
    ioRow.appendChild(rstBtn);
    ioWrap.appendChild(card('Cadangan & Pemulihan', null, ioRow, false));
    frag.appendChild(ioWrap);

    // Module transparency table
    var modWrap = el('div');
    modWrap.style.marginTop = '14px';
    var tbl = el('table', 'ow-table');
    var tb = el('tbody');
    [
      ['Blacklist & Whitelist IP / CIDR', 'Aktif (Nginx native)', 'ok'],
      ['Blacklist & Whitelist User-Agent / URL', 'Aktif (Nginx native)', 'ok'],
      ['Filter Ekstensi, Metode HTTP, Query String', 'Aktif (Nginx native)', 'ok'],
      ['Analisis Log Blokir & Ranking TOP 10', 'Aktif (log akses Nginx)', 'ok'],
      ['Blokir Wilayah (GeoIP) & CAPTCHA CC', 'Memerlukan modul GeoIP / Lua eksternal', 'muted']
    ].forEach(function (r) {
      var tr = el('tr');
      tr.appendChild(el('td', '', r[0]));
      var td = el('td');
      td.style.textAlign = 'right';
      td.appendChild(el('span', 'ow-pill ' + r[2], r[1]));
      tr.appendChild(td);
      tb.appendChild(tr);
    });
    tbl.appendChild(tb);
    modWrap.appendChild(card('Kemampuan Engine Ocean WAF', el('span', 'ow-card-meta', 'Tanpa plugin luar & tanpa Lua'), tbl, true));
    frag.appendChild(modWrap);
    return frag;
  }

  function renderSaveBar() {
    var bar = el('div', 'ow-savebar' + (state.dirty ? '' : ' hidden'));
    var left = el('div', 'ow-alert-left');
    left.appendChild(el('span', 'ow-pill warn', 'Belum disimpan'));
    left.appendChild(el('span', '', 'Perubahan belum ditulis ke Nginx. Klik Simpan & Terapkan untuk menguji (nginx -t) dan memuat ulang.'));
    bar.appendChild(left);

    var right = el('div', 'ow-actions');
    var discard = el('button', 'ow-btn', 'Batalkan');
    discard.type = 'button';
    discard.disabled = state.saving;
    discard.addEventListener('click', function () {
      state.draft = cloneRules((state.config && state.config.rules) || {});
      state.dirty = false;
      state.confirmReset = false;
      render();
    });
    var save = el('button', 'ow-btn primary', state.saving ? 'Menerapkan...' : 'Simpan & Terapkan');
    save.type = 'button';
    save.disabled = state.saving;
    save.addEventListener('click', function () { saveDraft(); });
    right.appendChild(discard);
    right.appendChild(save);
    bar.appendChild(right);
    return bar;
  }

  function render() {
    if (!onWaf()) {
      hide();
      return;
    }
    var activeEl = document.activeElement;
    var focusId = activeEl && (activeEl.id === 'ow-site-search' || activeEl.id === 'ow-rule-search') ? activeEl.id : '';
    var selStart = focusId ? activeEl.selectionStart : null;
    var selEnd = focusId ? activeEl.selectionEnd : null;

    ensureStyle();
    var root = ensureRoot();
    root.textContent = '';

    var shell = el('div', 'ow-shell');
    if (state.loading && !state.config) {
      shell.appendChild(renderToolbar());
      shell.appendChild(el('div', 'ow-card', null));
      shell.lastChild.appendChild(el('div', 'ow-empty', 'Memuat data Ocean WAF...'));
      root.appendChild(shell);
      return;
    }

    shell.appendChild(renderToolbar());
    shell.appendChild(renderTabs());

    if (state.activeTab === 'overview') shell.appendChild(renderOverview());
    else if (state.activeTab === 'site') shell.appendChild(renderSites());
    else if (state.activeTab === 'block') shell.appendChild(renderBlockLogs());
    else if (state.activeTab === 'rules') shell.appendChild(renderRules());
    else if (state.activeTab === 'custom') shell.appendChild(renderCustom());
    else if (state.activeTab === 'setting') shell.appendChild(renderSettings());

    root.appendChild(shell);
    root.appendChild(renderSaveBar());
    renderToast();
    syncSidebarOffset();

    if (focusId) {
      var restored = document.getElementById(focusId);
      if (restored) {
        restored.focus();
        try {
          if (selStart != null && selEnd != null) restored.setSelectionRange(selStart, selEnd);
        } catch (err) { /* ignore */ }
      }
    }
  }

  function sync() {
    if (!onWaf()) {
      hide();
      return;
    }
    state.activeTab = tabFromPath();
    startCountdown();
    if (!state.config && !state.loading) {
      loadConfig(false);
    } else {
      render();
    }
  }

  ['pushState', 'replaceState'].forEach(function (name) {
    var original = history[name];
    if (!original) return;
    history[name] = function () {
      var result = original.apply(this, arguments);
      setTimeout(sync, 0);
      return result;
    };
  });
  window.addEventListener('popstate', sync);
  window.addEventListener('resize', syncSidebarOffset);
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', sync);
  } else {
    sync();
  }
})();
