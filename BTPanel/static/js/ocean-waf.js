(function () {
  var ROOT_ID = 'ocean-waf-root';

  function token() {
    var node = document.getElementById('request_token_head');
    return node ? node.getAttribute('token') || '' : '';
  }

  function onWaf() {
    return /\/waf(\/|$)/.test(location.pathname);
  }

  function post(action, payload) {
    var body = payload || {};
    body.action = action;
    return fetch('/v2/ocean_waf', {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        'x-http-token': token()
      },
      body: JSON.stringify(body)
    }).then(function (res) {
      return res.text().then(function (text) {
        try {
          return JSON.parse(text);
        } catch (err) {
          throw new Error('Panel menolak permintaan. Muat ulang halaman setelah login.');
        }
      });
    });
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text != null) node.textContent = text;
    return node;
  }

  function field(label, value) {
    var wrap = el('label', 'ocean-waf-field');
    wrap.appendChild(el('span', '', label));
    var input = document.createElement('textarea');
    input.value = (value || []).join('\n');
    wrap.appendChild(input);
    return { wrap: wrap, input: input };
  }

  function lines(input) {
    return input.value.split(/\n+/).map(function (item) {
      return item.trim();
    }).filter(Boolean);
  }

  function ensureStyle() {
    if (document.getElementById('ocean-waf-style')) return;
    var style = document.createElement('style');
    style.id = 'ocean-waf-style';
    style.textContent = [
      '.ocean-waf-page{position:fixed;z-index:4000;top:0;right:0;bottom:0;left:220px;overflow:auto;',
      'background:#f4f7fb;color:#142033;font:14px/1.45 "Segoe UI",sans-serif}',
      '.ocean-waf-page h1{margin:0 0 6px;font-size:24px}',
      '.ocean-waf-wrap{max-width:920px;margin:0 auto;padding:28px 22px 40px}',
      '.ocean-waf-note,.ocean-waf-error,.ocean-waf-ok{border-radius:12px;padding:12px 14px;margin:0 0 14px}',
      '.ocean-waf-note{background:#f4fbfa;border:1px solid #cce8e4}',
      '.ocean-waf-error{background:#fff1f2;color:#9f1239}',
      '.ocean-waf-ok{background:#ecfdf3;color:#166534}',
      '.ocean-waf-grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}',
      '.ocean-waf-field{display:flex;flex-direction:column;gap:6px;margin:0 0 12px}',
      '.ocean-waf-field textarea{min-height:140px;border:1px solid #d5deea;border-radius:10px;padding:8px 10px;font:13px/1.4 ui-monospace,monospace}',
      '.ocean-waf-sites{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 14px}',
      '.ocean-waf-sites label{border:1px solid #e4e9f0;background:#fff;border-radius:10px;padding:6px 8px}',
      '.ocean-waf-row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}',
      '.ocean-waf-primary,.ocean-waf-ghost{border:0;border-radius:10px;padding:8px 12px;cursor:pointer;font:inherit}',
      '.ocean-waf-primary{background:#0f766e;color:#fff}',
      '.ocean-waf-ghost{background:#e7eef6;color:#142033}',
      '.ocean-waf-switch{display:flex;align-items:center;gap:8px;margin:0 0 12px}',
      'html[theme-mode=dark] .ocean-waf-page{background:#10141c;color:#e8eef7}',
      'html[theme-mode=dark] .ocean-waf-note{background:#13242a;border-color:#1f4a4a;color:#d7ece8}',
      'html[theme-mode=dark] .ocean-waf-field textarea,html[theme-mode=dark] .ocean-waf-sites label{background:#1b2330;color:#e8eef7;border-color:#2c384c}',
      '@media(max-width:800px){.ocean-waf-page{left:0}.ocean-waf-grid{grid-template-columns:1fr}}'
    ].join('');
    document.head.appendChild(style);
  }

  function page() {
    var root = document.getElementById(ROOT_ID);
    if (!root) {
      root = el('div', 'ocean-waf-page');
      root.id = ROOT_ID;
      document.body.appendChild(root);
    }
    return root;
  }

  function hide() {
    var root = document.getElementById(ROOT_ID);
    if (root) root.remove();
  }

  function render(config) {
    ensureStyle();
    var data = config && config.data ? config.data : { rules: {}, sites: [], presets: {} };
    var rules = data.rules || {};
    var root = page();
    root.textContent = '';
    var wrap = el('div', 'ocean-waf-wrap');
    wrap.appendChild(el('h1', '', 'Ocean WAF'));
    wrap.appendChild(el('div', 'ocean-waf-note', 'Halaman ini milik Ocean Panel. Aturan disimpan di server ini dan ditulis sebagai konfigurasi Nginx biasa. Tidak ada unduhan plugin dari luar, dan modul Lua tidak diaktifkan.'));
    var message = el('div');
    wrap.appendChild(message);

    var enabled = document.createElement('input');
    enabled.type = 'checkbox';
    enabled.checked = !!rules.enabled;
    var toggle = el('label', 'ocean-waf-switch');
    toggle.appendChild(enabled);
    toggle.appendChild(document.createTextNode('Aktifkan Ocean WAF untuk situs yang dipilih'));
    wrap.appendChild(toggle);

    var grid = el('div', 'ocean-waf-grid');
    var ips = field('Alamat IP atau CIDR yang diblokir, satu per baris', rules.blocked_ips);
    var paths = field('Path yang diblokir, satu per baris. Contoh: /.env', rules.blocked_paths);
    var agents = field('Potongan User-Agent yang diblokir, satu per baris', rules.blocked_agents);
    grid.appendChild(ips.wrap);
    grid.appendChild(paths.wrap);
    wrap.appendChild(grid);
    wrap.appendChild(agents.wrap);

    var sitesBox = el('div', 'ocean-waf-sites');
    var checks = [];
    (data.sites || []).forEach(function (site) {
      var label = el('label');
      var box = document.createElement('input');
      box.type = 'checkbox';
      box.value = site.name;
      box.checked = rules.all_sites !== false || (rules.sites || []).indexOf(site.name) !== -1;
      label.appendChild(box);
      label.appendChild(document.createTextNode(' ' + site.name + (site.included ? '' : ' (belum terhubung)')));
      sitesBox.appendChild(label);
      checks.push(box);
    });
    if (!checks.length) {
      sitesBox.appendChild(el('span', '', 'Belum ada situs Nginx.'));
    }
    wrap.appendChild(el('div', '', 'Situs yang dilindungi. Centang semua untuk mencakup setiap situs yang memuat folder extension.'));
    wrap.appendChild(sitesBox);

    var row = el('div', 'ocean-waf-row');
    var preset = el('button', 'ocean-waf-ghost', 'Tambahkan contoh pemindaian');
    var save = el('button', 'ocean-waf-primary', 'Simpan dan terapkan');
    var home = el('a', 'ocean-waf-ghost', 'Ke beranda');
    home.href = '/';
    preset.type = 'button';
    save.type = 'button';
    row.appendChild(preset);
    row.appendChild(save);
    row.appendChild(home);
    wrap.appendChild(row);
    root.appendChild(wrap);

    function show(kind, text) {
      message.className = kind === 'ok' ? 'ocean-waf-ok' : 'ocean-waf-error';
      message.textContent = text || '';
    }

    preset.addEventListener('click', function () {
      var presets = data.presets || {};
      paths.input.value = uniqueLines(paths.input.value, presets.paths || []);
      agents.input.value = uniqueLines(agents.input.value, presets.agents || []);
    });

    save.addEventListener('click', function () {
      save.disabled = true;
      var selected = checks.filter(function (box) { return box.checked; }).map(function (box) { return box.value; });
      var allChecked = checks.length === 0 || selected.length === checks.length;
      post('save_rules', {
        enabled: enabled.checked,
        blocked_ips: lines(ips.input),
        blocked_paths: lines(paths.input),
        blocked_agents: lines(agents.input),
        all_sites: allChecked,
        sites: allChecked ? [] : selected
      }).then(function (result) {
        if (!result || result.status === false || result.status === -1) {
          show('err', (result && result.msg) || 'Aturan ditolak.');
          return;
        }
        var extra = '';
        if (result.data && result.data.skipped && result.data.skipped.length) {
          extra = ' Situs yang belum memuat extension tidak diubah: ' + result.data.skipped.join(', ') + '.';
        }
        show('ok', (result.msg || 'Aturan diterapkan.') + extra);
      }).catch(function (err) {
        show('err', err.message || 'Gagal menghubungi panel.');
      }).then(function () {
        save.disabled = false;
      });
    });
  }

  function uniqueLines(current, extras) {
    var seen = {};
    var rows = [];
    (current + '\n' + extras.join('\n')).split(/\n+/).forEach(function (item) {
      var text = item.trim();
      if (!text || seen[text]) return;
      seen[text] = true;
      rows.push(text);
    });
    return rows.join('\n');
  }

  function sync() {
    if (!onWaf()) {
      hide();
      return;
    }
    if (document.getElementById(ROOT_ID)) return;
    ensureStyle();
    var root = page();
    root.textContent = '';
    root.appendChild(el('div', 'ocean-waf-wrap', 'Memuat Ocean WAF...'));
    post('get_config', {}).then(render).catch(function (err) {
      ensureStyle();
      var root = page();
      root.textContent = '';
      var wrap = el('div', 'ocean-waf-wrap');
      wrap.appendChild(el('h1', '', 'Ocean WAF'));
      wrap.appendChild(el('div', 'ocean-waf-error', err.message || 'Gagal memuat aturan.'));
      root.appendChild(wrap);
    });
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
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', sync);
  } else {
    sync();
  }
})();
