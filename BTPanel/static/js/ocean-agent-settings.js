(function () {
  var SCOPES = [
    ['files', 'Folder web', 'Lihat, ubah, salin, dan hapus file situs'],
    ['deploy', 'Deploy', 'Cek situs, log, database, dan hasil deploy'],
    ['service', 'Service', 'Tes dan reload Nginx, Apache, PHP, MySQL'],
    ['terminal', 'Terminal', 'Jalankan perintah di server ini']
  ];

  function token() {
    var node = document.getElementById('request_token_head');
    return node ? node.getAttribute('token') || '' : '';
  }

  function unwrap(data) {
    if (!data || typeof data !== 'object') {
      return { ok: false, error: 'Respons panel tidak dikenali' };
    }
    if (data.status === 0 || data.status === '0' || data.status === true) {
      return { ok: true, data: data.message };
    }
    var err = data.message;
    if (err && typeof err === 'object') {
      err = err.result || err.msg || JSON.stringify(err);
    }
    return { ok: false, error: err || 'Permintaan gagal' };
  }

  function post(action, payload) {
    return fetch('/v2/config?action=' + encodeURIComponent(action), {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        'x-http-token': token()
      },
      body: JSON.stringify(payload || {})
    }).then(function (res) {
      return res.text().then(function (text) {
        try {
          return unwrap(JSON.parse(text));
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

  function when(seconds) {
    if (!seconds) return 'belum pernah';
    try {
      return new Date(seconds * 1000).toLocaleString();
    } catch (err) {
      return String(seconds);
    }
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text);
    }
    var area = document.createElement('textarea');
    area.value = text;
    document.body.appendChild(area);
    area.select();
    document.execCommand('copy');
    area.remove();
    return Promise.resolve();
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
      '.ocean-agent-panel{width:min(880px,100%);background:#fff;color:#142033;border-radius:22px;',
      'box-shadow:0 16px 40px rgba(15,23,42,.08);font:14px/1.55 "Segoe UI",sans-serif;border:1px solid rgba(15,23,42,.06)}',
      '.ocean-agent-head{display:flex;justify-content:space-between;gap:12px;padding:22px 24px 0}',
      '.ocean-agent-kicker{margin:0 0 6px;font-size:12px;letter-spacing:.04em;text-transform:uppercase;color:#0f766e}',
      '.ocean-agent-head h2{margin:0;font-size:26px;font-weight:650;letter-spacing:-.02em}',
      '.ocean-agent-head p{margin:6px 0 0;color:#526074;max-width:62ch}',
      '.ocean-agent-x{border:0;background:#eef2f6;border-radius:10px;padding:6px 10px;cursor:pointer}',
      '.ocean-agent-body{padding:16px 24px 24px}',
      '.ocean-agent-note{background:#f3faf8;border:1px solid #d5efe9;border-radius:16px;padding:14px 16px;margin:0 0 16px}',
      '.ocean-agent-error{background:#fff1f2;color:#9f1239;border-radius:14px;padding:10px 12px;margin:0 0 12px}',
      '.ocean-agent-empty{color:#64748b;padding:4px 2px 12px}',
      '.ocean-agent-key{border:1px solid #e6edf5;border-radius:16px;padding:14px 16px;margin:0 0 10px;background:#fbfcfe}',
      '.ocean-agent-key b{font-size:15px}',
      '.ocean-agent-meta{color:#64748b;font-size:12px;margin-top:4px}',
      '.ocean-agent-row{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}',
      '.ocean-agent-form{display:grid;gap:14px;margin-top:8px}',
      '.ocean-agent-form input[type=text]{width:100%;box-sizing:border-box;border:1px solid #d5deea;',
      'border-radius:14px;padding:12px 14px;font:inherit;background:#fff;outline:none}',
      '.ocean-agent-form input[type=text]:focus{border-color:#0f766e;box-shadow:0 0 0 4px rgba(15,118,110,.12)}',
      '.ocean-agent-scopes{display:grid;grid-template-columns:1fr 1fr;gap:12px}',
      '.ocean-agent-scopes label{border:1px solid #e6edf5;border-radius:16px;padding:14px 16px;display:block;',
      'background:#fff;cursor:pointer;transition:border-color .2s,background .2s,box-shadow .2s}',
      '.ocean-agent-scopes label:hover{border-color:#99d5cc;background:#f7fbfa}',
      '.ocean-agent-scopes label:has(input:checked){border-color:#0f766e;background:#f3faf8;',
      'box-shadow:0 0 0 3px rgba(15,118,110,.08)}',
      '.ocean-agent-scopes small{display:block;color:#64748b;margin-top:2px}',
      '.ocean-agent-primary,.ocean-agent-ghost{border:0;border-radius:12px;padding:0 18px;height:42px;cursor:pointer;font:inherit}',
      '.ocean-agent-primary{justify-self:start;min-width:160px;background:#0f766e;color:#fff;',
      'box-shadow:0 8px 18px rgba(15,118,110,.22)}',
      '.ocean-agent-primary:hover{background:#0d9488}',
      '.ocean-agent-primary:disabled{opacity:.6;cursor:default}',
      '.ocean-agent-ghost{background:#eef2f6;color:#142033}',
      '.ocean-agent-ghost:hover{background:#e4ebf3}',
      '.ocean-agent-secret{width:100%;box-sizing:border-box;min-height:72px;border:1px solid #d5deea;',
      'border-radius:14px;padding:12px;font:12px/1.5 ui-monospace,Consolas,monospace;resize:vertical;background:#f8fafc}',
      '.ocean-agent-help{margin-top:8px;border:1px solid #e6edf5;border-radius:16px;padding:12px 14px;background:#fbfcfe}',
      '.ocean-agent-help summary{cursor:pointer;color:#334155;font-weight:600}',
      '.ocean-agent-help .ocean-agent-secret{margin-top:10px}',
      '.ocean-agent-inline{color:inherit}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-panel{background:rgba(255,255,255,.035);',
      'color:inherit;border-color:rgba(255,255,255,.08);box-shadow:0 18px 50px rgba(0,0,0,.22)}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-kicker{color:#5eead4}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-head p,',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-meta,',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-scopes small{color:rgba(255,255,255,.62)}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-note{background:rgba(20,184,166,.08);',
      'border-color:rgba(94,234,212,.22)}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-key,',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-help,',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-scopes label{background:rgba(255,255,255,.03);',
      'border-color:rgba(255,255,255,.08)}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-scopes label:hover{background:rgba(20,184,166,.08)}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-scopes label:has(input:checked){',
      'background:rgba(15,118,110,.22);border-color:rgba(94,234,212,.55);box-shadow:none}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-form input[type=text],',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-secret{background:rgba(0,0,0,.22);',
      'color:inherit;border-color:rgba(255,255,255,.12)}',
      'html[theme-mode=dark] .ocean-agent-inline .ocean-agent-ghost{background:rgba(255,255,255,.08);color:inherit}',
      '@media(max-width:700px){.ocean-agent-scopes{grid-template-columns:1fr}.ocean-agent-body,.ocean-agent-head{padding-left:16px;padding-right:16px}}'
    ].join('');
    document.head.appendChild(style);
  }

  function render(container, inline) {
    ensureStyle();
    container.innerHTML = '';
    var panel = el('section', 'ocean-agent-panel');
    var head = el('div', 'ocean-agent-head');
    var titles = el('div');
    titles.appendChild(el('p', 'ocean-agent-kicker', 'Otomasi'));
    titles.appendChild(el('h2', '', 'API Token'));
    titles.appendChild(el('p', '', 'Buat token untuk alat otomasi. Token hanya muncul sekali, jadi salin sebelum menutup halaman.'));
    head.appendChild(titles);
    if (!inline) {
      var close = el('button', 'ocean-agent-x', 'Tutup');
      close.type = 'button';
      close.onclick = function () {
        var overlay = document.getElementById('ocean-agent-overlay');
        if (overlay) overlay.remove();
      };
      head.appendChild(close);
    }
    panel.appendChild(head);
    var body = el('div', 'ocean-agent-body');
    var note = el('div', 'ocean-agent-note');
    note.appendChild(el('div', '', 'Kunci hanya ditampilkan sekali dan disimpan sebagai hash. Tanpa kunci, API ini menolak semua permintaan.'));
    note.appendChild(el('div', '', 'Endpoint: ' + location.origin + '/agent'));
    body.appendChild(note);
    var error = el('div', 'ocean-agent-error');
    error.style.display = 'none';
    body.appendChild(error);
    var list = el('div');
    body.appendChild(list);
    var fresh = el('div');
    body.appendChild(fresh);
    var form = el('form', 'ocean-agent-form');
    var name = document.createElement('input');
    name.type = 'text';
    name.maxLength = 40;
    name.placeholder = 'Nama kunci, misalnya Cursor atau Grok';
    name.value = 'AI';
    form.appendChild(name);
    var scopes = el('div', 'ocean-agent-scopes');
    SCOPES.forEach(function (item) {
      var label = el('label');
      var box = document.createElement('input');
      box.type = 'checkbox';
      box.value = item[0];
      box.checked = item[0] !== 'terminal';
      label.appendChild(box);
      label.appendChild(document.createTextNode(' ' + item[1]));
      label.appendChild(el('small', '', item[2]));
      scopes.appendChild(label);
    });
    form.appendChild(scopes);
    var create = el('button', 'ocean-agent-primary', 'Buat token');
    create.type = 'submit';
    form.appendChild(create);
    body.appendChild(form);
    var prompt = document.createElement('textarea');
    prompt.className = 'ocean-agent-secret';
    prompt.readOnly = true;
    prompt.value = fallbackPrompt();
    var help = el('details', 'ocean-agent-help');
    var summary = document.createElement('summary');
    summary.textContent = 'Instruksi untuk AI';
    help.appendChild(summary);
    help.appendChild(prompt);
    var copy = el('button', 'ocean-agent-ghost', 'Salin instruksi');
    copy.type = 'button';
    copy.style.marginTop = '10px';
    copy.onclick = function () {
      copyText(prompt.value).then(function () {
        copy.textContent = 'Tersalin';
        setTimeout(function () { copy.textContent = 'Salin instruksi'; }, 1200);
      });
    };
    help.appendChild(copy);
    body.appendChild(help);
    if (!inline) {
      var full = el('div', 'ocean-agent-meta');
      var link = document.createElement('a');
      link.href = '/agent/settings';
      link.textContent = 'Buka halaman Agent API';
      full.appendChild(link);
      full.style.marginTop = '12px';
      body.appendChild(full);
    }
    panel.appendChild(body);
    if (inline) container.classList.add('ocean-agent-inline');
    container.appendChild(panel);

    function showError(text) {
      error.style.display = text ? 'block' : 'none';
      error.textContent = text || '';
    }

    function draw(keys) {
      list.innerHTML = '';
      if (!keys.length) {
        list.appendChild(el('div', 'ocean-agent-empty', 'Belum ada token. Isi nama, pilih izin, lalu buat token.'));
        return;
      }
      keys.forEach(function (row) {
        var card = el('div', 'ocean-agent-key');
        card.appendChild(el('b', '', row.name || 'AI'));
        card.appendChild(el('div', 'ocean-agent-meta', (row.prefix || '') + ' · ' + ((row.scopes || []).join(', ')) + (row.enabled ? '' : ' · nonaktif')));
        card.appendChild(el('div', 'ocean-agent-meta', 'Dipakai terakhir: ' + when(row.last_used)));
        var actions = el('div', 'ocean-agent-row');
        var toggle = el('button', 'ocean-agent-ghost', row.enabled ? 'Nonaktifkan' : 'Aktifkan');
        toggle.type = 'button';
        toggle.onclick = function () {
          post('agent_key_set', { id: row.id, enabled: row.enabled ? 0 : 1 }).then(load).catch(fail);
        };
        var revoke = el('button', 'ocean-agent-ghost', 'Cabut');
        revoke.type = 'button';
        revoke.onclick = function () {
          if (!window.confirm('Cabut kunci ini? AI yang memakainya tidak bisa masuk lagi.')) return;
          post('agent_key_revoke', { id: row.id }).then(load).catch(fail);
        };
        actions.appendChild(toggle);
        actions.appendChild(revoke);
        card.appendChild(actions);
        list.appendChild(card);
      });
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
        draw(payload.keys || []);
      }).catch(fail);
    }

    form.onsubmit = function (event) {
      event.preventDefault();
      var chosen = [];
      scopes.querySelectorAll('input').forEach(function (box) {
        if (box.checked) chosen.push(box.value);
      });
      if (!chosen.length) {
        showError('Pilih minimal satu izin.');
        return;
      }
      create.disabled = true;
      post('agent_key_create', { name: name.value, scopes: chosen }).then(function (result) {
        create.disabled = false;
        if (!result.ok) {
          showError(result.error);
          return;
        }
        fresh.innerHTML = '';
        var box = el('div', 'ocean-agent-note');
        box.appendChild(el('b', '', 'Salin kunci ini sekarang. Panel tidak akan menampilkannya lagi.'));
        var secret = document.createElement('textarea');
        secret.className = 'ocean-agent-secret';
        secret.readOnly = true;
        secret.value = result.data.key || '';
        box.appendChild(secret);
        var copyKey = el('button', 'ocean-agent-primary', 'Salin kunci');
        copyKey.type = 'button';
        copyKey.onclick = function () { copyText(secret.value); };
        box.appendChild(copyKey);
        fresh.appendChild(box);
        if (result.data.prompt) prompt.value = result.data.prompt;
        load();
      }).catch(function (err) {
        create.disabled = false;
        fail(err);
      });
    };

    load();
  }

  function fallbackPrompt() {
    return [
      'Kamu punya akses ke server web ini lewat Ocean Panel Agent API.',
      'URL: ' + location.origin + '/agent',
      'Header: Authorization: Bearer <tempel kunci di sini>',
      'Kirim POST JSON. Mulai dengan {"action":"deploy.check"} lalu perbaiki situs yang bermasalah.',
      'Action: help, overview, deploy.check, sites.list, sites.get, databases.list, files.list, files.read, files.write, files.append, files.delete, files.copy, files.move, files.mkdir, files.stat, files.search, files.chmod, logs.tail, service.status, service.do, terminal.run.',
      'files.* hanya untuk folder web, log, vhost, dan konfigurasi nginx/apache/php.',
      'File .env, kunci privat, wp-config.php, dan dump database tidak bisa dibaca lewat API ini.',
      'Hapus direktori dengan {"action":"files.delete","path":"...","recursive":true}. Jangan hapus root folder.',
      'service.do memakai name nginx, apache, openlitespeed, mysql, redis, memcached, pure-ftpd, atau php, dan op status, test, reload, restart, start, atau stop.',
      'terminal.run hanya berjalan jika izin Terminal dipilih saat kunci dibuat. Klien database tetap ditolak.',
      'Jangan membagikan kunci ini.'
    ].join('\n');
  }

  var SERVICE_LABELS = {
    service: 1, layanan: 1, dienst: 1, 'dịch vụ': 1, 'сервіси': 1,
    '服务': 1, '服務': 1, 'الخدمة': 1, 'ບໍລິການ': 1
  };

  function labelOf(node) {
    return (node.textContent || '').replace(/\s+/g, ' ').trim().toLowerCase();
  }

  function onSettings() {
    return /\/setting(\/|$)/.test(location.pathname);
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
      var token = null;
      for (var j = 0; j < items.length; j++) {
        var name = labelOf(items[j]);
        if (!service && SERVICE_LABELS[name]) service = items[j];
        if (!token && (name === 'api token' || name === 'agent api' || items[j].getAttribute('data-ocean-api-tab') === '1')) {
          token = items[j];
        }
      }
      if (token && token.getAttribute('data-ocean-api-tab') !== '1') {
        var extra = list.querySelector('[data-ocean-api-tab]');
        if (extra) extra.remove();
        reveal(list, token);
        continue;
      }
      if (!service) continue;
      if (!token) token = makeTab(list, service);
      if (service.nextElementSibling !== token) list.insertBefore(token, service.nextSibling);
      reveal(list, token);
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
    if (document.body) new MutationObserver(schedule).observe(document.body, { childList: true, subtree: true });
    schedule();
  }

  window.OceanAgentSettings = { render: function (container) { render(container, true); } };
  ensureStyle();
  var root = document.getElementById('ocean-agent-root');
  if (root) render(root, true);
  else watchTokenTab();
})();
