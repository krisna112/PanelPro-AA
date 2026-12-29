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
      '.ocean-agent-panel{width:min(860px,100%);background:#fff;color:#142033;border-radius:16px;',
      'box-shadow:0 20px 60px rgba(15,23,42,.25);font:14px/1.5 "Segoe UI",sans-serif}',
      '.ocean-agent-head{display:flex;justify-content:space-between;gap:12px;padding:20px 22px 8px}',
      '.ocean-agent-head h2{margin:0;font-size:22px}',
      '.ocean-agent-head p{margin:4px 0 0;color:#526074}',
      '.ocean-agent-x{border:0;background:#eef2f6;border-radius:8px;padding:6px 10px;cursor:pointer}',
      '.ocean-agent-body{padding:8px 22px 22px}',
      '.ocean-agent-note{background:#f4fbfa;border:1px solid #cce8e4;border-radius:12px;padding:12px 14px;margin:0 0 14px}',
      '.ocean-agent-error{background:#fff1f2;color:#9f1239;border-radius:10px;padding:10px 12px;margin:0 0 12px}',
      '.ocean-agent-key{border:1px solid #e4e9f0;border-radius:12px;padding:12px;margin:0 0 10px}',
      '.ocean-agent-key b{font-size:15px}',
      '.ocean-agent-meta{color:#64748b;font-size:12px;margin-top:4px}',
      '.ocean-agent-row{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px}',
      '.ocean-agent-form{display:grid;gap:10px;margin-top:16px}',
      '.ocean-agent-form input[type=text]{width:100%;box-sizing:border-box;border:1px solid #d5deea;',
      'border-radius:10px;padding:10px 12px;font:inherit}',
      '.ocean-agent-scopes{display:grid;grid-template-columns:1fr 1fr;gap:8px}',
      '.ocean-agent-scopes label{border:1px solid #e4e9f0;border-radius:10px;padding:8px 10px;display:block}',
      '.ocean-agent-scopes small{display:block;color:#64748b}',
      '.ocean-agent-primary,.ocean-agent-ghost{border:0;border-radius:10px;padding:8px 12px;cursor:pointer;font:inherit}',
      '.ocean-agent-primary{background:#0f766e;color:#fff}',
      '.ocean-agent-ghost{background:#eef2f6;color:#142033}',
      '.ocean-agent-secret{width:100%;box-sizing:border-box;min-height:88px;border:1px solid #d5deea;',
      'border-radius:10px;padding:10px;font:12px/1.45 ui-monospace,Consolas,monospace}',
      '.ocean-agent-inline{color:inherit}',
      '.ocean-agent-inline .ocean-agent-panel{width:100%;max-width:920px;background:transparent;color:inherit;',
      'box-shadow:none;border-radius:0}',
      '.ocean-agent-inline .ocean-agent-head{padding:4px 0 8px}',
      '.ocean-agent-inline .ocean-agent-head h2,.ocean-agent-inline .ocean-agent-head p{color:inherit}',
      '.ocean-agent-inline .ocean-agent-body{padding:0 0 12px}',
      '.ocean-agent-inline .ocean-agent-note,.ocean-agent-inline .ocean-agent-scopes label,',
      '.ocean-agent-inline .ocean-agent-key{background:color-mix(in srgb,currentColor 6%,transparent);',
      'border-color:color-mix(in srgb,currentColor 16%,transparent);color:inherit}',
      '.ocean-agent-inline .ocean-agent-form input[type=text],.ocean-agent-inline .ocean-agent-secret{',
      'background:transparent;color:inherit;border-color:color-mix(in srgb,currentColor 22%,transparent)}',
      '.ocean-agent-inline .ocean-agent-ghost{background:color-mix(in srgb,currentColor 10%,transparent);color:inherit}',
      '.ocean-agent-inline .ocean-agent-meta,.ocean-agent-inline .ocean-agent-scopes small{color:color-mix(in srgb,currentColor 68%,transparent)}',
      '@media(max-width:700px){.ocean-agent-scopes{grid-template-columns:1fr}}'
    ].join('');
    document.head.appendChild(style);
  }

  function render(container, inline) {
    ensureStyle();
    container.innerHTML = '';
    var panel = el('section', 'ocean-agent-panel');
    var head = el('div', 'ocean-agent-head');
    var titles = el('div');
    titles.appendChild(el('h2', '', 'API Token'));
    titles.appendChild(el('p', '', 'Token untuk otomasi panel ini. Buat token, salin sekali, lalu tempel ke alat otomasi.'));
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
    prompt.style.marginTop = '14px';
    prompt.value = fallbackPrompt();
    body.appendChild(prompt);
    var copy = el('button', 'ocean-agent-ghost', 'Salin instruksi untuk AI');
    copy.type = 'button';
    copy.style.marginTop = '8px';
    copy.onclick = function () {
      copyText(prompt.value).then(function () {
        copy.textContent = 'Tersalin';
        setTimeout(function () { copy.textContent = 'Salin instruksi untuk AI'; }, 1200);
      });
    };
    body.appendChild(copy);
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
        list.appendChild(el('div', 'ocean-agent-meta', 'Belum ada kunci. Buat satu kunci, salin, lalu tempel ke AI.'));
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
    service: 1,
    layanan: 1,
    dienst: 1,
    'dịch vụ': 1,
    'сервіси': 1,
    '服务': 1,
    '服務': 1,
    'الخدمة': 1,
    'ບໍລິການ': 1
  };

  function cleanLabel(node) {
    return (node.textContent || '').replace(/\s+/g, ' ').trim();
  }

  function onSettings() {
    return /\/setting(\/|$)/.test(location.pathname);
  }

  function nextMenuItem(node) {
    var next = node.nextElementSibling;
    while (next && !(next.classList && next.classList.contains('menu-item'))) next = next.nextElementSibling;
    return next;
  }

  function restoreTokenPage(list) {
    var page = list && list.closest ? list.closest('.p-16px') : null;
    if (!page) page = document.querySelector('.p-16px');
    if (!page) return;
    var hidden = page.querySelectorAll('[data-ocean-token-hidden]');
    for (var i = 0; i < hidden.length; i++) {
      hidden[i].style.display = hidden[i].getAttribute('data-ocean-token-hidden');
      hidden[i].removeAttribute('data-ocean-token-hidden');
    }
    var host = document.getElementById('ocean-api-token-host');
    if (host) host.style.display = 'none';
  }

  function showTokenPage(list, tab) {
    var page = list.closest('.p-16px');
    if (!page) return;
    var card = list.closest('.mb-12px');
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
    var items = menuItems(list);
    for (var j = 0; j < items.length; j++) items[j].classList.remove('active');
    tab.classList.add('active');
  }

  function menuItems(list) {
    var found = [];
    var child = list.firstElementChild;
    while (child) {
      if (child.classList && child.classList.contains('menu-item')) found.push(child);
      child = child.nextElementSibling;
    }
    return found;
  }

  function bindTokenList(list) {
    if (list.dataset.oceanTokenBound) return;
    list.dataset.oceanTokenBound = '1';
    list.addEventListener('click', function (event) {
      var item = event.target.closest ? event.target.closest('.menu-item') : null;
      if (!item || item.getAttribute('data-ocean-api-tab') === '1') return;
      restoreTokenPage(list);
    });
  }

  function makeTokenTab(list) {
    var token = document.createElement('div');
    token.className = 'menu-item';
    token.setAttribute('data-ocean-api-tab', '1');
    token.textContent = 'API Token';
    token.addEventListener('click', function (event) {
      event.stopPropagation();
      showTokenPage(list, token);
    });
    return token;
  }

  function placeTokenTab() {
    if (!onSettings()) {
      restoreTokenPage(null);
      return;
    }
    var lists = document.querySelectorAll('.p-16px .menu-list');
    for (var i = 0; i < lists.length; i++) {
      var list = lists[i];
      bindTokenList(list);
      var items = menuItems(list);
      var service = null;
      var token = null;
      for (var j = 0; j < items.length; j++) {
        var label = cleanLabel(items[j]).toLowerCase();
        if (!service && SERVICE_LABELS[label]) service = items[j];
        if (!token && (label === 'agent api' || label === 'api token' || items[j].getAttribute('data-ocean-api-tab') === '1')) {
          token = items[j];
        }
      }
      if (!service) continue;
      if (!token) token = makeTokenTab(list);
      else if (cleanLabel(token) !== 'API Token') token.textContent = 'API Token';
      if (nextMenuItem(service) !== token) list.insertBefore(token, service.nextSibling);
    }
  }

  function watchSettingsTab() {
    var queued = false;
    function schedule() {
      if (queued) return;
      queued = true;
      window.requestAnimationFrame(function () {
        queued = false;
        placeTokenTab();
      });
    }
    if (!window.__oceanTokenHistory) {
      window.__oceanTokenHistory = true;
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
      new MutationObserver(schedule).observe(document.body, { childList: true, subtree: true });
    }
    schedule();
  }

  window.OceanAgentSettings = { render: function (container) { render(container, true); } };
  ensureStyle();
  var root = document.getElementById('ocean-agent-root');
  if (root) render(root, true);
  else watchSettingsTab();
})();
