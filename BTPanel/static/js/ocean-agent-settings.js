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

  function onSettings() {
    return /\/config(\/|$)/.test(location.pathname);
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
      '.ocean-agent-btn{position:fixed;right:22px;bottom:22px;z-index:200000;border:0;border-radius:999px;',
      'background:#0f766e;color:#fff;font:600 14px/1.2 "Segoe UI",sans-serif;padding:12px 16px;cursor:pointer;',
      'box-shadow:0 8px 24px rgba(15,118,110,.35)}',
      '.ocean-agent-overlay{position:fixed;inset:0;z-index:200001;background:rgba(15,23,42,.45);',
      'display:flex;align-items:flex-start;justify-content:center;overflow:auto;padding:28px 16px}',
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
    titles.appendChild(el('h2', '', 'Agent API'));
    titles.appendChild(el('p', '', 'Kunci untuk menyuruh AI memeriksa deploy, folder web, dan memperbaiki situs di server ini.'));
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
    var create = el('button', 'ocean-agent-primary', 'Buat kunci API');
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

  function openOverlay() {
    var old = document.getElementById('ocean-agent-overlay');
    if (old) old.remove();
    var overlay = el('div', 'ocean-agent-overlay');
    overlay.id = 'ocean-agent-overlay';
    overlay.addEventListener('click', function (event) {
      if (event.target === overlay) overlay.remove();
    });
    document.body.appendChild(overlay);
    render(overlay, false);
  }

  function ensureButton() {
    if (document.getElementById('ocean-agent-btn')) return;
    var button = el('button', 'ocean-agent-btn', 'Agent API');
    button.id = 'ocean-agent-btn';
    button.type = 'button';
    button.onclick = openOverlay;
    document.body.appendChild(button);
  }

  function sync() {
    if (window.__oceanAgentAlways) return;
    if (onSettings()) ensureButton();
    else {
      var button = document.getElementById('ocean-agent-btn');
      if (button) button.remove();
    }
  }

  ensureStyle();
  var root = document.getElementById('ocean-agent-root');
  if (root && window.__oceanAgentAlways) {
    render(root, true);
    return;
  }
  var push = history.pushState;
  var replace = history.replaceState;
  history.pushState = function () {
    var result = push.apply(this, arguments);
    setTimeout(sync, 0);
    return result;
  };
  history.replaceState = function () {
    var result = replace.apply(this, arguments);
    setTimeout(sync, 0);
    return result;
  };
  window.addEventListener('popstate', sync);
  setInterval(sync, 1500);
  sync();
})();
