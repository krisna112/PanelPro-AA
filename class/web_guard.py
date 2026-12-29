# coding: utf-8
# +-------------------------------------------------------------------
# | Ocean Panel
# +-------------------------------------------------------------------
# Replace the short deny rule on deployed sites with one that hides
# environment files, private keys, and database dumps. A failed web-server
# test restores the previous file. This module does not import the panel.
# +-------------------------------------------------------------------
import os
import re
import shlex
import subprocess
import time

MARKER = 'OCEAN-GUARD'
GITHUB_VERSION_URL = 'https://raw.githubusercontent.com/krisna112/PanelPro-AA/master/class/common.py'
_PANEL_VERSION_RE = re.compile(r"g\.version\s*=\s*'(\d+\.\d+\.\d+)'")
NGINX_GUARD = r"""    # OCEAN-GUARD sensitive files and database dumps
    location ~* (\.user\.ini|\.htaccess|\.htpasswd|\.env.*|\.project|\.bashrc|\.bash_profile|\.bash_logout|\.DS_Store|\.gitignore|\.gitattributes|LICENSE|README\.md|CLAUDE\.md|CHANGELOG\.md|CHANGELOG|CONTRIBUTING\.md|TODO\.md|FAQ\.md|composer\.json|composer\.lock|package(-lock)?\.json|yarn\.lock|pnpm-lock\.yaml|\.\w+~|\.swp|\.swo|\.bak(up)?|\.old|\.tmp|\.temp|\.log|\.sql(\.gz)?|\.sqlite3?|\.dump|docker-compose\.yml|docker\.env|Dockerfile|wp-config\.php|configuration\.php|id_rsa|id_ed25519|\.pem|\.key|application(-\w+)?\.(ya?ml|properties))$
    {
        return 404;
    }

    location ~* /(\.git|\.svn|\.bzr|\.vscode|\.claude|\.idea|\.ssh|\.github|\.npm|\.yarn|\.pnpm|\.cache|\.husky|node_modules|runtime)/ {
        return 404;
    }"""

APACHE_GUARD = r"""    # OCEAN-GUARD sensitive files and database dumps
    <FilesMatch "(?i)(\.user\.ini|\.htaccess|\.htpasswd|\.env.*|\.project|\.bashrc|\.DS_Store|\.gitignore|LICENSE|README\.md|composer\.(json|lock)|package(-lock)?\.json|yarn\.lock|\.bak(up)?|\.old|\.tmp|\.temp|\.log|\.sql(\.gz)?|\.sqlite3?|\.dump|docker-compose\.yml|Dockerfile|wp-config\.php|configuration\.php|id_rsa|id_ed25519|\.pem|\.key)$">
       Order allow,deny
       Deny from all
    </FilesMatch>
    <DirectoryMatch "(?i)/(\.git|\.svn|\.bzr|\.vscode|\.idea|\.ssh|\.github|node_modules)(/|$)">
       Order allow,deny
       Deny from all
    </DirectoryMatch>"""

_NGINX_WEAK = re.compile(
    r"(?m)^[ \t]*location\s+~\s+\^/\(\\.user(?:\\)?\.ini\|\\.htaccess\|\\.git[^)\n]*\)\s*\{[^{}]*return\s+404;\s*\}"
)
_APACHE_WEAK = re.compile(
    r"(?mi)^[ \t]*<Files\s+~\s+\(\\.user(?:\\)?\.ini\|\\.htaccess\|\\.git[^)\n]*\)\$>\s*"
    r"Order\s+allow\s*,\s*deny\s*"
    r"Deny\s+from\s+all\s*"
    r"</Files>"
)
_SKIP_DIRS = {'well-known', 'cert'}
_PANEL_DATA_FILES = {
    'default.db', 'default.db-wal', 'default.db-shm',
    'agent_keys.json', 'agent_api_fail.json', 'admin_path.pl', 'userinfo.json',
}
_SHARE_SUFFIXES = (
    '.sql', '.sql.gz', '.sqlite', '.sqlite3', '.dump', '.db',
    '.pem', '.key', '.p12', '.pfx', '.kdbx',
    '.php.bak', '.php.old', '.php.save', '.php.swp', '.php.orig',
)
_SHARE_NAMES = {
    '.env', '.htpasswd', '.my.cnf', 'my.cnf', '.pgpass', '.netrc',
    'wp-config.php', 'configuration.php', 'id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519',
    'credentials.json', 'secrets.json', 'master.key',
}
NGINX_BIN = '/www/server/nginx/sbin/nginx'
NGINX_CONF = '/www/server/nginx/conf/nginx.conf'
NGINX_PID = '/www/server/nginx/logs/nginx.pid'
NGINX_ERROR_LOG = '/www/server/nginx/logs/error.log'
NGINX_INIT = '/etc/init.d/nginx'
NGINX_LUA_DIRS = ('/www/server/nginx/lib/lua', '/www/server/btwaf', '/www/server/free_waf')
_BACKUP_SUFFIX = '.ocean-guard.bak'
_UPDATE_ARCHIVE = '/tmp/panel.zip'
_LUA_PATH_LINE_RE = re.compile(r'^[ \t]*lua_package_path[ \t]+')
_INCLUDE_PROXY_RE = re.compile(r'^[ \t]*include[ \t]+proxy\.conf[ \t]*;')
_INIT_LUA_SED_RE = re.compile(
    r'(?m)(^[ \t]*fi[ \t]*\r?\n)([ \t]*)sed -i "/lua_package_path/d" /www/server/nginx/conf/nginx\.conf[ \t]*(\r?\n[ \t]*fi[ \t]*$)'
)
_INIT_RELOAD_RE = re.compile(
    r'(?m)^([ \t]*)if ! systemctl is-active --quiet \$BT_UNIT \|\| ! bt_alive; then\r?\n'
    r'[ \t]*bt_restart >/dev/null 2>&1\r?\n'
    r'[ \t]*fi\r?\n'
    r'[ \t]*systemctl reload \$BT_UNIT \|\| \{ echo " failed"; exit 1; \}'
)


def parse_panel_version(text):
    match = _PANEL_VERSION_RE.search(text or '')
    return match.group(1) if match else ''


def github_version(timeout=8):
    """Version published on PanelPro-AA master. Empty when GitHub cannot be read."""
    try:
        import urllib.request
        request = urllib.request.Request(
            GITHUB_VERSION_URL,
            headers={'User-Agent': 'OceanPanel'},
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:
            text = response.read(200000).decode('utf-8', 'replace')
    except Exception:
        return ''
    return parse_panel_version(text)


def apply_ocean_version(update_info):
    """Point the update dialog at the GitHub release instead of the official zip."""
    if not isinstance(update_info, dict):
        return update_info
    remote = github_version()
    if not remote:
        return update_info
    update_info['version'] = remote
    pro = update_info.get('pro')
    if not isinstance(pro, dict):
        pro = {}
    pro['version'] = remote
    update_info['pro'] = pro
    update_info['ocean_version'] = remote
    return update_info


def nginx_guard_for_format():
    """Brace-doubled copy for templates that call str.format."""
    return NGINX_GUARD.replace('{', '{{').replace('}', '}}')


def patch_text(text):
    if not text or MARKER in text:
        return None
    updated, nginx_count = _NGINX_WEAK.subn(lambda _match: NGINX_GUARD, text)
    updated, apache_count = _APACHE_WEAK.subn(lambda _match: APACHE_GUARD, updated)
    if nginx_count or apache_count:
        return updated
    return None


def _read(path):
    with open(path, 'r', encoding='utf-8', errors='replace') as handle:
        return handle.read()


def _write(path, text):
    folder = os.path.dirname(path)
    if folder and not os.path.isdir(folder):
        os.makedirs(folder)
    tmp = path + '.ocean-guard.tmp'
    with open(tmp, 'w', encoding='utf-8', newline='\n') as handle:
        handle.write(text)
    os.replace(tmp, path)


def _under(path, root):
    path = os.path.normcase(os.path.abspath(path))
    root = os.path.normcase(os.path.abspath(root))
    return path == root or path.startswith(root + os.sep)


def _binary(kind):
    if kind == 'nginx':
        path = '/www/server/nginx/sbin/nginx'
    elif kind == 'apache':
        path = '/www/server/apache/bin/apachectl'
    else:
        return None
    return path if os.path.isfile(path) else None


def nginx_test_command(binary=None, conf=None):
    """Same check the panel uses before it will start nginx."""
    binary = binary or NGINX_BIN
    conf = conf or NGINX_CONF
    if conf and os.path.isfile(conf):
        return [binary, '-t', '-c', conf]
    return [binary, '-t']


def nginx_reload_command(binary=None, conf=None):
    """Reload nginx using the panel config path when present."""
    binary = binary or NGINX_BIN
    conf = conf or NGINX_CONF
    if conf and os.path.isfile(conf):
        return [binary, '-c', conf, '-s', 'reload']
    return [binary, '-s', 'reload']


def _run(args, timeout=30):
    proc = subprocess.run(
        args,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
    )
    text = ((proc.stdout or b'') + (proc.stderr or b'')).decode('utf-8', 'replace')
    return proc.returncode, text


def _builtin_test(kind):
    binary = _binary(kind)
    if not binary:
        return True
    try:
        if kind == 'nginx':
            args = nginx_test_command(binary)
        else:
            args = [binary, '-t']
        code, _text = _run(args)
        return code == 0
    except Exception:
        return False


def _builtin_reload(kind):
    if kind == 'nginx':
        binary = NGINX_BIN
        pid = NGINX_PID
        args = nginx_reload_command(binary)
    elif kind == 'apache':
        binary = '/www/server/apache/bin/apachectl'
        pid = '/www/server/apache/logs/httpd.pid'
        args = [binary, 'graceful']
    else:
        return
    if not (os.path.isfile(binary) and os.path.isfile(pid)):
        return
    try:
        subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    except Exception:
        pass


def _log(panel_path, result):
    try:
        folder = os.path.join(panel_path or '/www/server/panel', 'logs')
        if not os.path.isdir(folder):
            return
        path = os.path.join(folder, 'ocean-guard.log')
        recover = result.get('recover') or {}
        line = 'changed=%d restored=%d nginx_running=%s\n' % (
            len(result.get('changed') or []),
            len(result.get('restored') or []),
            '1' if recover.get('running') else '0',
        )
        with open(path, 'a', encoding='utf-8') as handle:
            handle.write(line)
    except Exception:
        pass


def _acquire_lock(panel_path):
    folder = os.path.join(panel_path, 'data')
    try:
        if not os.path.isdir(folder):
            os.makedirs(folder)
        path = os.path.join(folder, 'ocean-guard.lock')
        if os.path.exists(path) and time.time() - os.path.getmtime(path) < 900:
            return None
        if os.path.exists(path):
            os.remove(path)
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        return fd, path
    except OSError:
        return None


def _release_lock(lock):
    if not lock:
        return
    fd, path = lock
    try:
        os.close(fd)
    except OSError:
        pass
    try:
        os.remove(path)
    except OSError:
        pass


def protect_deployed_sites(vhost_root=None, tester=None, reload_cb=None, panel_path=None):
    """Patch existing vhost files. Restore a server's files when its test fails."""
    if panel_path is None:
        panel_path = '/www/server/panel'
    if vhost_root is None:
        vhost_root = os.path.join(panel_path, 'vhost')
    result = {'changed': [], 'restored': [], 'skipped': ''}
    if not os.path.isdir(vhost_root):
        result['skipped'] = 'no-vhost'
        if tester is None:
            result['recover'] = recover_nginx(vhost_root, panel_path=panel_path)
        return result
    lock = _acquire_lock(panel_path)
    if not lock:
        result['skipped'] = 'locked'
        return result
    for kind, folder in (('nginx', 'nginx'), ('apache', 'apache')):
        root = os.path.join(vhost_root, folder)
        changed = []
        if not os.path.isdir(root):
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [name for name in dirnames if name not in _SKIP_DIRS]
            for name in filenames:
                if not name.endswith('.conf') or name.endswith('.ocean-guard.bak'):
                    continue
                path = os.path.join(dirpath, name)
                try:
                    if os.path.getsize(path) > 1500000:
                        continue
                    original = _read(path)
                except OSError:
                    continue
                updated = patch_text(original)
                if not updated or updated == original:
                    continue
                try:
                    _write(path + '.ocean-guard.bak', original)
                    _write(path, updated)
                except OSError:
                    continue
                changed.append((path, original))
        if not changed:
            continue
        if tester is None:
            ok = _builtin_test(kind)
        else:
            ok = bool(tester(kind))
        if not ok:
            for path, original in changed:
                try:
                    _write(path, original)
                except OSError:
                    pass
            result['restored'].extend([path for path, _original in changed])
            continue
        result['changed'].extend([path for path, _original in changed])
        try:
            if reload_cb:
                reload_cb(kind)
            elif tester is None:
                _builtin_reload(kind)
        except Exception:
            pass
    if tester is None:
        try:
            result['recover'] = recover_nginx(vhost_root, panel_path=panel_path)
        except Exception as exc:
            result['recover'] = {'running': False, 'started': False, 'restored': [], 'detail': str(exc)}
    _release_lock(lock)
    _log(panel_path, result)
    return result


def _nginx_running():
    if _pid_file_running():
        return True
    if not os.path.isdir('/proc') or not os.path.isfile(NGINX_BIN):
        return False
    needle = NGINX_BIN.encode('utf-8')
    try:
        names = os.listdir('/proc')
    except OSError:
        return False
    for name in names:
        if not name.isdigit():
            continue
        try:
            raw = open(os.path.join('/proc', name, 'cmdline'), 'rb').read()
        except OSError:
            continue
        if needle in raw.replace(b'\x00', b' '):
            return True
    return False


def _pid_file_running():
    if not os.path.isfile(NGINX_PID):
        return False
    try:
        pid = int(open(NGINX_PID, 'r', encoding='utf-8', errors='replace').read().strip().split()[0])
    except (OSError, ValueError, IndexError):
        return False
    if pid <= 0 or not os.path.isdir('/proc/%d' % pid):
        return False
    try:
        raw = open('/proc/%d/cmdline' % pid, 'rb').read()
    except OSError:
        return False
    return b'nginx' in raw


def _error_log_tail(limit=20):
    if not os.path.isfile(NGINX_ERROR_LOG):
        return ''
    try:
        with open(NGINX_ERROR_LOG, 'r', encoding='utf-8', errors='replace') as handle:
            lines = handle.readlines()
    except OSError:
        return ''
    return ''.join(lines[-limit:]).strip()[-1800:]


def _iter_guard_backups(folder):
    if not folder or not os.path.isdir(folder):
        return
    for dirpath, dirnames, filenames in os.walk(folder):
        dirnames[:] = [name for name in dirnames if name not in _SKIP_DIRS]
        for name in filenames:
            if not name.endswith('.conf' + _BACKUP_SUFFIX):
                continue
            bak = os.path.join(dirpath, name)
            conf = bak[:-len(_BACKUP_SUFFIX)]
            if os.path.isfile(conf):
                yield conf, bak


def restore_guard_backups(vhost_root, tester, kind='nginx'):
    """Copy guard backups back when the live nginx test fails.

    The backup file is kept. If the test still fails, the previous text is
    written back so an unrelated error is not hidden.
    """
    if not callable(tester):
        return []
    try:
        if tester():
            return []
    except Exception:
        return []
    folder = os.path.join(vhost_root, kind) if vhost_root else ''
    snapshots = []
    for conf, bak in _iter_guard_backups(folder):
        try:
            if os.path.getsize(conf) > 1500000 or os.path.getsize(bak) > 1500000:
                continue
            current = _read(conf)
            if MARKER not in current:
                continue
            previous = _read(bak)
            _write(conf, previous)
        except OSError:
            continue
        snapshots.append((conf, current))
    if not snapshots:
        return []
    try:
        ok = bool(tester())
    except Exception:
        ok = False
    if not ok:
        for conf, current in snapshots:
            try:
                _write(conf, current)
            except OSError:
                pass
        return []
    return [conf for conf, _current in snapshots]


def _start_nginx_once():
    if not os.path.isfile(NGINX_BIN):
        return False, 'nginx binary not found'
    if _nginx_running():
        return True, 'already-running'
    if os.path.isfile(NGINX_PID):
        try:
            os.remove(NGINX_PID)
        except OSError:
            pass
    bash = '/bin/bash'
    if not os.path.isfile(bash):
        return False, 'bash not found'
    command = 'ulimit -n 8192; exec %s -c %s' % (shlex.quote(NGINX_BIN), shlex.quote(NGINX_CONF))
    try:
        code, text = _run([bash, '-c', command])
    except Exception as exc:
        return False, str(exc)
    time.sleep(0.4)
    if code == 0 or _nginx_running():
        return True, text.strip()
    detail = text.strip()
    log_tail = _error_log_tail()
    if log_tail and log_tail not in detail:
        detail = (detail + '\n' + log_tail).strip()
    return False, detail or 'nginx did not stay running'


def start_nginx():
    """Start aaPanel nginx directly. systemd's nginx.service often exits after a good test."""
    ok, detail = _start_nginx_once()
    if ok or _nginx_running():
        return True, detail
    if 'No space left on device' in (detail or '') and os.path.isfile(_UPDATE_ARCHIVE):
        try:
            os.remove(_UPDATE_ARCHIVE)
        except OSError:
            return False, detail
        ok, detail = _start_nginx_once()
        if ok or _nginx_running():
            return True, detail
    return False, detail


def _active_vhost_lua_paths(vhost_nginx_dir):
    found = []
    if not vhost_nginx_dir or not os.path.isdir(vhost_nginx_dir):
        return found
    for name in sorted(os.listdir(vhost_nginx_dir)):
        if not name.endswith('.conf'):
            continue
        path = os.path.join(vhost_nginx_dir, name)
        if not os.path.isfile(path):
            continue
        try:
            text = _read(path)
        except OSError:
            continue
        for idx, line in enumerate(text.splitlines(), 1):
            if _LUA_PATH_LINE_RE.match(line):
                found.append((path, idx, line.strip()))
    return found


def _find_nginx_lua_dir(lua_dirs=None):
    for cand in (lua_dirs if lua_dirs is not None else NGINX_LUA_DIRS):
        if not cand:
            continue
        if (os.path.isfile(os.path.join(cand, 'resty', 'core.lua'))
                or os.path.isfile(os.path.join(cand, 'resty', 'core', 'init.lua'))):
            return cand
    return None


def _safe_lua_dir(path):
    return bool(path) and not any(ch in path for ch in ('"', "'", '\n', '\r', ';'))


def patch_nginx_init_script(init_script=None, lua_dir=None):
    """Stop /etc/init.d/nginx from dropping lua_package_path when btwaf.conf has none."""
    path = NGINX_INIT if init_script is None else init_script
    if not path or not os.path.isfile(path):
        return False
    try:
        original = _read(path)
    except OSError:
        return False
    updated = original
    if lua_dir and _safe_lua_dir(lua_dir) and '\\' not in lua_dir:
        def _repl_sed(match):
            ind = match.group(2)
            return (
                match.group(1)
                + ind + 'if grep -qsE "^[[:space:]]*lua_package_path[[:space:]]" '
                + '/www/server/panel/vhost/nginx/btwaf.conf /www/server/panel/vhost/nginx/free_waf.conf; then\n'
                + ind + '\tsed -i "/lua_package_path/d" /www/server/nginx/conf/nginx.conf\n'
                + ind + 'elif ! grep -qsE "^[[:space:]]*lua_package_path[[:space:]]" /www/server/nginx/conf/nginx.conf; then\n'
                + ind + '\tsed -i \'/include proxy\\.conf;/a \\        lua_package_path "' + lua_dir + '/?.lua;;";\' /www/server/nginx/conf/nginx.conf\n'
                + ind + 'fi'
                + match.group(3)
            )
        updated, _n_sed = _INIT_LUA_SED_RE.subn(_repl_sed, updated, count=1)

    def _repl_reload(match):
        ind = match.group(1)
        return (
            ind + 'if ! systemctl is-active --quiet $BT_UNIT || ! bt_alive; then\n'
            + ind + '\tbt_restart || { echo " failed"; exit 1; }\n'
            + ind + 'else\n'
            + ind + '\tsystemctl reload $BT_UNIT || { echo " failed"; exit 1; }\n'
            + ind + 'fi'
        )
    updated, _n_rel = _INIT_RELOAD_RE.subn(_repl_reload, updated, count=1)
    if updated == original:
        return False
    try:
        mode = os.stat(path).st_mode & 0o777
        bak = path + _BACKUP_SUFFIX
        if not os.path.exists(bak):
            _write(bak, original)
        _write(path, updated)
        os.chmod(path, mode)
    except OSError:
        return False
    return True


def repair_nginx_lua_path(vhost_root=None, nginx_conf=None, init_script=None, lua_dirs=None, tester=None):
    """Restore lua_package_path in nginx.conf when OpenResty fails to load resty.core."""
    info = {'repaired': False, 'reason': '', 'lua_dir': '', 'init_patched': False}
    conf_path = NGINX_CONF if nginx_conf is None else nginx_conf
    if not conf_path or not os.path.isfile(conf_path):
        info['reason'] = 'nginx-conf-missing'
        return info
    vhost_nginx = os.path.join(vhost_root, 'nginx') if vhost_root else ''
    if _active_vhost_lua_paths(vhost_nginx):
        info['reason'] = 'active-vhost-lua-path'
        return info
    lua_dir = _find_nginx_lua_dir(lua_dirs)
    if not lua_dir or not _safe_lua_dir(lua_dir):
        info['reason'] = 'resty-core-not-found'
        return info
    info['lua_dir'] = lua_dir
    try:
        original = _read(conf_path)
    except OSError:
        info['reason'] = 'nginx-conf-unreadable'
        return info

    target_line = '        lua_package_path "{}/?.lua;;";'.format(lua_dir)
    lines = original.splitlines()
    existing = [ln for ln in lines if _LUA_PATH_LINE_RE.match(ln)]
    has_target = any((lua_dir + '/?.lua') in ln for ln in existing)
    if has_target and len(existing) == 1:
        info['init_patched'] = patch_nginx_init_script(init_script, lua_dir)
        info['reason'] = 'already-configured'
        return info

    kept = [ln for ln in lines if not _LUA_PATH_LINE_RE.match(ln)]
    out = []
    inserted = False
    for ln in kept:
        out.append(ln)
        if not inserted and _INCLUDE_PROXY_RE.match(ln):
            out.append(target_line)
            inserted = True
    if not inserted:
        info['reason'] = 'include-proxy-not-found'
        return info
    updated = '\n'.join(out) + '\n'
    try:
        bak = conf_path + _BACKUP_SUFFIX
        if not os.path.exists(bak):
            _write(bak, original)
        _write(conf_path, updated)
    except OSError:
        info['reason'] = 'nginx-conf-write-failed'
        return info

    if callable(tester):
        try:
            ok = bool(tester())
        except Exception:
            ok = False
        if not ok:
            try:
                _write(conf_path, original)
            except OSError:
                pass
            info['reason'] = 'config-test-failed'
            return info

    info['init_patched'] = patch_nginx_init_script(init_script, lua_dir)
    info['repaired'] = True
    info['reason'] = 'ok'
    return info


def recover_nginx(vhost_root=None, panel_path=None, tester=None, starter=None, lua_repair=None):
    """Restore a broken guard or missing lua_package_path if needed, then start nginx."""
    if panel_path is None:
        panel_path = '/www/server/panel'
    if vhost_root is None:
        vhost_root = os.path.join(panel_path, 'vhost')
    result = {'running': False, 'started': False, 'restored': [], 'detail': ''}

    def builtin_tester():
        if not os.path.isfile(NGINX_BIN):
            result['detail'] = 'nginx binary not found'
            return False
        try:
            code, text = _run(nginx_test_command())
        except Exception as exc:
            result['detail'] = str(exc)
            return False
        result['detail'] = text.strip()[-1800:]
        return code == 0

    if tester is None:
        if not os.path.isfile(NGINX_BIN):
            result['detail'] = 'nginx binary not found'
            return result
        tester = builtin_tester
    result['restored'] = restore_guard_backups(vhost_root, tester)
    try:
        ok = bool(tester())
    except Exception as exc:
        result['detail'] = str(exc)
        return result
    if not ok:
        if not result['detail']:
            result['detail'] = 'nginx configuration test failed'
        log_tail = _error_log_tail()
        if log_tail and log_tail not in result['detail']:
            result['detail'] = (result['detail'] + '\n' + log_tail).strip()[-1800:]
        return result

    def _attempt_start():
        if starter is None:
            if _nginx_running():
                return True, 'already-running'
            return start_nginx()
        return starter()

    try:
        started, detail = _attempt_start()
    except Exception as exc:
        result['detail'] = str(exc)
        return result
    result['started'] = bool(started)
    result['running'] = bool(started) or _nginx_running()
    if detail and detail != 'already-running':
        result['detail'] = detail[-1800:]

    if not result['running'] and 'resty.core' in (result.get('detail') or ''):
        repair = None
        if lua_repair is not None:
            try:
                repair = lua_repair()
            except Exception as exc:
                result['detail'] = ((result.get('detail') or '') + '\n' + str(exc)).strip()[-1800:]
        elif starter is None:
            try:
                repair = repair_nginx_lua_path(vhost_root=vhost_root, tester=tester)
            except Exception as exc:
                result['detail'] = ((result.get('detail') or '') + '\n' + str(exc)).strip()[-1800:]
        if isinstance(repair, dict):
            result['lua_repair'] = repair
            if repair.get('repaired'):
                try:
                    ok = bool(tester())
                except Exception as exc:
                    result['detail'] = ((result.get('detail') or '') + '\n' + str(exc)).strip()[-1800:]
                    ok = False
                if ok:
                    try:
                        started, detail = _attempt_start()
                    except Exception as exc:
                        result['detail'] = ((result.get('detail') or '') + '\n' + str(exc)).strip()[-1800:]
                        return result
                    result['started'] = bool(started)
                    result['running'] = bool(started) or _nginx_running()
                    if detail and detail != 'already-running':
                        result['detail'] = detail[-1800:]

    if not result['running']:
        log_tail = _error_log_tail()
        if log_tail and log_tail not in (result['detail'] or ''):
            result['detail'] = ((result['detail'] or '') + '\n' + log_tail).strip()[-1800:]
    return result


def _panel_roots(panel_path):
    roots = []
    for path in (panel_path, '/www/server/panel'):
        if path and os.path.isdir(path):
            real = os.path.realpath(path)
            if real not in roots:
                roots.append(real)
    return roots


def _sensitive_share_name(name):
    base = os.path.basename(str(name)).lower()
    if base.endswith('.oceanbak'):
        base = base[:-len('.oceanbak')]
    if base in _SHARE_NAMES or base.startswith('.env'):
        return True
    return any(base.endswith(suffix) for suffix in _SHARE_SUFFIXES)


def download_blocked(filename, panel_path=None, mysql_roots=None):
    """Block a logged-in download of the panel database, key store, or MySQL files."""
    if not filename:
        return True
    try:
        real = os.path.realpath(filename)
    except Exception:
        return True
    base = os.path.basename(real).lower()
    for root in _panel_roots(panel_path):
        data_root = os.path.join(root, 'data')
        ssl_root = os.path.join(root, 'ssl')
        if os.path.isdir(data_root) and _under(real, data_root):
            relative = os.path.relpath(real, data_root).replace('\\', '/').lower()
            if base in _PANEL_DATA_FILES or base.endswith('.db') or base.startswith('sess'):
                return True
            if relative == 'session' or relative.startswith('session/'):
                return True
        if os.path.isdir(ssl_root) and _under(real, ssl_root):
            if base.endswith('.key') or 'private' in base:
                return True
    if mysql_roots is None:
        mysql_roots = ('/www/server/data', '/www/server/mysql', '/www/server/redis')
    for root in mysql_roots:
        if root and os.path.isdir(root) and _under(real, os.path.realpath(root)):
            return True
    return False


def share_blocked(filename):
    """Block an unauthenticated share link from sending a secret or a dump."""
    if not filename:
        return True
    if _sensitive_share_name(filename):
        return True
    return download_blocked(filename)
