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


def _builtin_test(kind):
    binary = _binary(kind)
    if not binary:
        return True
    try:
        proc = subprocess.run(
            [binary, '-t'],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
        )
        return proc.returncode == 0
    except Exception:
        return False


def _builtin_reload(kind):
    if kind == 'nginx':
        binary = '/www/server/nginx/sbin/nginx'
        pid = '/www/server/nginx/logs/nginx.pid'
        args = [binary, '-s', 'reload']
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
        line = 'changed=%d restored=%d\n' % (len(result.get('changed') or []), len(result.get('restored') or []))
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
    _release_lock(lock)
    _log(panel_path, result)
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
