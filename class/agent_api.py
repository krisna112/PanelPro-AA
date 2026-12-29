# coding: utf-8
# +-------------------------------------------------------------------
# | Ocean Panel Agent API
# +-------------------------------------------------------------------
# Opt-in keys for the panel owner. The plaintext key is shown once and only
# its SHA-256 hash is stored. File actions stay inside web, log, and
# web-server config folders. Secret files and database dumps are refused.
# Terminal is a separate scope and is off unless the owner turns it on.
# +-------------------------------------------------------------------
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import shutil
import threading
import time

DEFAULT_SCOPES = ('files', 'service', 'deploy')
ALL_SCOPES = ('files', 'waf', 'deploy', 'service', 'terminal', 'admin')
KEY_PREFIX = 'opk_'
MAX_KEYS = 20
MAX_READ = 2 * 1024 * 1024
MAX_WRITE = 4 * 1024 * 1024
MAX_LIST = 2000
MAX_OUTPUT = 200000
MAX_COMMAND = 20000
MAX_EXPIRES_DAYS = 3650
LAST_USED_THROTTLE = 30
FAIL_LIMIT = 20
FAIL_LOCK_SECONDS = 3600
SKIP_DIRS = {
    'node_modules', '.git', 'vendor', '__pycache__', 'cache', '.cache',
}
SERVICE_OPS = ('status', 'test', 'reload', 'restart', 'start', 'stop')
_STORE_LOCK = threading.RLock()
_FAIL_LOCK = threading.RLock()
_BLOCKED_ADMIN_METHODS = frozenset({
    'agent_key_list', 'agent_key_create', 'agent_key_revoke',
    'agent_key_set', 'agent_key_update', 'agent_key_regenerate',
    'agent_key_logs', 'agent_key_test',
    'get_token', 'set_token', 'get_tmp_token',
})
_PANEL_MODULES = {
    'config': ('config_v2', 'config'),
    'system': ('system_v2', 'system'),
    'ajax': ('ajax_v2', 'ajax'),
    'data': ('data_v2', 'data'),
    'site': ('panel_site_v2', 'panelSite'),
    'sites': ('sites', 'sites'),
    'panelSite': ('panel_site_v2', 'panelSite'),
    'panel_site': ('panel_site_v2', 'panelSite'),
    'database': ('database_v2', 'database'),
    'ftp': ('ftp_v2', 'ftp'),
    'crontab': ('crontab_v2', 'crontab'),
    'files': ('files_v2', 'files'),
    'firewall': ('firewall_new_v2', 'firewall_new'),
    'firewall_new': ('firewall_new_v2', 'firewall_new'),
    'firewalls': ('firewalls_v2', 'firewalls'),
    'ssl': ('panel_ssl_v2', 'panelSSL'),
    'panelSSL': ('panel_ssl_v2', 'panelSSL'),
    'panel_ssl': ('panel_ssl_v2', 'panelSSL'),
    'ssl_manage': ('ssl_manage', 'ssl_manage'),
    'ssl_info': ('ssl_info', 'ssl_info'),
    'acme': ('acme_v2', 'acme_v2'),
    'acme_v2': ('acme_v2', 'acme_v2'),
    'plugin': ('panel_plugin_v2', 'panelPlugin'),
    'panelPlugin': ('panel_plugin_v2', 'panelPlugin'),
    'panel_plugin': ('panel_plugin_v2', 'panelPlugin'),
    'task': ('panel_task_v2', 'panelTask'),
    'panelTask': ('panel_task_v2', 'panelTask'),
    'panel_task': ('panel_task_v2', 'panelTask'),
    'backup': ('panel_backup_v2', 'panelBackup'),
    'panelBackup': ('panel_backup_v2', 'panelBackup'),
    'panel_backup': ('panel_backup_v2', 'panelBackup'),
    'redirect': ('panel_redirect_v2', 'panelRedirect'),
    'panelRedirect': ('panel_redirect_v2', 'panelRedirect'),
    'panel_redirect': ('panel_redirect_v2', 'panelRedirect'),
    'http_proxy': ('panel_http_proxy_v2', 'panelHttpProxy'),
    'panelHttpProxy': ('panel_http_proxy_v2', 'panelHttpProxy'),
    'panel_http_proxy': ('panel_http_proxy_v2', 'panelHttpProxy'),
    'php': ('panel_php_v2', 'panelPHP'),
    'panelPHP': ('panel_php_v2', 'panelPHP'),
    'panel_php': ('panel_php_v2', 'panelPHP'),
    'monitor': ('monitor_v2', 'monitor'),
    'waf': ('ocean_waf', 'ocean_waf'),
    'ocean_waf': ('ocean_waf', 'ocean_waf'),
    'safe': ('panelSafe', 'panelSafe'),
    'panelSafe': ('panelSafe', 'panelSafe'),
    'san_baseline': ('san_baseline_v2', 'san_baseline'),
    'safe_warning': ('safe_warning', 'safe_warning'),
    'panel_warning': ('panel_warning_v2', 'panelWarning'),
    'panel_push': ('panel_push_v2', 'panelPush'),
    'panel_restore': ('panel_restore_v2', 'panel_restore'),
    'panel_search': ('panelSearchV2', 'panelSearch'),
    'ssh_security': ('ssh_security_v2', 'ssh_security'),
    'site_dir_auth': ('site_dir_auth_v2', 'site_dir_auth'),
    'webserver': ('webserver', 'webserver'),
    'nginx': ('nginx', 'nginx'),
    'apache': ('apache_v2', 'apache'),
    'ols': ('ols', 'ols'),
    'git_tools': ('git_tools_v2', 'git_tools'),
    'git_github': ('git_github', 'git_github'),
    'log_analysis': ('log_analysis_v2', 'log_analysis'),
    'ftp_log': ('ftp_log_v2', 'ftplog'),
    'one_key_wp': ('one_key_wp_v2', 'one_key_wp'),
    'breaking_through': ('breaking_through', 'breaking_through'),
    'file_execute_deny': ('file_execute_deny_v2', 'file_execute_deny'),
    'php_execute_deny': ('php_execute_deny', 'php_execute_deny'),
    'website_auto_index': ('website_auto_index', 'website_auto_index'),
    'webshell_check': ('webshell_check', 'webshell_check'),
    'crontab_ssl': ('crontab_ssl_v2', 'crontab_ssl'),
    'password': ('password_v2', 'password'),
}
_PANEL_LOG_SOURCES = {
    'error': ('panel', 'logs/error.log'),
    'panel': ('panel', 'logs/error.log'),
    'agent_api': ('panel', 'logs/agent_api.log'),
    'ocean_guard': ('panel', 'logs/ocean-guard.log'),
    'task': ('panel', 'logs/task.log'),
    'request': ('panel_latest_request', 'logs/request'),
    'nginx': ('abs', '/www/server/nginx/logs/error.log'),
    'nginx_main': ('abs', '/www/wwwlogs/nginx_error.log'),
    'apache': ('abs', '/www/server/apache/logs/error_log'),
}
HELP = {
    'auth': 'Authorization: Bearer <key>  or  X-Ocean-Key: <key>',
    'method': 'POST /agent  (also POST /v2/agent) with a JSON object',
    'scopes': list(ALL_SCOPES),
    'actions': [
        'help',
        'overview',
        'deploy.check',
        'sites.list',
        'sites.get (name)',
        'databases.list',
        'waf.get_config',
        'waf.get_logs (site, status, keyword, limit)',
        'waf.preview_config (optional rules overrides)',
        'waf.save_rules (rules fields, merge=true to keep existing)',
        'waf.connect_site (site)',
        'waf.enable',
        'waf.disable',
        'waf.block_ip (ip)',
        'waf.unblock_ip (ip)',
        'waf.allow_ip (ip)',
        'waf.unallow_ip (ip)',
        'waf.block_path (path)',
        'waf.unblock_path (path)',
        'waf.block_agent (agent)',
        'waf.unblock_agent (agent)',
        'files.list (path)',
        'files.read (path, max_bytes)',
        'files.write (path, content or content_base64, backup)',
        'files.append (path, content)',
        'files.delete (path, recursive=true for a directory)',
        'files.copy (src, dst, overwrite)',
        'files.move (src, dst, overwrite)',
        'files.mkdir (path)',
        'files.stat (path)',
        'files.search (path, query, limit)',
        'files.chmod (path, mode)',
        'logs.tail (path, lines)',
        'service.status',
        'service.do (name, op, version for php)',
        'terminal.run (command, cwd, timeout)',
        'panel.status (admin scope)',
        'panel.logs (source, lines) (admin scope)',
        'panel.modules (admin scope)',
        'panel.call (module, method, params, version=v2|v1) (admin scope)',
    ],
    'file_roots': [
        '/www/wwwroot',
        '/www/wwwlogs',
        '/www/server/panel/vhost',
        '/www/server/nginx',
        '/www/server/apache',
        '/www/server/php',
        '/usr/local/lsws',
    ],
    'service_names': ['nginx', 'apache', 'openlitespeed', 'mysql', 'redis', 'memcached', 'pure-ftpd', 'php', 'bt'],
    'panel_modules': sorted(_PANEL_MODULES.keys()),
    'panel_log_sources': sorted(_PANEL_LOG_SOURCES.keys()),
    'notes': [
        'Create the key in Settings -> API Token. It is not the legacy MD5 panel API token.',
        'waf.* manages Ocean WAF rules, site connections, and access-log inspection without needing terminal.',
        'files.* stays inside web/log/vhost/web-server folders unless the key has the admin scope.',
        'terminal.run is off unless terminal or admin scope is selected. Standard terminal blocks database clients and secret files.',
        'admin scope gives full panel automation (panel.call, panel.logs, panel.status, unrestricted files, and admin terminal).',
        'Key management (agent_key_* and set_token/get_token) can only be changed while logged in via browser.',
        'The key store (agent_keys.json / agent_api_fail.json) is always protected.',
    ],
}


class AgentError(Exception):
    def __init__(self, message, http_status=400, key_id=''):
        super(AgentError, self).__init__(message)
        self.http_status = http_status
        self.key_id = key_id or ''


def _now():
    return int(time.time())


def _clip(text, limit=MAX_OUTPUT):
    if text is None:
        return ''
    if isinstance(text, bytes):
        text = text.decode('utf-8', 'replace')
    text = str(text)
    if len(text) > limit:
        return text[:limit] + '\n...[truncated]'
    return text


def _hash_key(token):
    return hashlib.sha256(token.encode('utf-8')).hexdigest()


def parse_scopes(value):
    if value is None or value == '':
        return list(DEFAULT_SCOPES)
    if isinstance(value, (list, tuple)):
        items = list(value)
    else:
        text = str(value).strip()
        if text.startswith('['):
            items = json.loads(text)
        else:
            items = text.split(',')
    scopes = []
    for item in items:
        name = str(item).strip().lower()
        if name in ALL_SCOPES and name not in scopes:
            scopes.append(name)
    if not scopes:
        raise AgentError('Choose at least one permission')
    return scopes


def parse_expires_days(value, current_expires=0):
    if value in (None, ''):
        return int(current_expires or 0)
    try:
        days = int(value)
    except Exception:
        raise AgentError('expires_days must be an integer (0 for never)')
    if days < 0 or days > MAX_EXPIRES_DAYS:
        raise AgentError('expires_days must be between 0 and %d' % MAX_EXPIRES_DAYS)
    if days == 0:
        return 0
    return _now() + days * 86400


def parse_ip_allowlist(value):
    if value is None or value == '':
        return []
    if isinstance(value, (list, tuple)):
        raw_items = value
    else:
        raw_items = re.split(r'[\r\n,;]+', str(value))
    cleaned = []
    for item in raw_items:
        rule = str(item or '').strip()
        if not rule:
            continue
        if rule in ('*', 'all'):
            continue
        if '-' in rule:
            parts = rule.split('-')
            if len(parts) != 2:
                raise AgentError('Invalid IP range: %s' % rule)
            try:
                start_ip = ipaddress.ip_address(parts[0].strip())
                end_ip = ipaddress.ip_address(parts[1].strip())
            except ValueError:
                raise AgentError('Invalid IP range: %s' % rule)
            if start_ip.version != end_ip.version or start_ip > end_ip:
                raise AgentError('Invalid IP range: %s' % rule)
            norm = '%s-%s' % (start_ip, end_ip)
        else:
            try:
                norm = str(ipaddress.ip_network(rule, strict=False))
                if '/' not in rule:
                    norm = str(ipaddress.ip_address(rule))
            except ValueError:
                raise AgentError('Invalid IP or CIDR: %s' % rule)
        if norm not in cleaned:
            cleaned.append(norm)
    if len(cleaned) > 50:
        raise AgentError('At most 50 IP allowlist entries per key')
    return cleaned


def ip_allowed(allowlist, client_ip):
    if not allowlist:
        return True
    try:
        client = ipaddress.ip_address(str(client_ip or '').strip())
    except ValueError:
        return False
    for rule in allowlist:
        text = str(rule or '').strip()
        if not text:
            continue
        if text in ('*', 'all'):
            return True
        try:
            if '-' in text:
                start_s, end_s = text.split('-', 1)
                start_ip = ipaddress.ip_address(start_s.strip())
                end_ip = ipaddress.ip_address(end_s.strip())
                if start_ip.version == client.version and start_ip <= client <= end_ip:
                    return True
            else:
                network = ipaddress.ip_network(text, strict=False)
                if client.version == network.version and client in network:
                    return True
        except ValueError:
            continue
    return False


def _clean_note(note):
    text = str(note or '').replace('\r', ' ').replace('\n', ' ').strip()
    text = re.sub(r'\s+', ' ', text)
    if len(text) > 120:
        text = text[:120]
    return text


def command_blocked(command, admin=False):
    text = '' if command is None else str(command)
    if '\x00' in text:
        return 'Invalid command'
    stripped = text.strip()
    if not stripped:
        return 'Empty command'
    if len(stripped) > MAX_COMMAND:
        return 'Command is too long'
    first = stripped.split()[0].lower()
    if first in ('vi', 'vim', 'nano', 'top', 'htop', 'passwd', 'su', 'ssh'):
        return 'Interactive command is not supported. Send a command that exits.'
    if re.search(r'(?:^|&&|\|\||[;|`\n])\s*rm\s+(?:-[^\n]*\s+)*/(?:\s|$|\*)', stripped):
        return 'Refusing to delete the filesystem root'
    lowered = stripped.lower()
    if re.search(r'\bmkfs(?:\.[a-z0-9]+)?\b', lowered):
        return 'Refusing to format a disk'
    if re.search(r'\bdd\b[^\n]*\bof=/dev/', lowered):
        return 'Refusing to write a disk device'
    if ':(){' in stripped.replace(' ', ''):
        return 'Refusing a fork bomb'
    if re.search(r'\b(?:agent_keys\.json|agent_api_fail\.json)\b', lowered):
        return 'Refusing to access the API key store directly'
    if admin:
        return None
    if _database_command(lowered):
        return 'Database clients and export tools are not available in the agent terminal'
    if re.search(
        r'(?:\.env(?:\.\w+)?|wp-config\.php|id_rsa|id_ed25519|\.sql(?:\.gz)?|\.sqlite3?|\.pem|\.p12|agent_keys\.json|default\.db)\b',
        lowered,
    ):
        return 'Refusing a command that names a secret file or database dump'
    return None


def _database_command(text):
    """Block SQL clients without blocking /etc/init.d/mysql restart."""
    cleaned = re.sub(
        r'(?:^|[;&|`\n])\s*\S*/init\.d/\S+\s+(?:start|stop|restart|reload|status)\b',
        ' ',
        text,
    )
    return re.search(
        r'(?:^|[;&|`\n(])\s*(?:sudo\s+)?\S*(?:mysqldump|mariadb-dump|pg_dump(?:all)?|mongodump|mongoexport|sqlite3|sqlcmd|redis-cli|mysql|mariadb|psql|mongo)\b',
        cleaned,
    ) is not None


def _chmod_mode(value):
    text = str(value).strip().lower()
    if not re.match(r'^0?[0-7]{3,4}$', text):
        raise AgentError('mode must be an octal value such as 644 or 755')
    mode = int(text, 8)
    if mode > 0o777:
        raise AgentError('setuid and setgid modes are not allowed')
    return mode


def _atomic_json_write(path, payload):
    folder = os.path.dirname(path)
    if folder and not os.path.isdir(folder):
        os.makedirs(folder, 0o700)
    tmp = '%s.%d.%d.tmp' % (path, os.getpid(), threading.get_ident())
    with open(tmp, 'w', encoding='utf-8') as handle:
        json.dump(payload, handle, indent=2)
        handle.write('\n')
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass


class AgentStore(object):
    def __init__(self, path):
        self.path = path

    def _empty(self):
        return {'version': 1, 'keys': []}

    def load(self):
        with _STORE_LOCK:
            if not os.path.exists(self.path):
                return self._empty()
            try:
                with open(self.path, 'r', encoding='utf-8') as handle:
                    data = json.load(handle)
            except Exception:
                return self._empty()
            if not isinstance(data, dict) or not isinstance(data.get('keys'), list):
                return self._empty()
            data.setdefault('version', 1)
            return data

    def save(self, data):
        with _STORE_LOCK:
            _atomic_json_write(self.path, data)

    def public_row(self, row):
        expires = int(row.get('expires') or 0)
        return {
            'id': row.get('id'),
            'name': row.get('name'),
            'prefix': row.get('prefix'),
            'scopes': row.get('scopes') or [],
            'enabled': bool(row.get('enabled', True)),
            'created': row.get('created') or 0,
            'last_used': row.get('last_used') or 0,
            'expires': expires,
            'expired': bool(expires and expires < _now()),
            'ip_allowlist': list(row.get('ip_allowlist') or []),
            'note': row.get('note') or '',
        }

    def list_public(self):
        return [self.public_row(row) for row in self.load().get('keys', [])]

    def create(self, name, scopes, expires_days=0, ip_allowlist=None, note=''):
        import secrets
        with _STORE_LOCK:
            data = self.load()
            keys = data.get('keys') or []
            if len(keys) >= MAX_KEYS:
                raise AgentError('At most %d agent keys' % MAX_KEYS)
            clean_name = _clean_name(name)
            parsed_scopes = parse_scopes(scopes)
            expires = parse_expires_days(expires_days, 0)
            allowlist = parse_ip_allowlist(ip_allowlist)
            clean_note = _clean_note(note)
            for _ in range(5):
                key_id = secrets.token_hex(4)
                if not any(row.get('id') == key_id for row in keys):
                    break
            else:
                raise AgentError('Could not allocate a key id')
            secret = secrets.token_hex(24)
            token = KEY_PREFIX + key_id + '_' + secret
            row = {
                'id': key_id,
                'name': clean_name,
                'prefix': KEY_PREFIX + key_id,
                'hash': _hash_key(token),
                'scopes': parsed_scopes,
                'enabled': True,
                'created': _now(),
                'last_used': 0,
                'expires': expires,
                'ip_allowlist': allowlist,
                'note': clean_note,
            }
            keys.append(row)
            data['keys'] = keys
            self.save(data)
            public_row = self.public_row(row)
            public_row['key'] = token
            return public_row

    def update(self, key_id, name=None, scopes=None, expires_days=None, ip_allowlist=None, note=None):
        with _STORE_LOCK:
            data = self.load()
            found = None
            for row in data.get('keys', []):
                if row.get('id') == key_id:
                    found = row
                    break
            if not found:
                raise AgentError('Key not found', 404)
            if name is not None:
                found['name'] = _clean_name(name)
            if scopes is not None:
                found['scopes'] = parse_scopes(scopes)
            if expires_days is not None and expires_days != '':
                found['expires'] = parse_expires_days(expires_days, found.get('expires') or 0)
            if ip_allowlist is not None:
                found['ip_allowlist'] = parse_ip_allowlist(ip_allowlist)
            if note is not None:
                found['note'] = _clean_note(note)
            self.save(data)
            return self.public_row(found)

    def regenerate(self, key_id):
        import secrets
        with _STORE_LOCK:
            data = self.load()
            found = None
            for row in data.get('keys', []):
                if row.get('id') == key_id:
                    found = row
                    break
            if not found:
                raise AgentError('Key not found', 404)
            token = KEY_PREFIX + key_id + '_' + secrets.token_hex(24)
            found['hash'] = _hash_key(token)
            found['prefix'] = KEY_PREFIX + key_id
            found['last_used'] = 0
            self.save(data)
            public_row = self.public_row(found)
            public_row['key'] = token
            return public_row

    def revoke(self, key_id):
        with _STORE_LOCK:
            data = self.load()
            kept = [row for row in data.get('keys', []) if row.get('id') != key_id]
            if len(kept) == len(data.get('keys', [])):
                raise AgentError('Key not found', 404)
            data['keys'] = kept
            self.save(data)
            return True

    def set_enabled(self, key_id, enabled):
        with _STORE_LOCK:
            data = self.load()
            found = None
            for row in data.get('keys', []):
                if row.get('id') == key_id:
                    row['enabled'] = bool(enabled)
                    found = row
                    break
            if not found:
                raise AgentError('Key not found', 404)
            self.save(data)
            return self.public_row(found)

    def verify(self, token, client_ip=None):
        token = (token or '').strip()
        if not token.startswith(KEY_PREFIX) or token.count('_') < 2:
            return None
        key_id = token.split('_', 2)[1]
        if not re.match(r'^[0-9a-f]{8}$', key_id):
            return None
        with _STORE_LOCK:
            data = self.load()
            match = None
            for row in data.get('keys', []):
                if row.get('id') == key_id:
                    match = row
                    break
            if not match:
                return None
            digest = _hash_key(token)
            stored = str(match.get('hash') or '')
            if len(stored) != len(digest) or not hmac.compare_digest(stored, digest):
                return None
            if not match.get('enabled', True):
                raise AgentError('This API key is disabled', 403, key_id=key_id)
            expires = int(match.get('expires') or 0)
            if expires and expires < _now():
                raise AgentError('This API key has expired', 403, key_id=key_id)
            allowlist = match.get('ip_allowlist') or []
            if allowlist and not ip_allowed(allowlist, client_ip):
                raise AgentError('Client IP is not allowed for this API key', 403, key_id=key_id)
            now = _now()
            prev = int(match.get('last_used') or 0)
            if not prev or now - prev >= LAST_USED_THROTTLE:
                match['last_used'] = now
                try:
                    self.save(data)
                except Exception:
                    pass
            return dict(match)


def _clean_name(name):
    text = str(name or 'AI').replace('\r', ' ').replace('\n', ' ').strip()
    text = re.sub(r'\s+', ' ', text)
    if not text:
        text = 'AI'
    if len(text) > 40:
        text = text[:40]
    return text


_SENSITIVE_DIRS = {'.ssh', '.gnupg', '.aws'}
_SENSITIVE_NAMES = {
    '.env', '.htpasswd', '.my.cnf', 'my.cnf', '.pgpass', '.netrc',
    'wp-config.php', 'configuration.php',
    'id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519',
    'agent_keys.json', 'agent_api_fail.json', 'default.db',
    'credentials.json', 'secrets.json', 'master.key',
}
_SENSITIVE_SUFFIXES = (
    '.sql', '.sql.gz', '.sqlite', '.sqlite3', '.dump', '.db',
    '.pem', '.key', '.p12', '.pfx', '.kdbx',
    '.php.bak', '.php.old', '.php.save', '.php.swp', '.php.orig',
)


def sensitive_path(path):
    text = str(path or '').replace('\\', '/')
    parts = [part.lower() for part in text.split('/') if part not in ('', '.')]
    if any(part in _SENSITIVE_DIRS for part in parts):
        return True
    base = parts[-1] if parts else ''
    if base.endswith('.oceanbak'):
        base = base[:-len('.oceanbak')]
    if not base:
        return False
    if base in _SENSITIVE_NAMES or base.startswith('.env'):
        return True
    return any(base.endswith(suffix) for suffix in _SENSITIVE_SUFFIXES)


def _ignore_sensitive(directory, names):
    return [name for name in names if sensitive_path(os.path.join(directory, name))]


class PathPolicy(object):
    def __init__(self, roots, denied=None, allow_sensitive=False):
        self.roots = [os.path.abspath(root) for root in roots if root]
        self.denied = [os.path.abspath(path) for path in (denied or []) if path]
        self.allow_sensitive = bool(allow_sensitive)

    def _real(self, path):
        if path is None:
            raise AgentError('Path is required')
        text = str(path).strip()
        if not text or '\x00' in text:
            raise AgentError('Invalid path')
        return os.path.realpath(os.path.expanduser(text))

    def _under(self, path, root):
        path = os.path.normcase(path)
        root = os.path.normcase(root)
        return path == root or path.startswith(root + os.sep)

    def allow(self, path):
        real = self._real(path)
        for denied in self.denied:
            if self._under(real, denied):
                raise AgentError('Path is blocked', 403)
        for root in self.roots:
            if self._under(real, root):
                if not self.allow_sensitive and sensitive_path(real):
                    raise AgentError('Sensitive file is blocked', 403)
                return real
        raise AgentError('Path is outside the web folders this key can manage', 403)

    def is_root(self, real):
        for root in self.roots:
            if self._under(real, root) and os.path.normcase(real) == os.path.normcase(root):
                return True
            if os.path.normcase(os.path.realpath(root)) == os.path.normcase(real):
                return True
        return False


def _stat_row(path):
    st = os.lstat(path)
    kind = 'link' if os.path.islink(path) else 'dir' if os.path.isdir(path) else 'file'
    return {
        'name': os.path.basename(path),
        'path': path,
        'type': kind,
        'size': st.st_size,
        'mtime': int(st.st_mtime),
        'mode': oct(st.st_mode & 0o777),
    }


class FileOps(object):
    def __init__(self, policy):
        self.policy = policy

    def stat(self, path):
        real = self.policy.allow(path)
        if not os.path.lexists(real):
            raise AgentError('Path does not exist', 404)
        return _stat_row(real)

    def list_dir(self, path):
        real = self.policy.allow(path)
        if not os.path.isdir(real) or os.path.islink(real):
            raise AgentError('Not a directory', 400)
        rows = []
        try:
            entries = os.scandir(real)
        except OSError as exc:
            raise AgentError('Cannot read directory: %s' % exc)
        with entries:
            for entry in entries:
                if len(rows) >= MAX_LIST:
                    break
                try:
                    self.policy.allow(entry.path)
                    rows.append(_stat_row(entry.path))
                except AgentError:
                    continue
                except OSError:
                    continue
        rows.sort(key=lambda row: (row['type'] != 'dir', row['name'].lower()))
        return {'path': real, 'items': rows, 'truncated': len(rows) >= MAX_LIST}

    def read(self, path, max_bytes=None):
        real = self.policy.allow(path)
        if not os.path.isfile(real) or os.path.islink(real):
            raise AgentError('Not a file', 400)
        limit = MAX_READ
        if max_bytes:
            try:
                limit = min(MAX_READ, max(1, int(max_bytes)))
            except Exception:
                raise AgentError('max_bytes must be a number')
        with open(real, 'rb') as handle:
            data = handle.read(limit + 1)
        truncated = len(data) > limit
        data = data[:limit]
        try:
            text = data.decode('utf-8')
            if '\x00' in text:
                raise UnicodeError('binary')
            body = {'encoding': 'utf-8', 'content': text}
        except UnicodeError:
            body = {'encoding': 'base64', 'content_base64': base64.b64encode(data).decode('ascii')}
        body.update({'path': real, 'size': os.path.getsize(real), 'truncated': truncated})
        return body

    def write(self, path, content=None, content_base64=None, backup=True, append=False):
        real = self.policy.allow(path)
        parent = os.path.dirname(real)
        if not os.path.isdir(parent):
            raise AgentError('Parent directory does not exist', 404)
        self.policy.allow(parent)
        if content_base64 not in (None, ''):
            try:
                blob = base64.b64decode(content_base64, validate=False)
            except Exception:
                raise AgentError('content_base64 is not valid base64')
        elif content is None:
            raise AgentError('content is required')
        else:
            if not isinstance(content, str):
                raise AgentError('content must be a string. Use content_base64 for binary files')
            blob = content.encode('utf-8')
        if len(blob) > MAX_WRITE:
            raise AgentError('Content is larger than %d bytes' % MAX_WRITE)
        if os.path.isdir(real) and not os.path.islink(real):
            raise AgentError('Path is a directory', 400)
        created = not os.path.lexists(real)
        if backup and not append and os.path.isfile(real):
            shutil.copy2(real, real + '.oceanbak')
        mode = 'ab' if append else 'wb'
        with open(real, mode) as handle:
            handle.write(blob)
        if created:
            try:
                os.chmod(real, 0o644)
            except Exception:
                pass
        return {'path': real, 'size': os.path.getsize(real), 'backup': bool(backup and not append and not created)}

    def append(self, path, content=None, content_base64=None):
        return self.write(path, content, content_base64, False, True)

    def delete(self, path, recursive=False):
        real = self.policy.allow(path)
        if self.policy.is_root(real):
            raise AgentError('Refusing to delete a folder root', 403)
        if not os.path.lexists(real):
            raise AgentError('Path does not exist', 404)
        if os.path.isdir(real) and not os.path.islink(real):
            if not _truthy(recursive):
                raise AgentError('Deleting a directory requires recursive=true', 400)
            shutil.rmtree(real)
            kind = 'dir'
        else:
            os.remove(real)
            kind = 'file'
        return {'path': real, 'deleted': kind}

    def _pair(self, src, dst):
        src_real = self.policy.allow(src)
        if not os.path.lexists(src_real):
            raise AgentError('Source does not exist', 404)
        dst_real = self.policy.allow(dst)
        if self.policy.is_root(dst_real) or self.policy.is_root(src_real):
            raise AgentError('Refusing to copy or move a folder root', 403)
        parent = os.path.dirname(dst_real)
        if not os.path.isdir(parent):
            raise AgentError('Destination directory does not exist', 404)
        self.policy.allow(parent)
        return src_real, dst_real

    def copy(self, src, dst, overwrite=False):
        src_real, dst_real = self._pair(src, dst)
        if os.path.lexists(dst_real) and not _truthy(overwrite):
            raise AgentError('Destination already exists', 400)
        if os.path.isdir(src_real) and not os.path.islink(src_real):
            if os.path.lexists(dst_real):
                if os.path.isdir(dst_real) and not os.path.islink(dst_real):
                    shutil.rmtree(dst_real)
                else:
                    os.remove(dst_real)
            ignore = None if self.policy.allow_sensitive else _ignore_sensitive
            shutil.copytree(src_real, dst_real, symlinks=True, ignore=ignore)
        else:
            if os.path.isdir(dst_real) and not os.path.islink(dst_real):
                raise AgentError('Destination is a directory', 400)
            if os.path.lexists(dst_real):
                os.remove(dst_real)
            shutil.copy2(src_real, dst_real, follow_symlinks=False)
        return {'src': src_real, 'dst': dst_real}

    def move(self, src, dst, overwrite=False):
        src_real, dst_real = self._pair(src, dst)
        if os.path.lexists(dst_real) and not _truthy(overwrite):
            raise AgentError('Destination already exists', 400)
        if os.path.lexists(dst_real):
            if os.path.isdir(dst_real) and not os.path.islink(dst_real):
                shutil.rmtree(dst_real)
            else:
                os.remove(dst_real)
        shutil.move(src_real, dst_real)
        return {'src': src_real, 'dst': dst_real}

    def mkdir(self, path):
        real = self.policy.allow(path)
        os.makedirs(real, 0o755, exist_ok=True)
        return {'path': real}

    def chmod(self, path, mode):
        real = self.policy.allow(path)
        if not os.path.lexists(real):
            raise AgentError('Path does not exist', 404)
        parsed = _chmod_mode(mode)
        os.chmod(real, parsed)
        return {'path': real, 'mode': oct(parsed)}

    def search(self, path, query, limit=50):
        real = self.policy.allow(path)
        query = str(query or '')
        if len(query.strip()) < 2:
            raise AgentError('query must be at least 2 characters')
        if len(query) > 200:
            raise AgentError('query is too long')
        try:
            cap = min(200, max(1, int(limit or 50)))
        except Exception:
            cap = 50
        matches = []
        visited = 0
        for current, dirs, files in os.walk(real):
            kept = []
            for name in dirs:
                if name in SKIP_DIRS or name.startswith('.oceanbak'):
                    continue
                try:
                    self.policy.allow(os.path.join(current, name))
                except AgentError:
                    continue
                kept.append(name)
            dirs[:] = kept
            for name in files:
                if len(matches) >= cap or visited > 5000:
                    return {'path': real, 'matches': matches, 'truncated': True}
                visited += 1
                full = os.path.join(current, name)
                try:
                    self.policy.allow(full)
                except AgentError:
                    continue
                try:
                    if os.path.islink(full) or os.path.getsize(full) > 1024 * 1024:
                        continue
                    with open(full, 'rb') as handle:
                        blob = handle.read()
                except OSError:
                    continue
                try:
                    text = blob.decode('utf-8')
                except UnicodeError:
                    continue
                hit_lines = []
                for number, line in enumerate(text.splitlines(), 1):
                    if query in line:
                        hit_lines.append({'line': number, 'text': _clip(line, 400)})
                        if len(hit_lines) >= 5:
                            break
                if hit_lines:
                    matches.append({'path': full, 'hits': hit_lines})
        return {'path': real, 'matches': matches, 'truncated': False}


def _truthy(value):
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ('1', 'true', 'yes', 'on')


def _is_admin(record):
    return 'admin' in (record.get('scopes') or [])


def _need(record, scope):
    scopes = record.get('scopes') or []
    if 'admin' in scopes or scope in scopes:
        return
    raise AgentError('This API key does not have the %s permission' % scope, 403)


def _run(ctx, command, cwd=None, timeout=30, admin=False):
    reason = command_blocked(command, admin=admin)
    if reason:
        raise AgentError(reason, 403)
    runner = ctx.get('run')
    if not runner:
        raise AgentError('Terminal is not available on this system', 500)
    try:
        timeout = int(timeout or 30)
    except Exception:
        raise AgentError('timeout must be a number')
    max_timeout = 300 if admin else 120
    timeout = max(1, min(max_timeout, timeout))
    if cwd:
        cwd = str(cwd)
        if '\x00' in cwd or '\n' in cwd:
            raise AgentError('Invalid cwd')
        if not os.path.isdir(cwd):
            raise AgentError('cwd does not exist', 404)
    result = runner(command, cwd, timeout)
    if not isinstance(result, dict):
        raise AgentError('Command runner returned an unexpected result', 500)
    return {
        'exit': result.get('exit'),
        'stdout': _clip(result.get('stdout')),
        'stderr': _clip(result.get('stderr')),
        'timed_out': bool(result.get('timed_out')),
    }


def resolve_service(name, op, version, init_dir, layout):
    op = str(op or 'status').strip().lower()
    name = str(name or '').strip().lower()
    if op not in SERVICE_OPS:
        raise AgentError('op must be one of: %s' % ', '.join(SERVICE_OPS))
    if name == 'bt':
        if op not in ('status', 'reload', 'restart'):
            raise AgentError('bt only supports op=status, reload, or restart')
        script = os.path.join(init_dir, 'bt')
        if not os.path.isfile(script):
            raise AgentError('Init script was not found: %s' % script, 404)
        return [{'name': 'bt', 'command': '%s %s' % (script, op)}]
    if name == 'php':
        scripts = _php_scripts(init_dir, version)
        if not scripts:
            raise AgentError('No php-fpm init script was found', 404)
        if op == 'test':
            raise AgentError('php has no config test. Use op=status or op=reload')
        return [{'name': os.path.basename(script), 'command': '%s %s' % (script, op)} for script in scripts]
    mapping = {
        'nginx': 'nginx',
        'apache': 'httpd',
        'openlitespeed': 'lswsctrl',
        'mysql': 'mysqld',
        'redis': 'redis',
        'memcached': 'memcached',
        'pure-ftpd': 'pure-ftpd',
    }
    if name not in mapping:
        raise AgentError('Unknown service. Use nginx, apache, openlitespeed, mysql, redis, memcached, pure-ftpd, php, or bt')
    if name == 'openlitespeed':
        binary = (layout or {}).get('lsws') or '/usr/local/lsws/bin/lswsctrl'
        if op == 'test':
            raise AgentError('openlitespeed test is not available')
        if not os.path.isfile(binary):
            raise AgentError('OpenLiteSpeed control script was not found', 404)
        return [{'name': name, 'command': '%s %s' % (binary, op)}]
    script = os.path.join(init_dir, mapping[name])
    if name == 'mysql' and not os.path.isfile(script):
        script = os.path.join(init_dir, 'mysql')
    if not os.path.isfile(script):
        raise AgentError('Init script was not found: %s' % script, 404)
    if op == 'test':
        if name == 'nginx':
            binary = (layout or {}).get('nginx') or '/www/server/nginx/sbin/nginx'
            return [{'name': name, 'command': '%s -t' % binary}]
        if name == 'apache':
            binary = (layout or {}).get('apache') or '/www/server/apache/bin/apachectl'
            return [{'name': name, 'command': '%s -t' % binary}]
        raise AgentError('This service has no config test')
    return [{'name': name, 'command': '%s %s' % (script, op)}]


def _php_scripts(init_dir, version):
    if version not in (None, ''):
        if not re.match(r'^\d{2}$', str(version)):
            raise AgentError('php version must be two digits, for example 82')
        script = os.path.join(init_dir, 'php-fpm-' + str(version))
        return [script] if os.path.isfile(script) else []
    found = []
    if not os.path.isdir(init_dir):
        return found
    for name in sorted(os.listdir(init_dir)):
        if re.match(r'^php-fpm-\d{2}$', name):
            found.append(os.path.join(init_dir, name))
    return found


class _SimpleArgs(object):
    def __init__(self, data=None):
        self._data = dict(data or {})
        for key, value in self._data.items():
            if isinstance(key, str) and key.isidentifier() and not key.startswith('_'):
                setattr(self, key, value)

    def __contains__(self, key):
        return key in self._data

    def __getitem__(self, key):
        return self._data[key]

    def get(self, key, default=None):
        return self._data.get(key, default)


def _make_panel_args(params):
    if params is None:
        params = {}
    if not isinstance(params, dict):
        raise AgentError('params must be a JSON object')
    try:
        import public
        obj = public.dict_obj()
        for key, value in params.items():
            if isinstance(key, str) and key and not key.startswith('_'):
                obj.set(key, value) if hasattr(obj, 'set') else setattr(obj, key, value)
        return obj
    except Exception:
        return _SimpleArgs(params)


def _json_safe(value):
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.startswith('{') or stripped.startswith('['):
            try:
                return json.loads(stripped)
            except Exception:
                return value
        return value
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    try:
        json.dumps(value)
        return value
    except Exception:
        return _clip(str(value), MAX_OUTPUT)


class Dispatcher(object):
    def __init__(self, policy, context):
        self.files = FileOps(policy)
        self.ctx = context or {}

    def _waf(self):
        provider = self.ctx.get('waf')
        if callable(provider):
            return provider()
        if provider is not None:
            return provider
        return load_ocean_waf()

    def _waf_call(self, method, params=None):
        waf = self._waf()
        if waf is None:
            raise AgentError('Ocean WAF module is not available on this server', 500)
        args = _SimpleArgs(params or {})
        fn = getattr(waf, method, None)
        if not callable(fn):
            raise AgentError('WAF method is not available: %s' % method, 500)
        res = fn(args) if method != 'get_config' else fn()
        if isinstance(res, dict) and res.get('status') is False:
            raise AgentError(str(res.get('msg') or 'WAF operation failed'), 400)
        return res

    def _waf_rules_dict(self):
        cfg = self._waf_call('get_config')
        data = cfg.get('data') if isinstance(cfg, dict) else {}
        rules = data.get('rules') if isinstance(data, dict) else {}
        return dict(rules or {})

    def _waf_mutate_list(self, field, value, add=True):
        item = str(value or '').strip()
        if not item:
            raise AgentError('%s value is required' % field)
        rules = self._waf_rules_dict()
        current = list(rules.get(field) or [])
        if add:
            if item not in current:
                current.append(item)
        else:
            current = [x for x in current if x != item]
        rules[field] = current
        return self._waf_call('save_rules', rules)

    def dispatch(self, record, body):
        if not isinstance(body, dict):
            raise AgentError('JSON object is required')
        action = str(body.get('action') or 'help').strip()
        if action in ('help', ''):
            return dict(HELP)
        if action == 'overview':
            return self.ctx.get('overview', lambda: {})()
        if action == 'deploy.check':
            _need(record, 'deploy')
            return self.ctx.get('deploy_check', lambda: {})()
        if action == 'sites.list':
            _need(record, 'deploy')
            return {'sites': self.ctx.get('sites', lambda: [])()}
        if action == 'sites.get':
            _need(record, 'deploy')
            return self._site(body.get('name') or body.get('site'))
        if action == 'databases.list':
            _need(record, 'deploy')
            return {'databases': self.ctx.get('databases', lambda: [])()}
        if action == 'waf.get_config':
            _need(record, 'waf')
            return self._waf_call('get_config')
        if action == 'waf.get_logs':
            _need(record, 'waf')
            return self._waf_call('get_logs', {
                'site': body.get('site') or '',
                'status': body.get('status') or '',
                'keyword': body.get('keyword') or '',
                'limit': body.get('limit') or 100,
            })
        if action == 'waf.preview_config':
            _need(record, 'waf')
            rules = body.get('rules') if isinstance(body.get('rules'), dict) else body
            return self._waf_call('preview_config', rules)
        if action == 'waf.save_rules':
            _need(record, 'waf')
            incoming = body.get('rules') if isinstance(body.get('rules'), dict) else body
            if _truthy(body.get('merge', False)):
                merged = self._waf_rules_dict()
                for key in list(merged.keys()):
                    if key in incoming:
                        merged[key] = incoming[key]
                payload = merged
            else:
                payload = dict(incoming)
            return self._waf_call('save_rules', payload)
        if action == 'waf.connect_site':
            _need(record, 'waf')
            site = str(body.get('site') or body.get('name') or '').strip()
            if not site:
                raise AgentError('site is required')
            return self._waf_call('connect_site', {'site': site})
        if action in ('waf.enable', 'waf.disable'):
            _need(record, 'waf')
            rules = self._waf_rules_dict()
            rules['enabled'] = (action == 'waf.enable')
            return self._waf_call('save_rules', rules)
        if action in ('waf.block_ip', 'waf.unblock_ip'):
            _need(record, 'waf')
            return self._waf_mutate_list('blocked_ips', body.get('ip'), add=(action == 'waf.block_ip'))
        if action in ('waf.allow_ip', 'waf.unallow_ip'):
            _need(record, 'waf')
            return self._waf_mutate_list('allowed_ips', body.get('ip'), add=(action == 'waf.allow_ip'))
        if action in ('waf.block_path', 'waf.unblock_path'):
            _need(record, 'waf')
            return self._waf_mutate_list('blocked_paths', body.get('path'), add=(action == 'waf.block_path'))
        if action in ('waf.block_agent', 'waf.unblock_agent'):
            _need(record, 'waf')
            return self._waf_mutate_list('blocked_agents', body.get('agent'), add=(action == 'waf.block_agent'))
        if action == 'files.list':
            _need(record, 'files')
            return self.files.list_dir(body.get('path'))
        if action == 'files.read':
            _need(record, 'files')
            return self.files.read(body.get('path'), body.get('max_bytes'))
        if action == 'files.write':
            _need(record, 'files')
            backup = True if 'backup' not in body else _truthy(body.get('backup'))
            return self.files.write(body.get('path'), body.get('content'), body.get('content_base64'), backup, False)
        if action == 'files.append':
            _need(record, 'files')
            return self.files.write(body.get('path'), body.get('content'), body.get('content_base64'), False, True)
        if action == 'files.delete':
            _need(record, 'files')
            return self.files.delete(body.get('path'), body.get('recursive'))
        if action == 'files.copy':
            _need(record, 'files')
            return self.files.copy(body.get('src'), body.get('dst'), body.get('overwrite'))
        if action == 'files.move':
            _need(record, 'files')
            return self.files.move(body.get('src'), body.get('dst'), body.get('overwrite'))
        if action == 'files.mkdir':
            _need(record, 'files')
            return self.files.mkdir(body.get('path'))
        if action == 'files.stat':
            _need(record, 'files')
            return self.files.stat(body.get('path'))
        if action == 'files.search':
            _need(record, 'files')
            return self.files.search(body.get('path'), body.get('query') or body.get('q'), body.get('limit'))
        if action == 'files.chmod':
            _need(record, 'files')
            return self.files.chmod(body.get('path'), body.get('mode'))
        if action == 'logs.tail':
            scopes = record.get('scopes') or []
            if 'admin' not in scopes and 'files' not in scopes and 'deploy' not in scopes:
                raise AgentError('This API key does not have the files or deploy permission', 403)
            return self._tail(body.get('path'), body.get('lines'))
        if action == 'service.status':
            _need(record, 'service')
            return self.ctx.get('service_status', lambda: {'services': []})()
        if action == 'service.do':
            _need(record, 'service')
            return self._service(body, admin=_is_admin(record))
        if action == 'terminal.run':
            _need(record, 'terminal')
            return _run(
                self.ctx,
                body.get('command') or body.get('cmd'),
                body.get('cwd'),
                body.get('timeout'),
                admin=_is_admin(record),
            )
        if action == 'panel.status':
            _need(record, 'admin')
            return self.ctx.get('panel_status', lambda: self.ctx.get('overview', lambda: {})())()
        if action == 'panel.logs':
            _need(record, 'admin')
            fn = self.ctx.get('panel_logs', read_panel_log)
            return fn(body.get('source') or 'error', body.get('lines') or 120)
        if action == 'panel.modules':
            _need(record, 'admin')
            return {
                'modules': sorted(_PANEL_MODULES.keys()),
                'blocked_methods': sorted(_BLOCKED_ADMIN_METHODS),
            }
        if action == 'panel.call':
            _need(record, 'admin')
            fn = self.ctx.get('panel_call', call_panel_module)
            return fn(
                body.get('module'),
                body.get('method'),
                body.get('params') or {},
                body.get('version') or 'v2',
            )
        raise AgentError('Unknown action. POST {"action":"help"} to list actions', 404)

    def _site(self, name):
        wanted = str(name or '').strip().lower()
        if not wanted:
            raise AgentError('name is required')
        for site in self.ctx.get('sites', lambda: [])():
            if str(site.get('name', '')).lower() == wanted:
                return {'site': site}
        raise AgentError('Site not found', 404)

    def _tail(self, path, lines):
        real = self.files.policy.allow(path)
        if not os.path.isfile(real):
            raise AgentError('Log file does not exist', 404)
        try:
            count = min(1000, max(1, int(lines or 200)))
        except Exception:
            count = 200
        with open(real, 'rb') as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - 512000))
            blob = handle.read()
        text = blob.decode('utf-8', 'replace').splitlines()
        return {'path': real, 'lines': text[-count:]}

    def _service(self, body, admin=False):
        init_dir = self.ctx.get('init_dir') or '/etc/init.d'
        jobs = resolve_service(body.get('name'), body.get('op') or body.get('operation'), body.get('version'), init_dir, self.ctx.get('layout'))
        results = []
        for job in jobs:
            ran = _run(self.ctx, job['command'], None, body.get('timeout') or 60, admin=admin)
            ran['name'] = job['name']
            ran['command'] = job['command']
            results.append(ran)
        return {'results': results}


def run_shell(command, cwd, timeout):
    import subprocess
    try:
        proc = subprocess.run(
            command,
            shell=True,
            cwd=cwd or None,
            timeout=timeout,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            executable='/bin/bash' if os.path.exists('/bin/bash') else None,
        )
        return {
            'exit': proc.returncode,
            'stdout': proc.stdout.decode('utf-8', 'replace'),
            'stderr': proc.stderr.decode('utf-8', 'replace'),
            'timed_out': False,
        }
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout or b''
        err = exc.stderr or b''
        return {
            'exit': None,
            'stdout': out.decode('utf-8', 'replace') if isinstance(out, bytes) else str(out),
            'stderr': err.decode('utf-8', 'replace') if isinstance(err, bytes) else str(err),
            'timed_out': True,
        }


def panel_path():
    try:
        import public
        return public.get_panel_path()
    except Exception:
        return '/www/server/panel'


def store_path():
    return os.path.join(panel_path(), 'data', 'agent_keys.json')


def fail_path():
    return os.path.join(panel_path(), 'data', 'agent_api_fail.json')


def default_roots():
    roots = [
        '/www/wwwroot',
        '/www/wwwlogs',
        '/www/server/panel/vhost',
        '/www/server/nginx',
        '/www/server/apache',
        '/www/server/php',
        '/usr/local/lsws',
    ]
    try:
        import public
        extra = public.get_site_path()
        if extra:
            roots.append(extra)
    except Exception:
        pass
    return roots


def denied_paths():
    panel = panel_path()
    names = ('data', 'config', 'class', 'class_v2', 'BTPanel', 'logs', 'pyenv', 'ssl', 'install', 'script')
    return [os.path.join(panel, name) for name in names]


def admin_denied_paths():
    return [store_path(), fail_path()]


def load_ocean_waf():
    try:
        import ocean_waf
        return ocean_waf.ocean_waf()
    except Exception:
        pass
    try:
        import importlib.util
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'ocean_waf.py')
        if not os.path.isfile(path):
            return None
        spec = importlib.util.spec_from_file_location('ocean_waf_agent_bridge', path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod.ocean_waf(panel_path=panel_path())
    except Exception:
        return None


def waf_summary():
    waf = load_ocean_waf()
    if waf is None:
        return {'available': False, 'enabled': False, 'total_rules': 0, 'connected_sites': 0, 'total_sites': 0}
    try:
        cfg = waf.get_config()
        data = cfg.get('data') if isinstance(cfg, dict) else {}
        rules = data.get('rules') or {}
        sites = data.get('sites') or []
        connected = sum(1 for item in sites if isinstance(item, dict) and item.get('connected'))
        return {
            'available': True,
            'enabled': bool(rules.get('enabled')),
            'total_rules': int(data.get('total_rules') or 0),
            'connected_sites': connected,
            'total_sites': len(sites),
            'nginx_running': bool(data.get('nginx_running')),
        }
    except Exception as exc:
        return {'available': True, 'enabled': False, 'error': str(exc), 'total_rules': 0, 'connected_sites': 0, 'total_sites': 0}


def call_panel_module(module_alias, method, params=None, version='v2'):
    alias = str(module_alias or '').strip()
    if alias not in _PANEL_MODULES:
        raise AgentError('Module is not allowed: %s. Call panel.modules to list allowed modules.' % alias, 403)
    fn_name = str(method or '').strip()
    if not re.match(r'^[A-Za-z][A-Za-z0-9_]{0,80}$', fn_name):
        raise AgentError('Invalid method name')
    if fn_name in _BLOCKED_ADMIN_METHODS:
        raise AgentError('API token management cannot be called through panel.call', 403)
    v2_name, v1_name = _PANEL_MODULES[alias]
    candidates = [v1_name, v2_name] if str(version).lower() == 'v1' else [v2_name, v1_name]
    mod = None
    used_name = ''
    last_err = None
    for mod_name in candidates:
        try:
            mod = __import__(mod_name)
            used_name = mod_name
            break
        except Exception as exc:
            last_err = exc
    if mod is None:
        raise AgentError('Could not load panel module %s: %s' % (alias, last_err), 500)
    cls_name_candidates = (used_name, v1_name, v2_name, alias)
    instance = None
    for cls_name in cls_name_candidates:
        attr = getattr(mod, cls_name, None)
        if callable(attr):
            try:
                instance = attr()
                break
            except TypeError:
                continue
    target = instance if instance is not None else mod
    fn = getattr(target, fn_name, None)
    if not callable(fn):
        raise AgentError('Method %s not found on module %s' % (fn_name, used_name), 404)
    args = _make_panel_args(params)
    try:
        result = fn(args)
    except TypeError:
        if not params:
            result = fn()
        else:
            raise
    return {
        'module': used_name,
        'method': fn_name,
        'result': _json_safe(result),
    }


def read_panel_log(source='error', lines=120):
    key = str(source or 'error').strip().lower()
    if key not in _PANEL_LOG_SOURCES:
        raise AgentError('Unknown log source. Choose one of: %s' % ', '.join(sorted(_PANEL_LOG_SOURCES.keys())))
    kind, rel = _PANEL_LOG_SOURCES[key]
    if kind == 'abs':
        path = rel
    elif kind == 'panel_latest_request':
        folder = os.path.join(panel_path(), rel)
        if not os.path.isdir(folder):
            return {'source': key, 'path': '', 'lines': []}
        files = sorted(
            [os.path.join(folder, name) for name in os.listdir(folder) if name.endswith('.json')],
            key=lambda p: os.path.getmtime(p),
        )
        path = files[-1] if files else ''
    else:
        path = os.path.join(panel_path(), rel)
    try:
        count = min(1000, max(1, int(lines or 120)))
    except Exception:
        count = 120
    if not path or not os.path.isfile(path):
        return {'source': key, 'path': path, 'lines': []}
    with open(path, 'rb') as handle:
        handle.seek(0, os.SEEK_END)
        size = handle.tell()
        handle.seek(max(0, size - 512000))
        blob = handle.read()
    text = blob.decode('utf-8', 'replace').splitlines()[-count:]
    return {'source': key, 'path': path, 'lines': text}


def read_audit_logs(key_id='', action='', status='', limit=100):
    path = os.path.join(panel_path(), 'logs', 'agent_api.log')
    if not os.path.isfile(path):
        return []
    try:
        cap = min(300, max(1, int(limit or 100)))
    except Exception:
        cap = 100
    want_key = str(key_id or '').strip()
    want_action = str(action or '').strip().lower()
    want_status = str(status or '').strip().lower()
    rows = []
    try:
        with open(path, 'rb') as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - 512000))
            blob = handle.read()
    except OSError:
        return []
    for line in reversed(blob.decode('utf-8', 'replace').splitlines()):
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if not isinstance(item, dict):
            continue
        if want_key and str(item.get('key') or '') != want_key:
            continue
        if want_action and want_action not in str(item.get('action') or '').lower():
            continue
        if want_status in ('ok', '1', 'true') and not item.get('ok'):
            continue
        if want_status in ('fail', 'error', '0', 'false') and item.get('ok'):
            continue
        rows.append(item)
        if len(rows) >= cap:
            break
    return rows


def legacy_api_summary():
    path = os.path.join(panel_path(), 'config', 'api.json')
    if not os.path.isfile(path):
        return {'open': False, 'ip_count': 0, 'apps_count': 0, 'configured': False}
    try:
        with open(path, 'r', encoding='utf-8') as handle:
            data = json.load(handle)
        ips = [str(x).strip() for x in (data.get('limit_addr') or []) if str(x).strip()]
        apps = data.get('apps') or []
        return {
            'open': bool(data.get('open')),
            'ip_count': len(ips),
            'apps_count': len(apps) if isinstance(apps, list) else 0,
            'configured': bool(data.get('token_crypt') or data.get('token')),
        }
    except Exception:
        return {'open': False, 'ip_count': 0, 'apps_count': 0, 'configured': False}


def _audit(key_id, action, ok, target, ip):
    try:
        folder = os.path.join(panel_path(), 'logs')
        if not os.path.isdir(folder):
            os.makedirs(folder, 0o700)
        path = os.path.join(folder, 'agent_api.log')
        if os.path.exists(path) and os.path.getsize(path) > 2 * 1024 * 1024:
            with open(path, 'rb') as handle:
                handle.seek(-200000, os.SEEK_END)
                tail = handle.read()
            with open(path, 'wb') as handle:
                handle.write(tail)
        line = json.dumps({
            'time': _now(),
            'key': key_id,
            'action': action,
            'ok': bool(ok),
            'target': _clip(target, 180),
            'ip': ip or '',
        }, ensure_ascii=False)
        with open(path, 'a', encoding='utf-8') as handle:
            handle.write(line + '\n')
    except Exception:
        pass


def _target_of(body):
    if not isinstance(body, dict):
        return ''
    for key in ('path', 'src', 'command', 'cmd', 'name'):
        if body.get(key):
            return str(body.get(key))
    return str(body.get('action') or '')


def _client_ip():
    try:
        import public
        return public.GetClientIp()
    except Exception:
        try:
            from flask import request
            return request.remote_addr or ''
        except Exception:
            return ''


def _fail_state():
    with _FAIL_LOCK:
        path = fail_path()
        if not os.path.exists(path):
            return {}
        try:
            with open(path, 'r', encoding='utf-8') as handle:
                data = json.load(handle)
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}


def _save_fail(data):
    with _FAIL_LOCK:
        _atomic_json_write(fail_path(), data)


def check_lock(ip):
    row = _fail_state().get(ip or '') or {}
    until = int(row.get('until') or 0)
    if until and until > _now():
        raise AgentError('Too many failed API key checks. Try again in %d seconds' % (until - _now()), 429)


def mark_fail(ip):
    with _FAIL_LOCK:
        data = _fail_state()
        row = data.get(ip or '') or {'count': 0, 'until': 0}
        if int(row.get('until') or 0) < _now():
            row['count'] = int(row.get('count') or 0) + 1
        if row['count'] >= FAIL_LIMIT:
            row['until'] = _now() + FAIL_LOCK_SECONDS
            row['count'] = 0
        data[ip or ''] = row
        try:
            _save_fail(data)
        except Exception:
            pass


def clear_fail(ip):
    with _FAIL_LOCK:
        data = _fail_state()
        if ip in data:
            data.pop(ip, None)
            try:
                _save_fail(data)
            except Exception:
                pass


def _read_key():
    from flask import request
    header = request.headers.get('Authorization', '') or ''
    if header.lower().startswith('bearer '):
        return header[7:].strip()
    return (request.headers.get('X-Ocean-Key') or '').strip()


def _read_body():
    from flask import request
    content_length = request.content_length or 0
    if content_length > MAX_WRITE + 1024 * 1024:
        raise AgentError('Request body is too large', 413)
    data = {}
    if request.is_json:
        body = request.get_json(silent=True)
        if isinstance(body, dict):
            data.update(body)
        elif body not in (None, ''):
            raise AgentError('JSON object is required')
    elif request.form:
        for key in request.form.keys():
            data[key] = request.form.get(key)
    if not data and request.data:
        try:
            parsed = json.loads(request.data.decode('utf-8'))
        except Exception:
            raise AgentError('JSON object is required')
        if not isinstance(parsed, dict):
            raise AgentError('JSON object is required')
        data = parsed
    for key in request.args.keys():
        if key not in data:
            data[key] = request.args.get(key)
    return data


def _response(http_status, status, message):
    from flask import Response
    payload = {'status': status, 'timestamp': _now(), 'message': message}
    return Response(
        json.dumps(payload, ensure_ascii=False),
        status=http_status,
        mimetype='application/json',
    )


def build_context():
    return {
        'run': run_shell,
        'init_dir': '/etc/init.d',
        'layout': {
            'nginx': '/www/server/nginx/sbin/nginx',
            'apache': '/www/server/apache/bin/apachectl',
            'lsws': '/usr/local/lsws/bin/lswsctrl',
        },
        'overview': overview,
        'sites': list_sites,
        'databases': list_databases,
        'deploy_check': deploy_check,
        'service_status': service_status,
        'waf': load_ocean_waf,
        'panel_status': panel_status,
        'panel_logs': read_panel_log,
        'panel_call': call_panel_module,
    }


def overview():
    info = {'panel_version': '8.29.2', 'time': _now()}
    try:
        from flask import g
        if getattr(g, 'version', None):
            info['panel_version'] = g.version
    except Exception:
        pass
    try:
        import socket
        info['hostname'] = socket.gethostname()
    except Exception:
        info['hostname'] = ''
    info['webserver'] = detect_webserver()
    try:
        usage = shutil.disk_usage('/www' if os.path.isdir('/www') else os.sep)
        info['disk'] = {'path': '/www' if os.path.isdir('/www') else os.sep, 'total': usage.total, 'used': usage.used, 'free': usage.free}
    except Exception as exc:
        info['disk_error'] = str(exc)
    try:
        info['load'] = [round(value, 2) for value in os.getloadavg()]
    except Exception:
        info['load'] = []
    info['waf'] = waf_summary()
    return info


def detect_webserver():
    try:
        import public
        ws = str(public.GetWebServer() or '').strip().lower()
        if ws in ('nginx', 'apache', 'openlitespeed'):
            return ws
    except Exception:
        pass
    if _pid_alive('/www/server/nginx/logs/nginx.pid'):
        return 'nginx'
    if _pid_alive('/www/server/apache/logs/httpd.pid'):
        return 'apache'
    if os.path.exists('/www/server/nginx/sbin/nginx'):
        return 'nginx'
    if os.path.exists('/www/server/apache/bin/apachectl'):
        return 'apache'
    if os.path.exists('/usr/local/lsws/bin/lswsctrl'):
        return 'openlitespeed'
    return 'unknown'


def panel_status():
    report = overview()
    report['services'] = service_status().get('services', [])
    report['recent_errors'] = read_panel_log('error', 15).get('lines', [])
    report['legacy_api'] = legacy_api_summary()
    try:
        if os.path.isfile('/proc/meminfo'):
            mem = {}
            with open('/proc/meminfo', 'r', encoding='utf-8', errors='replace') as handle:
                for line in handle:
                    parts = line.split(':')
                    if len(parts) == 2:
                        mem[parts[0].strip()] = parts[1].strip()
            report['memory'] = {
                'total': mem.get('MemTotal', ''),
                'available': mem.get('MemAvailable', ''),
                'swap_total': mem.get('SwapTotal', ''),
                'swap_free': mem.get('SwapFree', ''),
            }
    except Exception:
        pass
    return report


def _query(table, fields, where=None, args=()):
    import public
    sql = public.M(table).field(fields)
    if where:
        sql = sql.where(where, args)
    rows = sql.select()
    return rows if isinstance(rows, list) else []


def list_sites():
    rows = []
    try:
        sites = _query('sites', 'id,name,path,status,ps,project_type,addtime')
    except Exception:
        sites = []
        root = '/www/wwwroot'
        if os.path.isdir(root):
            for name in sorted(os.listdir(root)):
                path = os.path.join(root, name)
                if os.path.isdir(path):
                    sites.append({'id': 0, 'name': name, 'path': path, 'status': '1', 'ps': '', 'project_type': '', 'addtime': ''})
    web = detect_webserver()
    server_dir = {'nginx': 'nginx', 'apache': 'apache', 'openlitespeed': 'openlitespeed'}.get(web, 'nginx')
    for site in sites:
        if not isinstance(site, dict):
            continue
        name = site.get('name') or ''
        item = {
            'id': site.get('id'),
            'name': name,
            'path': site.get('path') or '',
            'status': site.get('status'),
            'ps': site.get('ps') or '',
            'project_type': site.get('project_type') or 'PHP',
            'addtime': site.get('addtime') or '',
            'domains': [],
            'path_exists': bool(site.get('path') and os.path.isdir(str(site.get('path')))),
        }
        try:
            domains = _query('domain', 'name,port', 'pid=?', (site.get('id'),))
            item['domains'] = [
                {'name': row.get('name'), 'port': row.get('port')}
                for row in domains if isinstance(row, dict)
            ]
        except Exception:
            item['domains'] = []
        conf = '/www/server/panel/vhost/%s/%s.conf' % (server_dir, name)
        item['conf'] = conf if os.path.isfile(conf) else ''
        error_log = '/www/wwwlogs/%s.error.log' % name
        access_log = '/www/wwwlogs/%s.log' % name
        item['error_log'] = error_log if os.path.isfile(error_log) else ''
        item['access_log'] = access_log if os.path.isfile(access_log) else ''
        item['php'] = _php_from_conf(item['conf'])
        rows.append(item)
    return rows


def _php_from_conf(path):
    if not path or not os.path.isfile(path):
        return ''
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as handle:
            text = handle.read(200000)
    except OSError:
        return ''
    match = re.search(r'enable-php-(\d+)\.conf|php-cgi-(\d+)|php/(\d+)/', text)
    if not match:
        return ''
    return next(group for group in match.groups() if group)


def list_databases():
    try:
        rows = _query('databases', 'id,name,username,ps,accept')  # password column is omitted
    except Exception:
        return []
    clean = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        clean.append({
            'id': row.get('id'),
            'name': row.get('name'),
            'username': row.get('username'),
            'ps': row.get('ps') or '',
            'accept': row.get('accept') or '',
        })
    return clean


def _tail_text(path, count=40):
    if not path or not os.path.isfile(path):
        return []
    try:
        with open(path, 'rb') as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - 64000))
            blob = handle.read()
    except OSError:
        return []
    return blob.decode('utf-8', 'replace').splitlines()[-count:]


def deploy_check():
    report = overview()
    sites = list_sites()
    checked = []
    for site in sites:
        item = dict(site)
        item['error_tail'] = _tail_text(site.get('error_log'))
        path = site.get('path') or ''
        item['writable'] = bool(path and os.path.isdir(path) and os.access(path, os.W_OK))
        checked.append(item)
    report['sites'] = checked
    report['databases'] = list_databases()
    web = report.get('webserver')
    if web == 'nginx' and os.path.isfile('/www/server/nginx/sbin/nginx'):
        report['web_test'] = run_shell('/www/server/nginx/sbin/nginx -t', None, 20)
    elif web == 'apache' and os.path.isfile('/www/server/apache/bin/apachectl'):
        report['web_test'] = run_shell('/www/server/apache/bin/apachectl -t', None, 20)
    else:
        report['web_test'] = None
    report['services'] = service_status().get('services', [])
    return report


def _pid_alive(pidfile):
    if not pidfile or not os.path.isfile(pidfile):
        return False
    try:
        with open(pidfile, 'r', encoding='utf-8', errors='replace') as handle:
            pid = int(handle.read().strip().split()[0])
    except Exception:
        return False
    if os.path.isdir('/proc'):
        return os.path.isdir('/proc/%d' % pid)
    try:
        os.kill(pid, 0)
        return True
    except Exception:
        return False


def service_status():
    rows = []
    specs = [
        ('nginx', '/www/server/nginx/logs/nginx.pid'),
        ('mysql', '/www/server/data/mysql.pid'),
        ('redis', '/www/server/redis/redis.pid'),
        ('memcached', '/www/server/memcached/memcached.pid'),
        ('pure-ftpd', '/www/server/pure-ftpd/pure-ftpd.pid'),
    ]
    mysql_dir = '/www/server/data'
    if os.path.isdir(mysql_dir):
        for name in os.listdir(mysql_dir):
            if name.endswith('.pid'):
                specs[1] = ('mysql', os.path.join(mysql_dir, name))
                break
    php_root = '/www/server/php'
    if os.path.isdir(php_root):
        for version in sorted(os.listdir(php_root)):
            pidfile = os.path.join(php_root, version, 'var', 'run', 'php-fpm.pid')
            specs.append(('php-' + version, pidfile))
    apache_pid = '/www/server/apache/logs/httpd.pid'
    if os.path.isfile(apache_pid):
        specs.append(('apache', apache_pid))
    for name, pidfile in specs:
        rows.append({
            'name': name,
            'pidfile': pidfile if os.path.isfile(pidfile) else '',
            'running': _pid_alive(pidfile),
        })
    return {'services': rows}


def handle_request():
    from flask import g, session
    ip = _client_ip()
    body = {}
    record = None
    try:
        if not session.get('login'):
            g.api_request = True
        check_lock(ip)
        token = _read_key()
        if not token:
            raise AgentError('Send the API key in Authorization: Bearer <key> or X-Ocean-Key: <key>', 401)
        record = AgentStore(store_path()).verify(token, client_ip=ip)
        if not record:
            mark_fail(ip)
            raise AgentError('API key rejected', 401)
        clear_fail(ip)
        body = _read_body()
        if _is_admin(record):
            policy = PathPolicy([os.sep], admin_denied_paths(), allow_sensitive=True)
        else:
            policy = PathPolicy(default_roots(), denied_paths(), allow_sensitive=False)
        result = Dispatcher(policy, build_context()).dispatch(record, body)
        _audit(record.get('id'), body.get('action') or 'help', True, _target_of(body), ip)
        return _response(200, 0, result)
    except AgentError as exc:
        action = body.get('action') if isinstance(body, dict) else ''
        key_id = record.get('id') if record else (exc.key_id or '')
        _audit(key_id, action, False, str(exc), ip)
        return _response(exc.http_status, -1, str(exc))
    except Exception as exc:
        action = body.get('action') if isinstance(body, dict) else ''
        key_id = record.get('id') if record else ''
        _audit(key_id, action, False, str(exc), ip)
        return _response(500, -1, 'Agent API error')


def _arg(get, name, default=''):
    if get is None:
        return default
    if isinstance(get, dict):
        return get.get(name, default)
    if hasattr(get, name):
        value = getattr(get, name)
        if value is not None:
            return value
    try:
        return get[name]
    except Exception:
        return default


def _has_arg(get, name):
    if get is None:
        return False
    if isinstance(get, dict):
        return name in get
    try:
        return name in get
    except Exception:
        return hasattr(get, name)


def _guard_session():
    from flask import g, session
    import public
    if getattr(g, 'api_request', False):
        return public.return_message(-1, 0, 'Agent keys can only be changed while you are logged in to the panel')
    if not session.get('login'):
        return public.return_message(-1, 0, 'Login required')
    return None


def _panel_log(message):
    try:
        import public
        public.write_log_gettext('Agent API', message)
    except Exception:
        pass


def admin_list():
    blocked = _guard_session()
    if blocked:
        return blocked
    import public
    url = api_base()
    return public.return_message(0, 0, {
        'keys': AgentStore(store_path()).list_public(),
        'api': url,
        'scopes': list(ALL_SCOPES),
        'default_scopes': list(DEFAULT_SCOPES),
        'waf': waf_summary(),
        'legacy_api': legacy_api_summary(),
        'prompt': agent_prompt(url, '<tempel kunci di sini>'),
        'help': HELP,
        'server_time': _now(),
    })


def admin_create(get):
    blocked = _guard_session()
    if blocked:
        return blocked
    import public
    try:
        created = AgentStore(store_path()).create(
            _arg(get, 'name', 'AI'),
            _arg(get, 'scopes', None),
            expires_days=_arg(get, 'expires_days', 0),
            ip_allowlist=_arg(get, 'ip_allowlist', ''),
            note=_arg(get, 'note', ''),
        )
    except AgentError as exc:
        return public.return_message(-1, 0, str(exc))
    created['api'] = api_base()
    created['prompt'] = agent_prompt(created['api'], created['key'])
    _panel_log('Create agent key %s (%s)' % (created.get('name'), ','.join(created.get('scopes') or [])))
    return public.return_message(0, 0, created)


def admin_update(get):
    blocked = _guard_session()
    if blocked:
        return blocked
    import public
    try:
        row = AgentStore(store_path()).update(
            str(_arg(get, 'id', '')).strip(),
            name=_arg(get, 'name', None) if _has_arg(get, 'name') else None,
            scopes=_arg(get, 'scopes', None) if _has_arg(get, 'scopes') else None,
            expires_days=_arg(get, 'expires_days', None) if _has_arg(get, 'expires_days') else None,
            ip_allowlist=_arg(get, 'ip_allowlist', None) if _has_arg(get, 'ip_allowlist') else None,
            note=_arg(get, 'note', None) if _has_arg(get, 'note') else None,
        )
    except AgentError as exc:
        return public.return_message(-1, 0, str(exc))
    _panel_log('Update agent key %s' % row.get('name'))
    return public.return_message(0, 0, row)


def admin_regenerate(get):
    blocked = _guard_session()
    if blocked:
        return blocked
    import public
    try:
        row = AgentStore(store_path()).regenerate(str(_arg(get, 'id', '')).strip())
    except AgentError as exc:
        return public.return_message(-1, 0, str(exc))
    row['api'] = api_base()
    row['prompt'] = agent_prompt(row['api'], row['key'])
    _panel_log('Regenerate agent key %s' % row.get('name'))
    return public.return_message(0, 0, row)


def admin_revoke(get):
    blocked = _guard_session()
    if blocked:
        return blocked
    import public
    try:
        AgentStore(store_path()).revoke(str(_arg(get, 'id', '')).strip())
    except AgentError as exc:
        return public.return_message(-1, 0, str(exc))
    _panel_log('Revoke agent key')
    return public.return_message(0, 0, 'Key revoked')


def admin_set(get):
    blocked = _guard_session()
    if blocked:
        return blocked
    import public
    try:
        row = AgentStore(store_path()).set_enabled(str(_arg(get, 'id', '')).strip(), _truthy(_arg(get, 'enabled', '1')))
    except AgentError as exc:
        return public.return_message(-1, 0, str(exc))
    _panel_log('Toggle agent key %s -> %s' % (row.get('name'), row.get('enabled')))
    return public.return_message(0, 0, row)


def admin_logs(get):
    blocked = _guard_session()
    if blocked:
        return blocked
    import public
    rows = read_audit_logs(
        key_id=_arg(get, 'key_id', ''),
        action=_arg(get, 'filter_action', ''),
        status=_arg(get, 'status', ''),
        limit=_arg(get, 'limit', 100),
    )
    return public.return_message(0, 0, {'logs': rows})


def admin_test():
    blocked = _guard_session()
    if blocked:
        return blocked
    import public
    info = overview()
    services = service_status().get('services', [])
    return public.return_message(0, 0, {
        'ok': True,
        'api': api_base(),
        'overview': info,
        'waf': info.get('waf') or {},
        'services': services,
        'modules_count': len(_PANEL_MODULES),
        'actions_count': len(HELP['actions']),
    })


def api_base():
    try:
        from flask import request
        scheme = request.headers.get('X-Forwarded-Proto') or request.scheme or 'https'
        return scheme + '://' + request.host + '/agent'
    except Exception:
        return '/agent'


def agent_prompt(url, key):
    return (
        'Kamu punya akses otomasi ke server web Ocean Panel / aaPanel ini lewat Agent API.\n'
        'URL: %s\n'
        'Header: Authorization: Bearer %s (atau X-Ocean-Key: %s)\n'
        'Metode: POST JSON. Mulai dengan {"action":"deploy.check"} (atau {"action":"panel.status"} jika Full Admin aktif).\n'
        'Izin/Action:\n'
        '- Umum: help, overview\n'
        '- Deploy: deploy.check, sites.list, sites.get, databases.list, logs.tail\n'
        '- WAF (scope waf): waf.get_config, waf.get_logs, waf.preview_config, waf.save_rules (merge=true didukung), '
        'waf.connect_site, waf.enable, waf.disable, waf.block_ip, waf.unblock_ip, waf.allow_ip, waf.unallow_ip, '
        'waf.block_path, waf.unblock_path, waf.block_agent, waf.unblock_agent\n'
        '- File (scope files): files.list, files.read, files.write, files.append, files.delete, files.copy, '
        'files.move, files.mkdir, files.stat, files.search, files.chmod\n'
        '- Service (scope service): service.status, service.do (nginx, apache, openlitespeed, mysql, redis, '
        'memcached, pure-ftpd, php, bt; op: status, test, reload, restart, start, stop)\n'
        '- Terminal (scope terminal/admin): terminal.run (command, cwd, timeout)\n'
        '- Full Admin (scope admin): panel.status, panel.logs (source: error|request|agent_api|ocean_guard|task|nginx|nginx_main|apache), '
        'panel.modules, panel.call (module, method, params, version=v2|v1)\n'
        'Catatan keamanan:\n'
        '- Tanpa scope admin, files.* hanya untuk folder web/log/vhost/web-server dan terminal menolak klien DB/file rahasia.\n'
        '- Dengan scope admin, semua modul panel (kecuali manajemen API token), file server, dan terminal admin dapat dipakai untuk deploy, perbaikan error, dan konfigurasi.\n'
        '- File key store (agent_keys.json / agent_api_fail.json) dan manajemen token tetap dilindungi.\n'
        'Jangan membagikan kunci ini.'
    ) % (url, key, key)


def settings_page():
    from flask import redirect, session
    import public
    if not session.get('login'):
        return redirect(public.get_admin_path())
    token = public.get_csrf_sess_html_token_value() or ''
    from flask import render_template
    return render_template('agent_settings.html', csrf_token=token)
