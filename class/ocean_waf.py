# coding: utf-8
# Ocean Panel local WAF. Rules are stored on this server and written as
# ordinary Nginx files. This module does not download a plugin and does not
# load Lua.
import datetime
import ipaddress
import json
import os
import re
import subprocess
import urllib.parse

MARKER = 'OCEAN-WAF'
CONF_NAME = 'ocean-waf.conf'
PANEL_PATH = '/www/server/panel'
NGINX_BIN = '/www/server/nginx/sbin/nginx'
NGINX_CONF = '/www/server/nginx/conf/nginx.conf'
NGINX_PID = '/www/server/nginx/logs/nginx.pid'
DEFAULT_LOG_ROOTS = ('/www/wwwlogs', '/www/server/nginx/logs')
MAX_IPS = 200
MAX_PATHS = 100
MAX_AGENTS = 50
MAX_EXTENSIONS = 50
MAX_KEYWORDS = 50
MAX_LOG_BYTES = 524288
OVERVIEW_LOG_BYTES = 262144
MAX_LOG_EVENTS = 200
VALID_RESPONSE_CODES = (403, 404, 444)
VALID_BLOCK_METHODS = ('TRACE', 'TRACK', 'DELETE', 'PUT', 'PATCH', 'OPTIONS', 'CONNECT', 'HEAD')
PRESET_PATHS = (
    '/.env',
    '/.git',
    '/wp-config.php',
    '/xmlrpc.php',
    '/phpmyadmin',
    '/vendor/phpunit',
    '/boaform/admin',
)
PRESET_AGENTS = (
    'sqlmap',
    'nikto',
    'nmap',
    'masscan',
    'acunetix',
    'nessus',
    'dirbuster',
    'gobuster',
)
PRESET_EXTENSIONS = (
    'sql',
    'bak',
    'old',
    'swp',
    'log',
    'dump',
    'sqlite',
    'sqlite3',
    'env',
    'ini',
)
PRESET_KEYWORDS = (
    'union select',
    'information_schema',
    '../',
    '<script',
    'base64_decode',
    'benchmark(',
    'load_file(',
)
PRESET_METHODS = ('TRACE', 'TRACK')
_MONTHS = ('Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec')
_SITE_NAME = re.compile(r'^[A-Za-z0-9._-]{1,190}$')
_EXT_RE = re.compile(r'^[a-z0-9]{1,12}$')
_AGENT_REJECT = set('\n\r\t"\'{};\\')
_PATH_REJECT = set('\n\r\t {};\'"`\\?#')
_KEYWORD_REJECT = set('\n\r\t"\'{};\\`')
_ACCESS_LOG_RE = re.compile(r'^\s*access_log\s+([^\s;]+)', re.MULTILINE)
_LOG_LINE_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<uri>\S+)(?:\s+HTTP/[\d.]+)?"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\S+)\s+'
    r'"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)"'
)
_SENSITIVE_MARKERS = (
    '/.env', '/.git', '/wp-config.php', '/xmlrpc.php', '/.htaccess',
    '/.htpasswd', '/id_rsa', '/.ssh', '/phpmyadmin', '/vendor/phpunit',
)
_RULE_KEY_DEFAULTS = (
    'enabled', 'blocked_ips', 'allowed_ips', 'blocked_paths', 'allowed_paths',
    'blocked_agents', 'allowed_agents', 'block_extensions', 'block_methods',
    'blocked_query_keywords', 'response_code', 'security_headers', 'all_sites', 'sites',
)


def empty_rules():
    return {
        'enabled': False,
        'blocked_ips': [],
        'allowed_ips': [],
        'blocked_paths': [],
        'allowed_paths': [],
        'blocked_agents': [],
        'allowed_agents': [],
        'block_extensions': [],
        'block_methods': [],
        'blocked_query_keywords': [],
        'response_code': 403,
        'security_headers': False,
        'all_sites': True,
        'sites': [],
    }


def _lines(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        items = value
    else:
        items = str(value).replace(',', '\n').splitlines()
    lines = []
    for item in items:
        text = str(item).strip()
        if text and text not in lines:
            lines.append(text)
    return lines


def _flag(value):
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ('1', 'true', 'yes', 'on')


def clean_ip(value):
    try:
        network = ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError:
        raise ValueError('Alamat IP tidak valid: {}'.format(value))
    if network.prefixlen == 0:
        raise ValueError('Blok seluruh internet tidak diizinkan')
    return str(network)


def clean_path(value):
    text = str(value).strip()
    if not text.startswith('/') or text == '/' or len(text) > 120:
        raise ValueError('Path harus diawali / dan tidak boleh memblokir seluruh situs')
    if any(char in _PATH_REJECT for char in text) or '..' in text.split('/'):
        raise ValueError('Path mengandung karakter yang tidak diizinkan')
    return text


def clean_agent(value):
    text = str(value).strip()
    if not text or len(text) > 80 or any(char in _AGENT_REJECT for char in text):
        raise ValueError('User-Agent mengandung karakter yang tidak diizinkan')
    return text


def clean_extension(value):
    text = str(value).strip().lower()
    if text.startswith('*.'):
        text = text[2:]
    elif text.startswith('.'):
        text = text[1:]
    if not _EXT_RE.match(text):
        raise ValueError('Ekstensi tidak valid: {}'.format(value))
    return text


def clean_method(value):
    text = str(value).strip().upper()
    if text not in VALID_BLOCK_METHODS:
        raise ValueError('Metode HTTP tidak diizinkan: {}'.format(value))
    return text


def clean_keyword(value):
    text = str(value).strip()
    if not text or len(text) > 80 or any(char in _KEYWORD_REJECT for char in text):
        raise ValueError('Kata kunci query mengandung karakter yang tidak diizinkan')
    return text


def clean_response_code(value):
    try:
        code = int(value)
    except (TypeError, ValueError):
        return 403
    if code not in VALID_RESPONSE_CODES:
        raise ValueError('Kode respons harus 403, 404, atau 444')
    return code


def _bounded(cleaner, value, limit, label):
    rows = []
    for item in _lines(value):
        if len(rows) >= limit:
            raise ValueError('Jumlah {} melebihi {}'.format(label, limit))
        cleaned = cleaner(item)
        if cleaned not in rows:
            rows.append(cleaned)
    return rows


def normalize_rules(payload):
    payload = payload or {}
    if not isinstance(payload, dict):
        raise ValueError('Data aturan tidak dikenali')
    rules = {
        'enabled': _flag(payload.get('enabled', False)),
        'blocked_ips': _bounded(clean_ip, payload.get('blocked_ips'), MAX_IPS, 'IP blacklist'),
        'allowed_ips': _bounded(clean_ip, payload.get('allowed_ips'), MAX_IPS, 'IP whitelist'),
        'blocked_paths': _bounded(clean_path, payload.get('blocked_paths'), MAX_PATHS, 'path blacklist'),
        'allowed_paths': _bounded(clean_path, payload.get('allowed_paths'), MAX_PATHS, 'path whitelist'),
        'blocked_agents': _bounded(clean_agent, payload.get('blocked_agents'), MAX_AGENTS, 'User-Agent blacklist'),
        'allowed_agents': _bounded(clean_agent, payload.get('allowed_agents'), MAX_AGENTS, 'User-Agent whitelist'),
        'block_extensions': _bounded(clean_extension, payload.get('block_extensions'), MAX_EXTENSIONS, 'ekstensi'),
        'block_methods': _bounded(clean_method, payload.get('block_methods'), len(VALID_BLOCK_METHODS), 'metode HTTP'),
        'blocked_query_keywords': _bounded(clean_keyword, payload.get('blocked_query_keywords'), MAX_KEYWORDS, 'kata kunci query'),
        'response_code': clean_response_code(payload.get('response_code', 403)),
        'security_headers': _flag(payload.get('security_headers', False)),
        'all_sites': _flag(payload.get('all_sites', True)),
        'sites': [],
    }
    for name in _lines(payload.get('sites')):
        if not _SITE_NAME.match(name):
            raise ValueError('Nama situs tidak valid')
        if name not in rules['sites']:
            rules['sites'].append(name)
    return rules


def _esc_nginx_regex(text):
    return re.escape(text).replace(r'\ ', ' ')


def _path_overlaps(blocked, allowed_paths):
    base = blocked.rstrip('/')
    for allowed in allowed_paths:
        if allowed == blocked or (base and allowed.startswith(base + '/')):
            return True
    return False


def render_nginx(rules):
    """Server-context snippet. Empty when the WAF is off."""
    rules = normalize_rules(rules)
    if not rules.get('enabled'):
        return ''
    code = rules.get('response_code', 403)
    lines = [
        '# {} local rules. Managed by Ocean Panel.'.format(MARKER),
        '# Ordinary Nginx directives only.',
    ]
    if rules.get('security_headers'):
        lines.append('add_header X-Content-Type-Options "nosniff" always;')
        lines.append('add_header X-Frame-Options "SAMEORIGIN" always;')
        lines.append('add_header Referrer-Policy "strict-origin-when-cross-origin" always;')

    for address in rules.get('allowed_ips') or []:
        lines.append('allow {};'.format(address))
    for address in rules.get('blocked_ips') or []:
        lines.append('deny {};'.format(address))

    allowed_paths = rules.get('allowed_paths') or []
    allowed_agents = rules.get('allowed_agents') or []
    blocked_paths = rules.get('blocked_paths') or []
    blocked_agents = rules.get('blocked_agents') or []
    use_skip = bool(allowed_paths or allowed_agents)

    if use_skip:
        lines.append('set $ocean_waf_skip 0;')
        if allowed_paths:
            pattern = '|'.join(_esc_nginx_regex(p) for p in allowed_paths)
            lines.append('if ($uri ~* "^({})(/|$)") {{'.format(pattern))
            lines.append('    set $ocean_waf_skip 1;')
            lines.append('}')
        if allowed_agents:
            pattern = '|'.join(_esc_nginx_regex(a) for a in allowed_agents)
            lines.append('if ($http_user_agent ~* "{}") {{'.format(pattern))
            lines.append('    set $ocean_waf_skip 1;')
            lines.append('}')

    methods = rules.get('block_methods') or []
    if methods:
        lines.append('if ($request_method ~* "^({})$") {{'.format('|'.join(methods)))
        lines.append('    return 405;')
        lines.append('}')

    if blocked_agents:
        agents = [_esc_nginx_regex(item) for item in blocked_agents]
        if use_skip:
            lines.append('set $ocean_waf_ua 0;')
            lines.append('if ($http_user_agent ~* "{}") {{'.format('|'.join(agents)))
            lines.append('    set $ocean_waf_ua 1;')
            lines.append('}')
            lines.append('if ($ocean_waf_skip = 1) {')
            lines.append('    set $ocean_waf_ua 0;')
            lines.append('}')
            lines.append('if ($ocean_waf_ua = 1) {')
            lines.append('    return {};'.format(code))
            lines.append('}')
        else:
            lines.append('if ($http_user_agent ~* "{}") {{'.format('|'.join(agents)))
            lines.append('    return {};'.format(code))
            lines.append('}')

    keywords = rules.get('blocked_query_keywords') or []
    if keywords:
        kw_pattern = '|'.join(_esc_nginx_regex(item) for item in keywords)
        if use_skip:
            lines.append('set $ocean_waf_qs 0;')
            lines.append('if ($query_string ~* "({})") {{'.format(kw_pattern))
            lines.append('    set $ocean_waf_qs 1;')
            lines.append('}')
            lines.append('if ($ocean_waf_skip = 1) {')
            lines.append('    set $ocean_waf_qs 0;')
            lines.append('}')
            lines.append('if ($ocean_waf_qs = 1) {')
            lines.append('    return {};'.format(code))
            lines.append('}')
        else:
            lines.append('if ($query_string ~* "({})") {{'.format(kw_pattern))
            lines.append('    return {};'.format(code))
            lines.append('}')

    for idx, path in enumerate(blocked_paths):
        if allowed_paths and _path_overlaps(path, allowed_paths):
            var_name = '$ocean_waf_p_{}'.format(idx)
            lines.append('set {} 0;'.format(var_name))
            lines.append('if ($uri ~* "^{}(/|$)") {{'.format(_esc_nginx_regex(path)))
            lines.append('    set {} 1;'.format(var_name))
            lines.append('}')
            lines.append('if ($ocean_waf_skip = 1) {')
            lines.append('    set {} 0;'.format(var_name))
            lines.append('}')
            lines.append('if ({} = 1) {{'.format(var_name))
            lines.append('    return {};'.format(code))
            lines.append('}')
        else:
            lines.append('location ^~ {} {{'.format(path))
            lines.append('    return {};'.format(code))
            lines.append('}')

    extensions = rules.get('block_extensions') or []
    if extensions:
        lines.append(r'location ~* \.({})$ {{'.format('|'.join(extensions)))
        lines.append('    return {};'.format(code))
        lines.append('}')

    lines.append('')
    return '\n'.join(lines)


def _extract_access_log(text, site):
    for match in _ACCESS_LOG_RE.finditer(text or ''):
        path = match.group(1).strip('"\'')
        if not path or path in ('off', '/dev/null') or 'purge_cache' in path:
            continue
        return path
    return '/www/wwwlogs/{}.log'.format(site)


def list_sites(vhost_dir, rules=None):
    found = []
    if not vhost_dir or not os.path.isdir(vhost_dir):
        return found
    chosen = set((rules or {}).get('sites') or [])
    all_sites = (rules or {}).get('all_sites', True)
    for name in sorted(os.listdir(vhost_dir)):
        if not name.endswith('.conf'):
            continue
        site = name[:-5]
        if not _SITE_NAME.match(site):
            continue
        if site in ('0.default', '0.adminer', '0.fastcgi_cache', '0.site_total_log_format', '0.websocket', 'btwaf', 'free_waf', 'phpfpm_status', 'waf2monitor_data'):
            continue
        path = os.path.join(vhost_dir, name)
        if not os.path.isfile(path):
            continue
        try:
            with open(path, 'r', encoding='utf-8', errors='replace') as handle:
                text = handle.read()
        except OSError:
            continue
        token = 'extension/{}/'.format(site)
        target = os.path.join(vhost_dir, 'extension', site, CONF_NAME)
        found.append({
            'name': site,
            'included': token in text.replace('\\', '/'),
            'enabled': bool(all_sites or site in chosen),
            'conf_applied': os.path.isfile(target),
            'log_path': _extract_access_log(text, site),
            'blocked_count': 0,
        })
    return found


def _under(path, root):
    path = os.path.normcase(os.path.realpath(path))
    root = os.path.normcase(os.path.realpath(root))
    return path == root or path.startswith(root + os.sep)


def _selected(rules, sites):
    if rules.get('all_sites', True):
        return list(sites)
    chosen = set(rules.get('sites') or [])
    return [site for site in sites if site['name'] in chosen]


def _insert_extension_include(text, site):
    """Insert extension include before the closing brace of top-level server blocks."""
    include_line = '    include /www/server/panel/vhost/nginx/extension/{}/*.conf;'.format(site)
    lines = text.splitlines()
    depth = 0
    in_server = False
    pending_server = False
    server_depth = -1
    insert_at = []
    for idx, line in enumerate(lines):
        stripped = line.split('#', 1)[0]
        opens = stripped.count('{')
        closes = stripped.count('}')
        if not in_server:
            if re.search(r'\bserver\s*\{', stripped):
                in_server = True
                pending_server = False
                server_depth = depth
            elif pending_server and opens > 0:
                in_server = True
                pending_server = False
                server_depth = depth
            elif re.match(r'^\s*server\s*$', stripped) and depth == 0:
                pending_server = True
            elif stripped.strip():
                pending_server = False
        if in_server and closes > 0 and (depth + opens - closes) <= server_depth:
            if opens == 0:
                insert_at.append(idx)
            in_server = False
            server_depth = -1
        depth += opens - closes
    if not insert_at:
        return None
    for idx in reversed(insert_at):
        lines.insert(idx, include_line)
    return '\n'.join(lines) + '\n'


def connect_site_conf(site_name, vhost_dir, tester):
    if not _SITE_NAME.match(str(site_name or '')):
        return {'ok': False, 'msg': 'Nama situs tidak valid.'}
    conf_path = os.path.join(vhost_dir, '{}.conf'.format(site_name))
    if not os.path.isfile(conf_path) or not _under(conf_path, vhost_dir):
        return {'ok': False, 'msg': 'Konfigurasi situs tidak ditemukan.'}
    try:
        with open(conf_path, 'r', encoding='utf-8', errors='replace') as handle:
            original = handle.read()
    except OSError as exc:
        return {'ok': False, 'msg': 'Gagal membaca konfigurasi: {}'.format(exc)}
    token = 'extension/{}/'.format(site_name)
    if token in original.replace('\\', '/'):
        return {'ok': True, 'msg': 'Situs sudah terhubung ke folder extension.'}
    updated = _insert_extension_include(original, site_name)
    if not updated:
        return {'ok': False, 'msg': 'Blok server tidak ditemukan pada konfigurasi situs.'}
    ext_dir = os.path.join(vhost_dir, 'extension', site_name)
    backup = conf_path + '.ocean-waf.bak'
    try:
        os.makedirs(ext_dir, exist_ok=True)
        if not os.path.exists(backup):
            with open(backup, 'w', encoding='utf-8', newline='\n') as handle:
                handle.write(original)
        tmp = conf_path + '.ocean-waf.tmp'
        with open(tmp, 'w', encoding='utf-8', newline='\n') as handle:
            handle.write(updated)
        os.replace(tmp, conf_path)
        ok, message = tester(NGINX_CONF)
        if not ok:
            with open(conf_path, 'w', encoding='utf-8', newline='\n') as handle:
                handle.write(original)
            return {'ok': False, 'msg': message or 'Tes Nginx gagal. Perubahan dibatalkan.'}
        return {'ok': True, 'msg': 'Situs {} berhasil dihubungkan.'.format(site_name)}
    except Exception as exc:
        try:
            with open(conf_path, 'w', encoding='utf-8', newline='\n') as handle:
                handle.write(original)
        except OSError:
            pass
        return {'ok': False, 'msg': 'Gagal menghubungkan situs: {}'.format(exc)}


def apply_rules(rules, vhost_dir, tester):
    """Write ocean-waf.conf for sites that already include the extension folder.

    tester(conf) -> (ok, message). On failure every written file is restored.
    """
    rules = normalize_rules(rules)
    sites = list_sites(vhost_dir, rules)
    body = render_nginx(rules)
    extension_root = os.path.join(vhost_dir, 'extension')
    selected_names = set(site['name'] for site in _selected(rules, sites))
    written = []
    skipped = []
    backups = []
    try:
        if not os.path.isdir(extension_root):
            os.makedirs(extension_root)
        for site in sites:
            if not site['included']:
                if site['name'] in selected_names:
                    skipped.append(site['name'])
                continue
            folder = os.path.join(extension_root, site['name'])
            target = os.path.join(folder, CONF_NAME)
            if not _under(target, extension_root):
                skipped.append(site['name'])
                continue
            want_body = body if site['name'] in selected_names else ''
            previous = None
            if os.path.isfile(target):
                with open(target, 'rb') as handle:
                    previous = handle.read()
            if not want_body and previous is None:
                continue
            backups.append((target, previous))
            if want_body:
                os.makedirs(folder, exist_ok=True)
                temporary = target + '.ocean-waf.tmp'
                with open(temporary, 'w', encoding='utf-8', newline='\n') as handle:
                    handle.write(want_body)
                os.replace(temporary, target)
            elif os.path.isfile(target):
                os.remove(target)
            written.append(site['name'])
        ok, message = tester(NGINX_CONF)
        if not ok:
            _restore(backups)
            return {
                'ok': False,
                'msg': message or 'Tes Nginx gagal. Perubahan dibatalkan.',
                'written': [],
                'skipped': skipped,
            }
        return {
            'ok': True,
            'msg': message or 'Aturan Ocean WAF diterapkan.',
            'written': written,
            'skipped': skipped,
        }
    except Exception as exc:
        _restore(backups)
        return {
            'ok': False,
            'msg': 'Penerapan dibatalkan: {}'.format(exc),
            'written': [],
            'skipped': skipped,
        }


def _restore(backups):
    for target, previous in reversed(backups):
        try:
            if previous is None:
                if os.path.isfile(target):
                    os.remove(target)
            else:
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with open(target, 'wb') as handle:
                    handle.write(previous)
        except OSError:
            continue


def _today_tag(now=None):
    now = now or datetime.datetime.now()
    return '{:02d}/{}/{:04d}'.format(now.day, _MONTHS[now.month - 1], now.year)


def _classify_hit(status, method, uri, ua, rules):
    uri_l = (uri or '').lower()
    ua_l = (ua or '').lower()
    path_only = uri_l.split('?', 1)[0]
    query_part = uri_l.split('?', 1)[1] if '?' in uri_l else ''
    if status == 405 or (method or '').upper() in (rules.get('block_methods') or []):
        return 'Metode HTTP'
    for agent in rules.get('blocked_agents') or []:
        if agent.lower() in ua_l:
            return 'User-Agent'
    for kw in rules.get('blocked_query_keywords') or []:
        if kw.lower() in query_part:
            return 'Query String'
    for path in rules.get('blocked_paths') or []:
        if path_only.startswith(path.lower()):
            return 'Path'
    for ext in rules.get('block_extensions') or []:
        if path_only.endswith('.' + ext.lower()):
            return 'Ekstensi'
    for marker in _SENSITIVE_MARKERS:
        if marker in path_only:
            return 'File Sensitif'
    if status in (403, 444):
        return 'IP / Akses'
    return ''


def _read_log_tail(path, max_bytes):
    if not path or not os.path.isfile(path) or path.endswith('.gz'):
        return []
    try:
        size = os.path.getsize(path)
        with open(path, 'rb') as handle:
            if size > max_bytes:
                handle.seek(size - max_bytes)
                raw = handle.read()
                nl = raw.find(b'\n')
                if nl != -1:
                    raw = raw[nl + 1:]
            else:
                raw = handle.read()
        return raw.decode('utf-8', 'replace').splitlines()
    except OSError:
        return []


def _allowed_log_path(path, log_roots):
    if not path:
        return False
    for root in log_roots:
        if root and os.path.isdir(root) and _under(path, root):
            return True
    return False


def _sanitize_text(text, limit=240):
    return ''.join(ch for ch in str(text or '') if ord(ch) >= 32 and ord(ch) != 127)[:limit]


def parse_access_logs(sites, rules, log_roots=None, max_bytes=MAX_LOG_BYTES, site_filter='', status_filter='', keyword='', limit=100, now=None):
    log_roots = log_roots if log_roots is not None else DEFAULT_LOG_ROOTS
    today = _today_tag(now)
    keyword_l = str(keyword or '').strip().lower()
    site_filter = str(site_filter or '').strip()
    status_filter = str(status_filter or '').strip()
    try:
        limit = max(1, min(int(limit or 100), MAX_LOG_EVENTS))
    except (TypeError, ValueError):
        limit = 100

    total_scanned = 0
    total_blocked = 0
    today_blocked = 0
    by_type = {}
    by_hour = [0] * 24
    ip_counts = {}
    site_counts = {}
    path_counts = {}
    per_site_blocked = {}
    events = []
    seen_files = set()

    for site in sites:
        name = site['name']
        if site_filter and name != site_filter:
            continue
        log_path = site.get('log_path') or ''
        if not _allowed_log_path(log_path, log_roots):
            continue
        real_log = os.path.realpath(log_path)
        if real_log in seen_files:
            continue
        seen_files.add(real_log)
        lines = _read_log_tail(real_log, max_bytes)
        for line in lines:
            match = _LOG_LINE_RE.match(line)
            if not match:
                continue
            total_scanned += 1
            try:
                status = int(match.group('status'))
            except ValueError:
                continue
            if status not in (403, 404, 405, 444):
                continue
            ip = _sanitize_text(match.group('ip'), 64)
            time_str = _sanitize_text(match.group('time'), 40)
            method = _sanitize_text(match.group('method'), 16)
            uri = _sanitize_text(urllib.parse.unquote(match.group('uri')), 240)
            ua = _sanitize_text(match.group('ua'), 200)
            rule_type = _classify_hit(status, method, uri, ua, rules)
            if not rule_type:
                continue
            total_blocked += 1
            per_site_blocked[name] = per_site_blocked.get(name, 0) + 1
            by_type[rule_type] = by_type.get(rule_type, 0) + 1
            ip_counts[ip] = ip_counts.get(ip, 0) + 1
            site_counts[name] = site_counts.get(name, 0) + 1
            path_key = uri.split('?', 1)[0][:120]
            path_counts[path_key] = path_counts.get(path_key, 0) + 1
            if time_str.startswith(today):
                today_blocked += 1
                hour_part = time_str[len(today) + 1:len(today) + 3]
                if hour_part.isdigit():
                    hour = int(hour_part)
                    if 0 <= hour <= 23:
                        by_hour[hour] += 1
            if status_filter and str(status) != status_filter:
                continue
            if keyword_l:
                haystack = '{} {} {} {} {}'.format(name, ip, uri, ua, rule_type).lower()
                if keyword_l not in haystack:
                    continue
            events.append({
                'time': time_str,
                'ip': ip,
                'site': name,
                'status': status,
                'method': method,
                'uri': uri,
                'ua': ua,
                'rule_type': rule_type,
            })

    events.reverse()

    def _top(mapping, key_name):
        items = sorted(mapping.items(), key=lambda pair: (-pair[1], pair[0]))[:10]
        return [
            {
                key_name: key,
                'count': count,
                'ratio': round((count * 100.0) / total_blocked, 1) if total_blocked else 0.0,
            }
            for key, count in items
        ]

    return {
        'events': events[:limit],
        'total_events': len(events),
        'per_site_blocked': per_site_blocked,
        'stats': {
            'total_requests_scanned': total_scanned,
            'total_blocked': total_blocked,
            'today_blocked': today_blocked,
            'by_type': [
                {'type': k, 'count': v}
                for k, v in sorted(by_type.items(), key=lambda pair: (-pair[1], pair[0]))
            ],
            'by_hour': [{'hour': '{:02d}:00'.format(h), 'count': c} for h, c in enumerate(by_hour)],
            'top_ips': _top(ip_counts, 'ip'),
            'top_sites': _top(site_counts, 'site'),
            'top_paths': _top(path_counts, 'path'),
            'latest': events[:10],
            'log_sources': len(seen_files),
        },
    }


def _rule_counts(rules):
    return {
        'blocked_ips': len(rules.get('blocked_ips') or []),
        'allowed_ips': len(rules.get('allowed_ips') or []),
        'blocked_paths': len(rules.get('blocked_paths') or []),
        'allowed_paths': len(rules.get('allowed_paths') or []),
        'blocked_agents': len(rules.get('blocked_agents') or []),
        'allowed_agents': len(rules.get('allowed_agents') or []),
        'block_extensions': len(rules.get('block_extensions') or []),
        'block_methods': len(rules.get('block_methods') or []),
        'blocked_query_keywords': len(rules.get('blocked_query_keywords') or []),
    }


def _nginx_running(pid_file=NGINX_PID):
    if not os.path.isfile(pid_file):
        return False
    try:
        pid = int(open(pid_file, 'r', encoding='utf-8', errors='replace').read().strip().split()[0])
    except (OSError, ValueError, IndexError):
        return False
    if pid <= 0 or not os.path.isdir('/proc/{}'.format(pid)):
        return False
    try:
        raw = open('/proc/{}/cmdline'.format(pid), 'rb').read()
    except OSError:
        return False
    return b'nginx' in raw


def nginx_test(binary=NGINX_BIN, conf=NGINX_CONF):
    if not os.path.isfile(binary) or not os.path.isfile(conf):
        return False, 'Nginx panel tidak ditemukan. Aturan tidak diterapkan.'
    try:
        proc = subprocess.run(
            [binary, '-t', '-c', conf],
            capture_output=True,
            universal_newlines=True,
            timeout=20,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, 'Tes Nginx gagal: {}'.format(exc)
    output = ((proc.stderr or '') + '\n' + (proc.stdout or '')).strip()
    if proc.returncode == 0:
        return True, 'Konfigurasi Nginx lolos tes.'
    return False, output[-800:] or 'Tes Nginx gagal.'


def nginx_reload(binary=NGINX_BIN, conf=NGINX_CONF, pid_file=NGINX_PID):
    if not os.path.isfile(pid_file):
        return False, 'Nginx tidak berjalan. Aturan sudah tertulis dan akan aktif saat Nginx berjalan.'
    try:
        proc = subprocess.run(
            [binary, '-c', conf, '-s', 'reload'],
            capture_output=True,
            universal_newlines=True,
            timeout=20,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, 'Reload Nginx gagal: {}'.format(exc)
    if proc.returncode == 0:
        return True, 'Nginx memuat aturan baru.'
    output = ((proc.stderr or '') + '\n' + (proc.stdout or '')).strip()
    return False, output[-800:] or 'Reload Nginx gagal.'


class ocean_waf:
    def __init__(self, panel_path=None, tester=None, reloader=None, log_roots=None):
        self.panel_path = panel_path or PANEL_PATH
        self.vhost_dir = os.path.join(self.panel_path, 'vhost', 'nginx')
        self.store_path = os.path.join(self.panel_path, 'data', 'ocean_waf.json')
        self.tester = tester or nginx_test
        self.reloader = reloader or nginx_reload
        self.log_roots = log_roots if log_roots is not None else DEFAULT_LOG_ROOTS

    def read_rules(self):
        if not os.path.isfile(self.store_path):
            return empty_rules()
        try:
            with open(self.store_path, 'r', encoding='utf-8') as handle:
                return normalize_rules(json.load(handle))
        except (OSError, ValueError, TypeError):
            return empty_rules()

    def _payload(self, get):
        data = {}
        for key in _RULE_KEY_DEFAULTS:
            if hasattr(get, key):
                data[key] = getattr(get, key)
        return data

    def get_config(self, get=None):
        rules = self.read_rules()
        sites = list_sites(self.vhost_dir, rules)
        scanned = parse_access_logs(sites, rules, log_roots=self.log_roots, max_bytes=OVERVIEW_LOG_BYTES, limit=20)
        for site in sites:
            site['blocked_count'] = scanned['per_site_blocked'].get(site['name'], 0)
        counts = _rule_counts(rules)
        return {
            'status': True,
            'msg': 'OK',
            'data': {
                'rules': rules,
                'sites': sites,
                'presets': {
                    'paths': list(PRESET_PATHS),
                    'agents': list(PRESET_AGENTS),
                    'extensions': list(PRESET_EXTENSIONS),
                    'keywords': list(PRESET_KEYWORDS),
                    'methods': list(PRESET_METHODS),
                    'valid_methods': list(VALID_BLOCK_METHODS),
                    'response_codes': list(VALID_RESPONSE_CODES),
                },
                'nginx': os.path.isfile(NGINX_CONF),
                'nginx_running': _nginx_running(),
                'conf_path': os.path.join(self.vhost_dir, 'extension', '<site>', CONF_NAME),
                'snippet_preview': render_nginx(rules),
                'rule_counts': counts,
                'total_rules': sum(counts.values()),
                'overview_stats': scanned['stats'],
            },
        }

    def get_logs(self, get=None):
        rules = self.read_rules()
        sites = list_sites(self.vhost_dir, rules)
        site_filter = getattr(get, 'site', '') if get is not None else ''
        status_filter = getattr(get, 'status', '') if get is not None else ''
        keyword = getattr(get, 'keyword', '') if get is not None else ''
        limit = getattr(get, 'limit', 100) if get is not None else 100
        scanned = parse_access_logs(
            sites, rules,
            log_roots=self.log_roots,
            max_bytes=MAX_LOG_BYTES,
            site_filter=site_filter,
            status_filter=status_filter,
            keyword=keyword,
            limit=limit,
        )
        return {
            'status': True,
            'msg': 'OK',
            'data': {
                'events': scanned['events'],
                'total_events': scanned['total_events'],
                'stats': scanned['stats'],
                'sites': [s['name'] for s in sites],
            },
        }

    def preview_config(self, get=None):
        payload = self._payload(get) if get is not None else {}
        if not payload:
            rules = self.read_rules()
        else:
            try:
                rules = normalize_rules(payload)
            except ValueError as exc:
                return {'status': False, 'msg': str(exc)}
        return {
            'status': True,
            'msg': 'OK',
            'data': {
                'snippet': render_nginx(rules),
                'counts': _rule_counts(rules),
            },
        }

    def connect_site(self, get):
        site_name = getattr(get, 'site', '') if get is not None else ''
        result = connect_site_conf(site_name, self.vhost_dir, self.tester)
        if not result['ok']:
            return {'status': False, 'msg': result['msg']}
        rules = self.read_rules()
        applied = {'ok': True, 'msg': ''}
        if rules.get('enabled'):
            applied = apply_rules(rules, self.vhost_dir, self.tester)
            if not applied['ok']:
                return {'status': False, 'msg': applied['msg']}
        reload_ok, reload_msg = self.reloader()
        message = result['msg']
        if reload_ok:
            message = message + ' ' + reload_msg
        elif reload_msg:
            message = message + ' ' + reload_msg
        return {'status': True, 'msg': message, 'data': {'reloaded': reload_ok}}

    def save_rules(self, get):
        try:
            rules = normalize_rules(self._payload(get))
        except ValueError as exc:
            return {'status': False, 'msg': str(exc)}
        result = apply_rules(rules, self.vhost_dir, self.tester)
        if not result['ok']:
            return {'status': False, 'msg': result['msg'], 'data': result}
        reload_ok, reload_msg = self.reloader()
        self._write_store(rules)
        message = result['msg']
        if reload_ok:
            message = reload_msg
        elif reload_msg:
            message = result['msg'] + ' ' + reload_msg
        counts = _rule_counts(rules)
        return {
            'status': True,
            'msg': message,
            'data': {
                'written': result['written'],
                'skipped': result['skipped'],
                'reloaded': reload_ok,
                'snippet_preview': render_nginx(rules),
                'rule_counts': counts,
                'total_rules': sum(counts.values()),
            },
        }

    def _write_store(self, rules):
        folder = os.path.dirname(self.store_path)
        if folder and not os.path.isdir(folder):
            os.makedirs(folder)
        temporary = self.store_path + '.tmp'
        with open(temporary, 'w', encoding='utf-8', newline='\n') as handle:
            json.dump(rules, handle, indent=2)
            handle.write('\n')
        os.replace(temporary, self.store_path)
        try:
            os.chmod(self.store_path, 0o600)
        except OSError:
            pass
