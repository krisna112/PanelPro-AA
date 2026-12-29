# coding: utf-8
# Ocean Panel local WAF. Rules are stored on this server and written as
# ordinary Nginx files. This module does not download a plugin and does not
# load Lua.
import ipaddress
import json
import os
import re
import subprocess

MARKER = 'OCEAN-WAF'
CONF_NAME = 'ocean-waf.conf'
PANEL_PATH = '/www/server/panel'
NGINX_BIN = '/www/server/nginx/sbin/nginx'
NGINX_CONF = '/www/server/nginx/conf/nginx.conf'
NGINX_PID = '/www/server/nginx/logs/nginx.pid'
MAX_IPS = 200
MAX_PATHS = 100
MAX_AGENTS = 50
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
_SITE_NAME = re.compile(r'^[A-Za-z0-9._-]{1,190}$')
_AGENT_REJECT = set('\n\r\t"\'{};\\')
_PATH_REJECT = set('\n\r\t {};\'"`\\?#')


def empty_rules():
    return {
        'enabled': False,
        'blocked_ips': [],
        'blocked_paths': [],
        'blocked_agents': [],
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


def normalize_rules(payload):
    payload = payload or {}
    if not isinstance(payload, dict):
        raise ValueError('Data aturan tidak dikenali')
    rules = {
        'enabled': _flag(payload.get('enabled', False)),
        'blocked_ips': _bounded(clean_ip, payload.get('blocked_ips'), MAX_IPS, 'IP'),
        'blocked_paths': _bounded(clean_path, payload.get('blocked_paths'), MAX_PATHS, 'path'),
        'blocked_agents': _bounded(clean_agent, payload.get('blocked_agents'), MAX_AGENTS, 'User-Agent'),
        'all_sites': _flag(payload.get('all_sites', True)),
        'sites': [],
    }
    for name in _lines(payload.get('sites')):
        if not _SITE_NAME.match(name):
            raise ValueError('Nama situs tidak valid')
        if name not in rules['sites']:
            rules['sites'].append(name)
    return rules


def _bounded(cleaner, value, limit, label):
    rows = []
    for item in _lines(value):
        if len(rows) >= limit:
            raise ValueError('Jumlah {} melebihi {}'.format(label, limit))
        rows.append(cleaner(item))
    return rows


def render_nginx(rules):
    """Server-context snippet. Empty when the WAF is off."""
    if not rules.get('enabled'):
        return ''
    lines = [
        '# {} local rules. Managed by Ocean Panel.'.format(MARKER),
        '# This file uses ordinary Nginx directives. Do not add Lua here.',
    ]
    for address in rules.get('blocked_ips') or []:
        lines.append('deny {};'.format(address))
    agents = [re.escape(item) for item in (rules.get('blocked_agents') or [])]
    if agents:
        lines.append('if ($http_user_agent ~* "{}") {{'.format('|'.join(agents)))
        lines.append('    return 403;')
        lines.append('}')
    for path in rules.get('blocked_paths') or []:
        lines.append('location ^~ {} {{'.format(path))
        lines.append('    return 403;')
        lines.append('}')
    lines.append('')
    return '\n'.join(lines)


def list_sites(vhost_dir):
    found = []
    if not vhost_dir or not os.path.isdir(vhost_dir):
        return found
    for name in sorted(os.listdir(vhost_dir)):
        if not name.endswith('.conf'):
            continue
        site = name[:-5]
        if not _SITE_NAME.match(site):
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
        found.append({
            'name': site,
            'included': token in text.replace('\\', '/'),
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


def apply_rules(rules, vhost_dir, tester):
    """Write ocean-waf.conf for sites that already include the extension folder.

    tester(conf) -> (ok, message). On failure every written file is restored.
    """
    rules = normalize_rules(rules)
    sites = list_sites(vhost_dir)
    body = render_nginx(rules)
    extension_root = os.path.join(vhost_dir, 'extension')
    written = []
    skipped = []
    backups = []
    try:
        if not os.path.isdir(extension_root):
            os.makedirs(extension_root)
        for site in _selected(rules, sites):
            if not site['included']:
                skipped.append(site['name'])
                continue
            folder = os.path.join(extension_root, site['name'])
            target = os.path.join(folder, CONF_NAME)
            if not _under(target, extension_root):
                skipped.append(site['name'])
                continue
            previous = None
            if os.path.isfile(target):
                with open(target, 'rb') as handle:
                    previous = handle.read()
            backups.append((target, previous))
            if body:
                os.makedirs(folder, exist_ok=True)
                temporary = target + '.ocean-waf.tmp'
                with open(temporary, 'w', encoding='utf-8', newline='\n') as handle:
                    handle.write(body)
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
    def __init__(self, panel_path=None, tester=None, reloader=None):
        self.panel_path = panel_path or PANEL_PATH
        self.vhost_dir = os.path.join(self.panel_path, 'vhost', 'nginx')
        self.store_path = os.path.join(self.panel_path, 'data', 'ocean_waf.json')
        self.tester = tester or nginx_test
        self.reloader = reloader or nginx_reload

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
        for key in ('enabled', 'blocked_ips', 'blocked_paths', 'blocked_agents', 'all_sites', 'sites'):
            if hasattr(get, key):
                data[key] = getattr(get, key)
        return data

    def get_config(self, get=None):
        rules = self.read_rules()
        return {
            'status': True,
            'msg': 'OK',
            'data': {
                'rules': rules,
                'sites': list_sites(self.vhost_dir),
                'presets': {
                    'paths': list(PRESET_PATHS),
                    'agents': list(PRESET_AGENTS),
                },
                'nginx': os.path.isfile(NGINX_CONF),
            },
        }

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
        return {
            'status': True,
            'msg': message,
            'data': {
                'written': result['written'],
                'skipped': result['skipped'],
                'reloaded': reload_ok,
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
