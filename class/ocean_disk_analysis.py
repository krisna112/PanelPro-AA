# coding: utf-8
# +-------------------------------------------------------------------
# | Ocean Panel Disk Analysis & Junk Cleaner
# +-------------------------------------------------------------------
# Built-in, zero-dependency replacement for the cloud-gated official
# `disk_analysis` plugin (which returns 404 on public node mirrors and
# requires closed-source cloud authorization).
# Supports:
#   - One-click staging/install into /www/server/panel/plugin/disk_analysis
#   - Partition overview & directory size scanner
#   - Large file finder
#   - Categorized preview-first junk scanner & safe cleaner
#   - Explicit protected-path delete / active log truncation
# +-------------------------------------------------------------------
import json
import os
import re
import shutil
import subprocess
import time

PLUGIN_NAME = 'disk_analysis'
PLUGIN_TITLE = 'Disk analysis'
PLUGIN_VERSION = '2.0.0'
PLUGIN_AUTHOR = 'Ocean Panel'
PLUGIN_PS = 'Scan directory sizes, find large files, and safely clean server junk files'
PANEL_PATH = '/www/server/panel'
SCRIPT_ASSET = '/static/js/ocean-disk-analysis.js?v=1796111369064'

_SKIP_VIRTUAL_DIRS = frozenset({
    '/proc', '/sys', '/dev', '/run',
})

_PROTECTED_EXACT = frozenset({
    '/', '/bin', '/boot', '/dev', '/etc', '/home', '/lib', '/lib32', '/lib64',
    '/lost+found', '/media', '/mnt', '/opt', '/proc', '/root', '/run', '/sbin',
    '/srv', '/sys', '/tmp', '/usr', '/var', '/var/lib', '/var/log', '/var/cache',
    '/var/tmp', '/www', '/www/wwwroot', '/www/wwwlogs', '/www/backup',
    '/www/server', '/www/server/panel', '/www/server/panel/data',
    '/www/server/panel/config', '/www/server/panel/vhost',
    '/www/server/panel/vhost/nginx', '/www/server/panel/vhost/apache',
    '/www/server/panel/class', '/www/server/panel/class_v2',
    '/www/server/panel/BTPanel', '/www/server/panel/pyenv',
    '/www/server/data', '/www/server/mysql', '/www/server/nginx',
    '/www/server/apache', '/www/server/php', '/var/lib/mysql',
    '/etc/nginx', '/etc/systemd', '/etc/init.d',
})

_PROTECTED_BASENAMES = frozenset({
    'agent_keys.json', 'agent_api_fail.json', 'default.db', 'default.db-wal',
    'default.db-shm', 'admin_path.pl', 'api.json', 'ocean_waf.json',
    'userInfo.json', 'userinfo.json', 'passwd', 'shadow', 'group', 'fstab',
})

_TMP_KEEP_NAMES = frozenset({
    'mysql.sock', 'mysqld.sock', 'php-cgi.sock', 'redis.sock', 'panel.sock',
    '.X11-unix', '.ICE-unix', '.font-unix', '.Test-unix', '.XIM-unix',
    'systemd-private',
})

_LOG_ROTATED_RE = re.compile(r'(?:\.log\.\d+(?:\.gz)?|\.gz|\.old|\.bak\.\d+|\.\d+\.gz)$', re.IGNORECASE)
_VALID_METHODS = ('get_overview', 'scan_path', 'largest_files', 'scan_junk', 'clean_junk', 'delete_path')


def _norm(path):
    raw = str(path or '').strip()
    if not raw or '\x00' in raw:
        return ''
    if os.name == 'nt':
        return os.path.normpath(os.path.abspath(raw))
    return os.path.normpath(os.path.abspath(raw)).replace('\\', '/')


def _real(path):
    raw = str(path or '').strip()
    if not raw or '\x00' in raw:
        return ''
    return os.path.realpath(raw)


def _is_under(path, root):
    p = os.path.normcase(os.path.abspath(path))
    r = os.path.normcase(os.path.abspath(root))
    if p == r:
        return True
    sep = os.sep
    if not r.endswith(sep):
        r += sep
    return p.startswith(r)


def _is_protected(path, extra_protected=None):
    real = _real(path)
    norm = _norm(path)
    if not real or not norm:
        return True
    real_norm = real.replace('\\', '/')
    norm_slash = norm.replace('\\', '/')
    if real_norm in _PROTECTED_EXACT or norm_slash in _PROTECTED_EXACT:
        return True
    if os.name == 'nt':
        drive, tail = os.path.splitdrive(real)
        if tail in ('', '\\', '/'):
            return True
    base = os.path.basename(real_norm).lower()
    if base in _PROTECTED_BASENAMES:
        return True
    for item in (extra_protected or ()):
        if item and os.path.normcase(_real(item)) == os.path.normcase(real):
            return True
    # Protect key panel subdirectories from recursive deletion
    for critical in (
        '/www/server/panel/config',
        '/www/server/panel/data/default.db',
        '/www/server/panel/class',
        '/www/server/panel/class_v2',
        '/www/server/panel/BTPanel',
        '/www/server/panel/pyenv',
    ):
        if real_norm == critical or _is_under(critical, real_norm):
            return True
    return False


def _arg(get, name, default=None):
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


def _truthy(value):
    if isinstance(value, bool):
        return value
    return str(value or '').strip().lower() in ('1', 'true', 'yes', 'on')


def _format_size(num):
    val = float(max(0, int(num or 0)))
    for unit in ('B', 'KB', 'MB', 'GB', 'TB'):
        if val < 1024.0 or unit == 'TB':
            if unit == 'B':
                return '%d B' % int(val)
            return '%.2f %s' % (val, unit)
        val /= 1024.0
    return '0 B'


def _write_log(message):
    try:
        import public
        public.write_log_gettext('Disk analysis', message)
    except Exception:
        pass


def build_plugin_descriptor(install_path=None):
    panel_dir = os.path.dirname(install_path.rstrip('/\\')) if install_path else PANEL_PATH
    if not install_path:
        install_path = os.path.join(PANEL_PATH, 'plugin')
    plugin_dir = os.path.join(install_path, PLUGIN_NAME)
    main_py = os.path.join(plugin_dir, 'disk_analysis_main.py')
    installed = os.path.isfile(main_py) or os.path.isfile(os.path.join(plugin_dir, 'info.json'))
    return {
        'id': 0,
        'pid': 0,
        'name': PLUGIN_NAME,
        'title': PLUGIN_TITLE,
        'panel_pro': 1,
        'type': 6,
        'ps': PLUGIN_PS,
        'version': PLUGIN_VERSION,
        'shell': '',
        'checks': main_py,
        'install_checks': main_py,
        'uninstall_checks': plugin_dir,
        'uninsatll_checks': plugin_dir,
        'path': plugin_dir,
        'author': PLUGIN_AUTHOR,
        'home': 'https://github.com/krisna112/PanelPro-AA',
        'setup': installed,
        'status': installed,
        'admin': installed,
        'endtime': 0,
        'task': '1',
        'is_beta': False,
        'price': 0,
        'versions': [
            {
                'm_version': '2.0',
                'version': '0',
                'version_msg': PLUGIN_VERSION,
                'update_msg': 'Ocean Panel built-in Disk Analysis & safe junk cleaner (no cloud download needed).',
                'size': 0,
                'dependnet': '',
            }
        ],
    }


def _plugin_files():
    info = {
        'name': PLUGIN_NAME,
        'title': PLUGIN_TITLE,
        'tip': 'lib',
        'ps': PLUGIN_PS,
        'versions': PLUGIN_VERSION,
        'shell': 'disk_analysis.sh',
        'checks': '/www/server/panel/plugin/disk_analysis',
        'author': PLUGIN_AUTHOR,
        'home': 'https://github.com/krisna112/PanelPro-AA',
        'date': '2026-12-29',
        'default': False,
        'display': 0,
        'type': 6,
    }
    install_sh = (
        '#!/bin/bash\n'
        'pluginPath=/www/server/panel/plugin/disk_analysis\n'
        'action=$1\n'
        'if [ "$action" = "install" ]; then\n'
        '    mkdir -p "$pluginPath"\n'
        '    echo "' + PLUGIN_VERSION + '" > "$pluginPath/version_check.pl"\n'
        '    echo "Successify"\n'
        'elif [ "$action" = "uninstall" ]; then\n'
        '    echo "Successify"\n'
        'fi\n'
    )
    main_py = (
        '# coding: utf-8\n'
        '# Ocean Panel built-in Disk Analysis plugin shim.\n'
        'import os, sys\n'
        'for _d in ("/www/server/panel/class", "/www/server/panel/class_v2"):\n'
        '    if _d not in sys.path:\n'
        '        sys.path.insert(0, _d)\n'
        'import ocean_disk_analysis as _impl\n'
        '\n'
        'class disk_analysis_main:\n'
        '    def __init__(self):\n'
        '        self._svc = _impl.ocean_disk_analysis()\n'
        '    def get_overview(self, get=None):\n'
        '        return self._svc.get_overview(get)\n'
        '    def scan_path(self, get=None):\n'
        '        return self._svc.scan_path(get)\n'
        '    def largest_files(self, get=None):\n'
        '        return self._svc.largest_files(get)\n'
        '    def scan_junk(self, get=None):\n'
        '        return self._svc.scan_junk(get)\n'
        '    def clean_junk(self, get=None):\n'
        '        return self._svc.clean_junk(get)\n'
        '    def delete_path(self, get=None):\n'
        '        return self._svc.delete_path(get)\n'
    )
    index_html = (
        '<div id="ocean-disk-root"></div>\n'
        '<script type="text/javascript">\n'
        '(function () {\n'
        '  var src = "' + SCRIPT_ASSET + '";\n'
        '  function boot() {\n'
        '    var root = document.getElementById("ocean-disk-root");\n'
        '    if (root && window.OceanDiskAnalysis && typeof window.OceanDiskAnalysis.render === "function") {\n'
        '      window.OceanDiskAnalysis.render(root);\n'
        '    }\n'
        '  }\n'
        '  if (window.OceanDiskAnalysis && typeof window.OceanDiskAnalysis.render === "function") {\n'
        '    boot();\n'
        '    return;\n'
        '  }\n'
        '  var old = document.querySelector("script[data-ocean-disk]");\n'
        '  if (old) old.remove();\n'
        '  var s = document.createElement("script");\n'
        '  s.src = src;\n'
        '  s.setAttribute("data-ocean-disk", "1");\n'
        '  s.onload = boot;\n'
        '  document.head.appendChild(s);\n'
        '})();\n'
        '</script>\n'
    )
    return {
        'info.json': json.dumps(info, indent=2) + '\n',
        'install.sh': install_sh,
        'disk_analysis_main.py': main_py,
        'index.html': index_html,
        'version_check.pl': PLUGIN_VERSION + '\n',
    }


def render_index_html():
    return _plugin_files()['index.html']


def stage_plugin_package(tmp_root='/www/server/panel/temp', install_path='/www/server/panel/plugin', install_opt='i'):
    stage_dir = os.path.join(tmp_root, PLUGIN_NAME)
    if os.path.isdir(stage_dir):
        shutil.rmtree(stage_dir, ignore_errors=True)
    os.makedirs(stage_dir, 0o700, exist_ok=True)
    files = _plugin_files()
    total_size = 0
    for fname, body in files.items():
        fpath = os.path.join(stage_dir, fname)
        raw = body.encode('utf-8')
        with open(fpath, 'wb') as handle:
            handle.write(raw)
        total_size += len(raw)
    old_version = '0'
    existing_info = os.path.join(install_path, PLUGIN_NAME, 'info.json')
    if os.path.isfile(existing_info):
        try:
            with open(existing_info, 'r', encoding='utf-8') as handle:
                old_version = str(json.load(handle).get('versions') or '0')
        except Exception:
            old_version = '0'
    return {
        'name': PLUGIN_NAME,
        'title': PLUGIN_TITLE,
        'tip': 'lib',
        'ps': PLUGIN_PS,
        'versions': PLUGIN_VERSION,
        'version': PLUGIN_VERSION,
        'author': PLUGIN_AUTHOR,
        'home': 'https://github.com/krisna112/PanelPro-AA',
        'size': total_size,
        'old_version': old_version,
        'tmp_path': stage_dir,
        'install_opt': install_opt,
        'dependent': [],
        'update_msg': 'Ocean Panel built-in Disk Analysis & safe junk cleaner.',
    }


def _dir_size_fast(path, root_dev=None, max_entries=50000):
    total = 0
    count = 0
    if os.name != 'nt' and shutil.which('du'):
        try:
            proc = subprocess.run(
                ['du', '-sx', '-B1', path],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=15,
            )
            if proc.returncode in (0, 1) and proc.stdout:
                first = proc.stdout.decode('utf-8', 'replace').strip().split('\t', 1)[0].strip()
                if first.isdigit():
                    return int(first), 0
        except Exception:
            pass
    stack = [path]
    seen = 0
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    seen += 1
                    if seen > max_entries:
                        return total, count
                    try:
                        st = entry.stat(follow_symlinks=False)
                        if root_dev is not None and os.name != 'nt' and st.st_dev != root_dev:
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            norm_e = entry.path.replace('\\', '/')
                            if norm_e in _SKIP_VIRTUAL_DIRS:
                                continue
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            total += st.st_size
                            count += 1
                    except OSError:
                        continue
        except OSError:
            continue
    return total, count


def _list_partitions():
    mounts = []
    if os.name == 'nt':
        target = os.path.abspath(os.sep)
        try:
            usage = shutil.disk_usage(target)
            mounts.append({
                'path': target,
                'device': target,
                'fstype': 'local',
                'total': usage.total,
                'used': usage.used,
                'free': usage.free,
                'percent': round((usage.used / usage.total * 100.0), 1) if usage.total else 0.0,
            })
        except OSError:
            pass
        return mounts
    seen_devs = set()
    candidates = []
    if os.path.isfile('/proc/mounts'):
        try:
            with open('/proc/mounts', 'r', encoding='utf-8', errors='replace') as handle:
                for line in handle:
                    parts = line.split()
                    if len(parts) < 3:
                        continue
                    dev, mnt, fstype = parts[0], parts[1], parts[2]
                    if fstype in ('proc', 'sysfs', 'tmpfs', 'devtmpfs', 'devpts', 'cgroup', 'cgroup2',
                                  'overlay', 'squashfs', 'debugfs', 'tracefs', 'securityfs', 'fusectl',
                                  'pstore', 'configfs', 'bpf', 'mqueue', 'hugetlbfs', 'autofs', 'nsfs'):
                        continue
                    if not dev.startswith('/dev/'):
                        continue
                    candidates.append((dev, mnt, fstype))
        except OSError:
            pass
    if not candidates:
        candidates = [('/', '/', 'root'), ('/www', '/www', 'data')]
    for dev, mnt, fstype in candidates:
        if dev in seen_devs or not os.path.isdir(mnt):
            continue
        try:
            usage = shutil.disk_usage(mnt)
        except OSError:
            continue
        if usage.total <= 0:
            continue
        seen_devs.add(dev)
        mounts.append({
            'path': mnt,
            'device': dev,
            'fstype': fstype,
            'total': usage.total,
            'used': usage.used,
            'free': usage.free,
            'percent': round((usage.used / usage.total * 100.0), 1),
        })
    return mounts


def _quick_paths():
    candidates = ('/', '/www', '/www/wwwroot', '/www/wwwlogs', '/www/backup', '/www/server', '/var/log', '/var/cache', '/tmp', '/root', '/home')
    return [p for p in candidates if os.path.isdir(p)]


def _is_tmp_protected(name):
    lower = name.lower()
    if lower in {x.lower() for x in _TMP_KEEP_NAMES}:
        return True
    if lower.startswith('systemd-private-') or lower.endswith(('.sock', '.pid', '.lock')):
        return True
    return False


def _collect_dir_items(root, max_age_seconds=0, mode='delete', matcher=None, skip_tmp_names=False):
    items = []
    total = 0
    if not root or not os.path.isdir(root):
        return items, total
    now = time.time()
    try:
        with os.scandir(root) as it:
            for entry in it:
                if skip_tmp_names and _is_tmp_protected(entry.name):
                    continue
                if matcher and not matcher(entry.path, entry.name):
                    continue
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if entry.is_symlink():
                    continue
                if max_age_seconds and (now - st.st_mtime) < max_age_seconds:
                    continue
                if _is_protected(entry.path):
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if mode == 'truncate':
                        continue
                    size, _ = _dir_size_fast(entry.path, max_entries=10000)
                    items.append({'path': entry.path, 'type': 'dir', 'size': size, 'mode': mode})
                    total += size
                elif entry.is_file(follow_symlinks=False):
                    size = st.st_size
                    if mode == 'truncate' and size == 0:
                        continue
                    items.append({'path': entry.path, 'type': 'file', 'size': size, 'mode': mode})
                    total += size
    except OSError:
        pass
    return items, total


def _collect_recursive_files(root, matcher, max_age_seconds=0, mode='delete', max_files=3000):
    items = []
    total = 0
    if not root or not os.path.isdir(root):
        return items, total
    now = time.time()
    seen = 0
    for cur, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(cur, d))]
        for fname in files:
            seen += 1
            if seen > max_files:
                return items, total
            fpath = os.path.join(cur, fname)
            if not matcher(fpath, fname):
                continue
            try:
                st = os.lstat(fpath)
            except OSError:
                continue
            if os.path.islink(fpath):
                continue
            if max_age_seconds and (now - st.st_mtime) < max_age_seconds:
                continue
            if _is_protected(fpath):
                continue
            if mode == 'truncate' and st.st_size == 0:
                continue
            items.append({'path': fpath, 'type': 'file', 'size': st.st_size, 'mode': mode})
            total += st.st_size
    return items, total


def _journal_usage_bytes():
    if os.name == 'nt' or not shutil.which('journalctl'):
        return 0
    try:
        proc = subprocess.run(
            ['journalctl', '--disk-usage'],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        text = proc.stdout.decode('utf-8', 'replace')
        match = re.search(r'([0-9]+(?:\.[0-9]+)?)\s*([KMGT]?)(?:i?B)?', text, re.IGNORECASE)
        if not match:
            return 0
        num = float(match.group(1))
        unit = match.group(2).upper()
        mult = {'': 1, 'K': 1024, 'M': 1024 ** 2, 'G': 1024 ** 3, 'T': 1024 ** 4}.get(unit, 1)
        return int(num * mult)
    except Exception:
        return 0


class ocean_disk_analysis(object):
    def __init__(self, panel_path=None, junk_roots=None):
        self.panel_path = panel_path or PANEL_PATH
        self.junk_roots = junk_roots or {}

    def _root(self, key, default):
        return self.junk_roots.get(key, default)

    def _build_junk_plan(self):
        panel = self.panel_path
        plan = []

        def add_cat(cat_id, title, desc, risk, default_checked, items, cmd_hint=''):
            items_sorted = sorted(items, key=lambda x: x['size'], reverse=True)
            total = sum(int(i['size']) for i in items_sorted)
            plan.append({
                'id': cat_id,
                'title': title,
                'description': desc,
                'risk': risk,
                'default_checked': bool(default_checked),
                'file_count': len(items_sorted),
                'size': total,
                'size_human': _format_size(total),
                'modes': sorted(list({i['mode'] for i in items_sorted})),
                'samples': [
                    {'path': i['path'], 'size': i['size'], 'size_human': _format_size(i['size']), 'mode': i['mode']}
                    for i in items_sorted[:12]
                ],
                'cmd_hint': cmd_hint,
                '_items': items_sorted,
            })

        # 1. Panel temp & leftover update files
        temp_items = []
        p_tmp, _ = _collect_dir_items(self._root('panel_temp', os.path.join(panel, 'temp')), mode='delete')
        temp_items.extend(p_tmp)
        for extra in (self._root('tmp_panel_zip', '/tmp/panel.zip'), self._root('tmp_panel_shell', '/tmp/panelShell.pl')):
            if os.path.isfile(extra) and not os.path.islink(extra):
                try:
                    temp_items.append({'path': extra, 'type': 'file', 'size': os.path.getsize(extra), 'mode': 'delete'})
                except OSError:
                    pass
        data_tmps, _ = _collect_dir_items(
            self._root('panel_data', os.path.join(panel, 'data')),
            matcher=lambda _p, n: n.endswith('.tmp'),
            mode='delete',
        )
        temp_items.extend(data_tmps)
        add_cat(
            'panel_temp',
            'Cache & Temp Panel',
            'File unduhan sementara, sisa ekstraksi plugin, dan file .tmp di folder panel.',
            'low',
            True,
            temp_items,
        )

        # 2. Panel recycle bin
        rb_items = []
        for rb in (self._root('recycle_bin', os.path.join(panel, 'data', 'recycle_bin')), self._root('root_recycle_bin', '/.Recycle_bin')):
            if os.path.isdir(rb):
                found, _ = _collect_dir_items(rb, mode='delete')
                rb_items.extend(found)
        add_cat(
            'recycle_bin',
            'Recycle Bin Panel',
            'File yang sudah pernah dihapus ke tempat sampah panel (permanen jika dibersihkan).',
            'low',
            True,
            rb_items,
        )

        # 3. Web server logs (active .log truncated safely, rotated .gz/.log.1 deleted)
        web_items = []
        for wroot in (
            self._root('wwwlogs', '/www/wwwlogs'),
            self._root('nginx_logs', '/www/server/nginx/logs'),
            self._root('apache_logs', '/www/server/apache/logs'),
        ):
            if not os.path.isdir(wroot):
                continue
            rot, _ = _collect_recursive_files(wroot, lambda _p, n: bool(_LOG_ROTATED_RE.search(n)), mode='delete')
            act, _ = _collect_recursive_files(wroot, lambda _p, n: n.lower().endswith('.log') or n.lower() == 'error_log' or n.lower() == 'access_log', mode='truncate')
            web_items.extend(rot)
            web_items.extend(act)
        add_cat(
            'web_logs',
            'Log Web Server & Situs',
            'File log rotasi (.gz/.log.1) dihapus; file .log aktif dikosongkan ke 0 B agar Nginx/Apache tetap berjalan normal.',
            'low',
            True,
            web_items,
        )

        # 4. Panel logs
        plog_items = []
        logs_dir = self._root('panel_logs', os.path.join(panel, 'logs'))
        if os.path.isdir(logs_dir):
            act_p, _ = _collect_dir_items(logs_dir, matcher=lambda _p, n: n.endswith('.log'), mode='truncate')
            plog_items.extend(act_p)
            req_dir = os.path.join(logs_dir, 'request')
            if os.path.isdir(req_dir):
                old_req, _ = _collect_dir_items(req_dir, max_age_seconds=14 * 86400, matcher=lambda _p, n: n.endswith('.json'), mode='delete')
                plog_items.extend(old_req)
        add_cat(
            'panel_logs',
            'Log Panel Lama',
            'Mengosongkan error.log/task.log panel aktif dan menghapus request log lebih dari 14 hari.',
            'low',
            True,
            plog_items,
        )

        # 5. Package & build caches
        cache_items = []
        for cdir in (
            self._root('apt_cache', '/var/cache/apt/archives'),
            self._root('yum_cache', '/var/cache/yum'),
            self._root('dnf_cache', '/var/cache/dnf'),
            self._root('pip_cache', '/root/.cache/pip'),
            self._root('npm_cache', '/root/.npm/_cacache'),
            self._root('pyenv_cache', os.path.join(panel, 'pyenv', '.cache')),
        ):
            if not os.path.isdir(cdir):
                continue
            if cdir.endswith('archives'):
                found, _ = _collect_dir_items(cdir, matcher=lambda _p, n: n.endswith('.deb'), mode='delete')
            else:
                found, _ = _collect_dir_items(cdir, mode='delete')
            cache_items.extend(found)
        add_cat(
            'package_cache',
            'Cache Paket & Runtime',
            'Cache installer apt/yum/dnf, pip, dan npm yang bisa diunduh ulang bila perlu.',
            'low',
            True,
            cache_items,
        )

        # 6. System temp files older than 3 days
        tmp_items = []
        for tdir in (self._root('sys_tmp', '/tmp'), self._root('var_tmp', '/var/tmp')):
            if os.path.isdir(tdir):
                found, _ = _collect_dir_items(tdir, max_age_seconds=3 * 86400, skip_tmp_names=True, mode='delete')
                tmp_items.extend(found)
        add_cat(
            'system_tmp',
            'File Temp Sistem (> 3 hari)',
            'File sementara lama di /tmp dan /var/tmp (socket, PID, dan lock file dilewati).',
            'low',
            True,
            tmp_items,
        )

        # 7. Rotated system logs
        sys_log_items = []
        slog_root = self._root('var_log', '/var/log')
        if os.path.isdir(slog_root):
            found, _ = _collect_recursive_files(slog_root, lambda _p, n: bool(_LOG_ROTATED_RE.search(n)), mode='delete')
            sys_log_items.extend(found)
        jbytes = _journal_usage_bytes() if not self.junk_roots else 0
        if jbytes > 0:
            sys_log_items.append({'path': 'systemd-journal (vacuum > 7d)', 'type': 'cmd', 'size': jbytes, 'mode': 'command'})
        add_cat(
            'system_logs',
            'Log Sistem Rotasi & Journal',
            'Menghapus log arsip (.gz/.old/.1) di /var/log dan menjalankan journalctl --vacuum-time=7d.',
            'low',
            True,
            sys_log_items,
            cmd_hint='journalctl --vacuum-time=7d' if jbytes > 0 else '',
        )

        # 8. Old backups (> 30 days) — UNCHECKED by default for safety!
        bak_items = []
        for bdir in (
            self._root('backup_site', '/www/backup/site'),
            self._root('backup_db', '/www/backup/database'),
            self._root('backup_panel', '/www/backup/panel'),
        ):
            if os.path.isdir(bdir):
                found, _ = _collect_dir_items(bdir, max_age_seconds=30 * 86400, mode='delete')
                bak_items.extend(found)
        add_cat(
            'old_backups',
            'Backup Lama (> 30 hari)',
            'Opsional — TIDAK dicentang otomatis. Pastikan Anda sudah punya salinan backup terbaru sebelum menghapus.',
            'medium',
            False,
            bak_items,
        )

        # 9. .oceanbak config backups (> 14 days) — UNCHECKED by default
        obak_items = []
        vhost_dir = self._root('vhost_dir', os.path.join(panel, 'vhost'))
        if os.path.isdir(vhost_dir):
            found, _ = _collect_recursive_files(vhost_dir, lambda _p, n: n.endswith('.oceanbak') or '.bak-' in n, max_age_seconds=14 * 86400, mode='delete')
            obak_items.extend(found)
        add_cat(
            'config_backups',
            'Backup Konfigurasi Lama (> 14 hari)',
            'Opsional — file .oceanbak / .bak-* lama di vhost panel (tidak dicentang otomatis).',
            'medium',
            False,
            obak_items,
        )

        return plan

    def _public_categories(self, plan):
        out = []
        for cat in plan:
            row = {k: v for k, v in cat.items() if k != '_items'}
            out.append(row)
        return out

    def get_overview(self, get=None):
        partitions = _list_partitions()
        return {
            'status': True,
            'msg': 'OK',
            'data': {
                'version': PLUGIN_VERSION,
                'partitions': partitions,
                'quick_paths': _quick_paths(),
            },
        }

    def scan_path(self, get=None):
        requested = _arg(get, 'path', '/') or '/'
        target = _norm(requested)
        if not target or not os.path.isdir(target):
            return {'status': False, 'msg': 'Folder tidak ditemukan: %s' % requested}
        try:
            limit = min(200, max(10, int(_arg(get, 'limit', 60) or 60)))
        except Exception:
            limit = 60
        try:
            root_stat = os.lstat(target)
            root_dev = root_stat.st_dev
        except OSError as exc:
            return {'status': False, 'msg': 'Tidak bisa membaca folder: %s' % exc}
        items = []
        total = 0
        try:
            with os.scandir(target) as it:
                for entry in it:
                    norm_e = entry.path.replace('\\', '/')
                    if norm_e in _SKIP_VIRTUAL_DIRS:
                        continue
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if os.name != 'nt' and st.st_dev != root_dev:
                        continue
                    is_link = entry.is_symlink()
                    is_dir = (not is_link) and entry.is_dir(follow_symlinks=False)
                    if is_dir:
                        size, count = _dir_size_fast(entry.path, root_dev=root_dev, max_entries=25000)
                        kind = 'dir'
                    elif is_link:
                        size, count = st.st_size, 0
                        kind = 'link'
                    else:
                        size, count = st.st_size, 1
                        kind = 'file'
                    total += size
                    items.append({
                        'name': entry.name,
                        'path': entry.path,
                        'type': kind,
                        'size': size,
                        'size_human': _format_size(size),
                        'items_count': count,
                        'mtime': int(st.st_mtime),
                        'is_log': (kind == 'file' and entry.name.lower().endswith('.log')),
                        'can_delete': (not is_link) and (not _is_protected(entry.path)),
                    })
        except OSError as exc:
            return {'status': False, 'msg': 'Gagal memindai folder: %s' % exc}
        items.sort(key=lambda x: x['size'], reverse=True)
        for row in items:
            row['percent'] = round((row['size'] / total * 100.0), 1) if total > 0 else 0.0
        parent = os.path.dirname(target.rstrip('/\\')) or ('/' if os.name != 'nt' else target)
        if parent == target:
            parent = ''
        return {
            'status': True,
            'msg': 'OK',
            'data': {
                'path': target,
                'parent': parent,
                'total_size': total,
                'total_human': _format_size(total),
                'total_items': len(items),
                'items': items[:limit],
            },
        }

    def largest_files(self, get=None):
        requested = _arg(get, 'path', '/www' if os.path.isdir('/www') else '/')
        target = _norm(requested)
        if not target or not os.path.isdir(target):
            return {'status': False, 'msg': 'Folder tidak ditemukan: %s' % requested}
        try:
            min_mb = max(1, min(10240, int(_arg(get, 'min_mb', 10) or 10)))
        except Exception:
            min_mb = 10
        try:
            limit = max(5, min(200, int(_arg(get, 'limit', 50) or 50)))
        except Exception:
            limit = 50
        min_bytes = min_mb * 1024 * 1024
        found = []
        visited = 0
        try:
            root_dev = os.lstat(target).st_dev
        except OSError as exc:
            return {'status': False, 'msg': 'Tidak bisa membaca folder: %s' % exc}
        for cur, dirs, files in os.walk(target, followlinks=False):
            kept = []
            for d in dirs:
                full_d = os.path.join(cur, d)
                if full_d.replace('\\', '/') in _SKIP_VIRTUAL_DIRS:
                    continue
                if os.path.islink(full_d):
                    continue
                if os.name != 'nt':
                    try:
                        if os.lstat(full_d).st_dev != root_dev:
                            continue
                    except OSError:
                        continue
                kept.append(d)
            dirs[:] = kept
            for fname in files:
                visited += 1
                if visited > 60000:
                    break
                full_f = os.path.join(cur, fname)
                try:
                    st = os.lstat(full_f)
                except OSError:
                    continue
                if os.path.islink(full_f) or st.st_size < min_bytes:
                    continue
                found.append({
                    'name': fname,
                    'path': full_f,
                    'size': st.st_size,
                    'size_human': _format_size(st.st_size),
                    'mtime': int(st.st_mtime),
                    'is_log': fname.lower().endswith('.log'),
                    'can_delete': not _is_protected(full_f),
                })
            if visited > 60000:
                break
        found.sort(key=lambda x: x['size'], reverse=True)
        return {
            'status': True,
            'msg': 'OK',
            'data': {
                'path': target,
                'min_mb': min_mb,
                'truncated': visited > 60000,
                'files': found[:limit],
            },
        }

    def scan_junk(self, get=None):
        plan = self._build_junk_plan()
        categories = self._public_categories(plan)
        total_all = sum(c['size'] for c in categories)
        total_default = sum(c['size'] for c in categories if c['default_checked'])
        return {
            'status': True,
            'msg': 'OK',
            'data': {
                'categories': categories,
                'total_size': total_all,
                'total_human': _format_size(total_all),
                'recommended_size': total_default,
                'recommended_human': _format_size(total_default),
                'partitions': _list_partitions(),
            },
        }

    def clean_junk(self, get=None):
        raw = _arg(get, 'categories', None)
        if raw is None or raw == '':
            return {'status': False, 'msg': 'Pilih minimal satu kategori sampah untuk dibersihkan.'}
        if isinstance(raw, str):
            raw_text = raw.strip()
            if raw_text.startswith('['):
                try:
                    selected = json.loads(raw_text)
                except Exception:
                    return {'status': False, 'msg': 'Format categories tidak valid.'}
            else:
                selected = [x.strip() for x in raw_text.split(',') if x.strip()]
        elif isinstance(raw, (list, tuple)):
            selected = [str(x).strip() for x in raw if str(x).strip()]
        else:
            return {'status': False, 'msg': 'Format categories tidak valid.'}
        if not selected:
            return {'status': False, 'msg': 'Pilih minimal satu kategori sampah untuk dibersihkan.'}
        plan = self._build_junk_plan()
        by_id = {c['id']: c for c in plan}
        unknown = [cid for cid in selected if cid not in by_id]
        if unknown:
            return {'status': False, 'msg': 'Kategori tidak dikenali: %s' % ', '.join(unknown)}

        freed = 0
        deleted_count = 0
        truncated_count = 0
        skipped_count = 0
        errors = []
        results = []

        for cid in selected:
            cat = by_id[cid]
            cat_freed = 0
            cat_deleted = 0
            cat_truncated = 0
            for item in cat['_items']:
                mode = item.get('mode')
                path = item.get('path')
                if mode == 'command':
                    if cid == 'system_logs' and os.name != 'nt' and shutil.which('journalctl'):
                        before = _journal_usage_bytes()
                        try:
                            subprocess.run(
                                ['journalctl', '--vacuum-time=7d'],
                                stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL,
                                timeout=30,
                            )
                            after = _journal_usage_bytes()
                            diff = max(0, before - after)
                            cat_freed += diff
                            freed += diff
                        except Exception as exc:
                            errors.append('journalctl: %s' % exc)
                    continue
                if _is_protected(path) or os.path.islink(path) or not os.path.lexists(path):
                    skipped_count += 1
                    continue
                try:
                    if mode == 'truncate' and os.path.isfile(path):
                        before = os.path.getsize(path)
                        with open(path, 'wb') as handle:
                            handle.truncate(0)
                        cat_freed += before
                        freed += before
                        cat_truncated += 1
                        truncated_count += 1
                    elif os.path.isdir(path) and not os.path.islink(path):
                        sz = int(item.get('size') or 0)
                        shutil.rmtree(path)
                        cat_freed += sz
                        freed += sz
                        cat_deleted += 1
                        deleted_count += 1
                    elif os.path.isfile(path):
                        sz = os.path.getsize(path)
                        os.remove(path)
                        cat_freed += sz
                        freed += sz
                        cat_deleted += 1
                        deleted_count += 1
                    else:
                        skipped_count += 1
                except OSError as exc:
                    errors.append('%s: %s' % (path, exc))
            results.append({
                'id': cid,
                'title': cat['title'],
                'freed': cat_freed,
                'freed_human': _format_size(cat_freed),
                'deleted': cat_deleted,
                'truncated': cat_truncated,
            })

        msg = 'Pembersihan selesai: %s dibebaskan (%d dihapus, %d log dikosongkan).' % (
            _format_size(freed), deleted_count, truncated_count,
        )
        _write_log(msg)
        return {
            'status': True,
            'msg': msg,
            'data': {
                'freed_bytes': freed,
                'freed_human': _format_size(freed),
                'deleted_count': deleted_count,
                'truncated_count': truncated_count,
                'skipped_count': skipped_count,
                'errors': errors[:20],
                'results': results,
                'partitions': _list_partitions(),
            },
        }

    def delete_path(self, get=None):
        if not _truthy(_arg(get, 'confirm', False)):
            return {'status': False, 'msg': 'Konfirmasi diperlukan untuk menghapus atau mengosongkan path.'}
        requested = _arg(get, 'path', '')
        mode = str(_arg(get, 'mode', 'delete') or 'delete').strip().lower()
        if mode not in ('delete', 'truncate'):
            return {'status': False, 'msg': 'Mode harus delete atau truncate.'}
        target = _norm(requested)
        if not target or not os.path.lexists(target):
            return {'status': False, 'msg': 'Path tidak ditemukan.'}
        if os.path.islink(target):
            return {'status': False, 'msg': 'Menolak operasi pada symlink.'}
        if _is_protected(target):
            return {'status': False, 'msg': 'Path sistem dilindungi dan tidak boleh dihapus lewat Disk Analysis.'}
        try:
            if mode == 'truncate':
                if not os.path.isfile(target):
                    return {'status': False, 'msg': 'Mode truncate hanya untuk file log.'}
                freed = os.path.getsize(target)
                with open(target, 'wb') as handle:
                    handle.truncate(0)
                msg = 'File dikosongkan: %s (%s dibebaskan).' % (target, _format_size(freed))
            elif os.path.isdir(target):
                freed, _ = _dir_size_fast(target, max_entries=50000)
                shutil.rmtree(target)
                msg = 'Folder dihapus: %s (%s dibebaskan).' % (target, _format_size(freed))
            else:
                freed = os.path.getsize(target)
                os.remove(target)
                msg = 'File dihapus: %s (%s dibebaskan).' % (target, _format_size(freed))
        except OSError as exc:
            return {'status': False, 'msg': 'Gagal memproses path: %s' % exc}
        _write_log(msg)
        return {
            'status': True,
            'msg': msg,
            'data': {
                'path': target,
                'mode': mode,
                'freed_bytes': freed,
                'freed_human': _format_size(freed),
                'partitions': _list_partitions(),
            },
        }
