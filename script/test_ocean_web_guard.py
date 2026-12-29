# coding: utf-8
import importlib.util
import os
import shutil
import tempfile
import unittest

_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'class', 'web_guard.py'))
_SPEC = importlib.util.spec_from_file_location('ocean_web_guard_impl', _PATH)
guard = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(guard)

_NGINX_WEAK = """server
{
    server_name example.com;
    location ~ ^/(\\.user.ini|\\.htaccess|\\.git|\\.env|\\.svn|\\.project|LICENSE|README.md)
    {
        return 404;
    }
    location ~ \\.well-known{
        allow all;
    }
}
"""

_NGINX_NODE = """server {
    location ~ ^/(\\.user.ini|\\.htaccess|\\.git|\\.svn|\\.project|LICENSE|README.md|package.json|package-lock.json|\\.env|node_modules) {
        return 404;
    }
}
"""

_APACHE_WEAK = """<VirtualHost *:80>
    #DENY FILES
     <Files ~ (\\.user.ini|\\.htaccess|\\.git|\\.svn|\\.project|LICENSE|README.md)$>
       Order allow,deny
       Deny from all
    </Files>
</VirtualHost>
"""

_ALREADY_STRONG = """server {
    # OCEAN-GUARD sensitive files and database dumps
    location ~* \\.env { return 404; }
}
"""


class WebGuardTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='ocean-guard-')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_patch_replaces_short_nginx_and_apache_rules(self):
        nginx = guard.patch_text(_NGINX_WEAK)
        self.assertIn('OCEAN-GUARD', nginx)
        self.assertIn('wp-config\\.php', nginx)
        self.assertIn('\\.sql', nginx)
        self.assertNotIn('location ~ ^/', nginx)
        self.assertIn('well-known', nginx)
        node = guard.patch_text(_NGINX_NODE)
        self.assertIn('/(\\.git|', node)
        apache = guard.patch_text(_APACHE_WEAK)
        self.assertIn('FilesMatch', apache)
        self.assertIn('DirectoryMatch', apache)
        self.assertNotIn('<Files ~', apache)
        self.assertIsNone(guard.patch_text(nginx))
        self.assertIsNone(guard.patch_text(_ALREADY_STRONG))
        self.assertIsNone(guard.patch_text('server { listen 80; }\n'))

    def test_failed_server_test_restores_the_original_file(self):
        nginx_dir = os.path.join(self.tmp, 'vhost', 'nginx')
        os.makedirs(nginx_dir)
        path = os.path.join(nginx_dir, 'example.com.conf')
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write(_NGINX_WEAK)
        calls = []
        result = guard.protect_deployed_sites(
            os.path.join(self.tmp, 'vhost'),
            tester=lambda kind: calls.append(kind) or False,
            panel_path=self.tmp,
        )
        self.assertEqual(calls, ['nginx'])
        self.assertEqual(result['changed'], [])
        self.assertEqual(result['restored'], [path])
        with open(path, 'r', encoding='utf-8') as handle:
            self.assertEqual(handle.read(), _NGINX_WEAK)

    def test_successful_patch_is_not_applied_twice(self):
        nginx_dir = os.path.join(self.tmp, 'vhost', 'nginx')
        os.makedirs(nginx_dir)
        path = os.path.join(nginx_dir, 'example.com.conf')
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write(_NGINX_WEAK)
        reloaded = []
        result = guard.protect_deployed_sites(
            os.path.join(self.tmp, 'vhost'),
            tester=lambda kind: True,
            reload_cb=reloaded.append,
            panel_path=self.tmp,
        )
        self.assertEqual(result['changed'], [path])
        self.assertEqual(reloaded, ['nginx'])
        with open(path, 'r', encoding='utf-8') as handle:
            patched = handle.read()
        self.assertIn('OCEAN-GUARD', patched)
        again = guard.protect_deployed_sites(
            os.path.join(self.tmp, 'vhost'),
            tester=lambda kind: True,
            reload_cb=reloaded.append,
            panel_path=self.tmp,
        )
        self.assertEqual(again['changed'], [])
        self.assertEqual(reloaded, ['nginx'])

    def test_published_version_is_read_from_common_py(self):
        text = "        g.version = '8.29.1'\n        g.title = 'Ocean Panel'\n"
        self.assertEqual(guard.parse_panel_version(text), '8.29.1')
        self.assertEqual(guard.parse_panel_version('no version here'), '')
        original = guard.github_version
        try:
            guard.github_version = lambda timeout=8: '8.29.1'
            info = guard.apply_ocean_version({'version': '8.29.0', 'pro': {'version': '8.29.0'}})
            self.assertEqual(info['version'], '8.29.1')
            self.assertEqual(info['pro']['version'], '8.29.1')
            guard.github_version = lambda timeout=8: ''
            same = guard.apply_ocean_version({'version': '8.29.0'})
            self.assertEqual(same['version'], '8.29.0')
            self.assertNotIn('ocean_version', same)
        finally:
            guard.github_version = original

    def test_panel_database_and_share_secrets_are_blocked(self):
        panel = os.path.join(self.tmp, 'panel')
        os.makedirs(os.path.join(panel, 'data'))
        os.makedirs(os.path.join(panel, 'ssl'))
        database = os.path.join(panel, 'data', 'default.db')
        key = os.path.join(panel, 'ssl', 'privateKey.pem')
        cert = os.path.join(panel, 'ssl', 'certificate.pem')
        site = os.path.join(self.tmp, 'index.html')
        for path in (database, key, cert, site):
            with open(path, 'w', encoding='utf-8') as handle:
                handle.write('x')
        self.assertTrue(guard.download_blocked(database, panel_path=panel, mysql_roots=()))
        self.assertTrue(guard.download_blocked(key, panel_path=panel, mysql_roots=()))
        self.assertFalse(guard.download_blocked(cert, panel_path=panel, mysql_roots=()))
        self.assertFalse(guard.download_blocked(site, panel_path=panel, mysql_roots=()))
        mysql = os.path.join(self.tmp, 'mysql')
        os.makedirs(mysql)
        dump = os.path.join(mysql, 'ibdata1')
        with open(dump, 'w', encoding='utf-8') as handle:
            handle.write('x')
        self.assertTrue(guard.download_blocked(dump, panel_path=panel, mysql_roots=(mysql,)))
        self.assertTrue(guard.share_blocked(os.path.join(self.tmp, 'site', '.env')))
        self.assertTrue(guard.share_blocked(os.path.join(self.tmp, 'backup.sql')))
        self.assertFalse(guard.share_blocked(site))

    def test_nginx_test_uses_the_panel_config_path(self):
        conf = os.path.join(self.tmp, 'nginx.conf')
        with open(conf, 'w', encoding='utf-8') as handle:
            handle.write('events {}\n')
        args = guard.nginx_test_command(os.path.join(self.tmp, 'nginx'), conf)
        self.assertEqual(args[1:], ['-t', '-c', conf])

    def test_failed_guard_backup_is_restored_and_kept(self):
        nginx_dir = os.path.join(self.tmp, 'vhost', 'nginx')
        os.makedirs(nginx_dir)
        conf = os.path.join(nginx_dir, 'example.com.conf')
        bak = conf + '.ocean-guard.bak'
        good = 'server {\n    listen 80;\n}\n'
        bad = good + '    # OCEAN-GUARD broken\n'
        with open(conf, 'w', encoding='utf-8') as handle:
            handle.write(bad)
        with open(bak, 'w', encoding='utf-8') as handle:
            handle.write(good)

        def tester():
            with open(conf, 'r', encoding='utf-8') as handle:
                return 'OCEAN-GUARD' not in handle.read()

        restored = guard.restore_guard_backups(os.path.join(self.tmp, 'vhost'), tester)
        self.assertEqual(restored, [conf])
        with open(conf, 'r', encoding='utf-8') as handle:
            self.assertEqual(handle.read(), good)
        self.assertTrue(os.path.isfile(bak))

    def test_restore_rolls_back_when_the_backup_still_fails(self):
        nginx_dir = os.path.join(self.tmp, 'vhost', 'nginx')
        os.makedirs(nginx_dir)
        conf = os.path.join(nginx_dir, 'example.com.conf')
        bak = conf + '.ocean-guard.bak'
        bad = 'server { # OCEAN-GUARD broken }\n'
        other = 'server { listen 80; }\n'
        with open(conf, 'w', encoding='utf-8') as handle:
            handle.write(bad)
        with open(bak, 'w', encoding='utf-8') as handle:
            handle.write(other)
        restored = guard.restore_guard_backups(os.path.join(self.tmp, 'vhost'), lambda: False)
        self.assertEqual(restored, [])
        with open(conf, 'r', encoding='utf-8') as handle:
            self.assertIn('OCEAN-GUARD', handle.read())
        with open(bak, 'r', encoding='utf-8') as handle:
            self.assertEqual(handle.read(), other)

    def test_recover_starts_nginx_only_after_a_good_test(self):
        calls = []
        started = guard.recover_nginx(
            os.path.join(self.tmp, 'vhost'),
            panel_path=self.tmp,
            tester=lambda: True,
            starter=lambda: calls.append('start') or (True, 'ok'),
        )
        self.assertEqual(calls, ['start'])
        self.assertTrue(started['running'])
        calls.clear()
        stayed = guard.recover_nginx(
            os.path.join(self.tmp, 'vhost'),
            panel_path=self.tmp,
            tester=lambda: False,
            starter=lambda: calls.append('start') or (True, 'no'),
        )
        self.assertEqual(calls, [])
        self.assertFalse(stayed['running'])
        self.assertIn('configuration test failed', stayed['detail'])

    def test_missing_nginx_binary_does_not_start_anything(self):
        real = guard.os.path.isfile

        def wrapped(path):
            if path == guard.NGINX_BIN:
                return False
            return real(path)

        guard.os.path.isfile = wrapped
        try:
            result = guard.recover_nginx(os.path.join(self.tmp, 'missing'), panel_path=self.tmp)
        finally:
            guard.os.path.isfile = real
        self.assertEqual(result['detail'], 'nginx binary not found')
        self.assertFalse(result['running'])
        self.assertFalse(result['started'])

    def test_nginx_reload_uses_the_panel_config_path(self):
        conf = os.path.join(self.tmp, 'nginx.conf')
        with open(conf, 'w', encoding='utf-8') as handle:
            handle.write('events {}\n')
        args = guard.nginx_reload_command(os.path.join(self.tmp, 'nginx'), conf)
        self.assertEqual(args[1:], ['-c', conf, '-s', 'reload'])
        missing = guard.nginx_reload_command(os.path.join(self.tmp, 'nginx'), os.path.join(self.tmp, 'none.conf'))
        self.assertEqual(missing[1:], ['-s', 'reload'])

    def test_repair_lua_path_restores_conf_and_guards_init_script(self):
        vhost_nginx = os.path.join(self.tmp, 'vhost', 'nginx')
        lua_dir = os.path.join(self.tmp, 'lua')
        os.makedirs(vhost_nginx)
        os.makedirs(os.path.join(lua_dir, 'resty'))
        with open(os.path.join(lua_dir, 'resty', 'core.lua'), 'w', encoding='utf-8') as handle:
            handle.write('return {}\n')
        with open(os.path.join(vhost_nginx, 'btwaf.conf'), 'w', encoding='utf-8') as handle:
            handle.write('# ocean-waf-off lua_package_path "/www/server/btwaf/?.lua";\n')
        nginx_conf = os.path.join(self.tmp, 'nginx.conf')
        original_conf = 'http {\n\tinclude proxy.conf;\n}\n'
        with open(nginx_conf, 'w', encoding='utf-8') as handle:
            handle.write(original_conf)
        init_script = os.path.join(self.tmp, 'nginx.init')
        original_init = (
            'if [ ! -f "/www/server/panel/vhost/nginx/btwaf.conf" ]; then\n'
            '\tsed -i "/lua_package_path/d" /www/server/nginx/conf/nginx.conf\n'
            'else\n'
            '\tif [ -d "/www/server/btwaf" ]; then\n'
            '\t\techo ok\n'
            '\tfi\n'
            '\tsed -i "/lua_package_path/d" /www/server/nginx/conf/nginx.conf\n'
            'fi\n'
            'reload)\n'
            '\t\tif ! systemctl is-active --quiet $BT_UNIT || ! bt_alive; then\n'
            '\t\t\tbt_restart >/dev/null 2>&1\n'
            '\t\tfi\n'
            '\t\tsystemctl reload $BT_UNIT || { echo " failed"; exit 1; }\n'
        )
        with open(init_script, 'w', encoding='utf-8', newline='\n') as handle:
            handle.write(original_init)

        res = guard.repair_nginx_lua_path(
            vhost_root=os.path.join(self.tmp, 'vhost'),
            nginx_conf=nginx_conf,
            init_script=init_script,
            lua_dirs=(lua_dir,),
            tester=lambda: True,
        )
        self.assertTrue(res['repaired'])
        self.assertEqual(res['lua_dir'], lua_dir)
        # On Windows temp paths contain '\', so exercise the sed guard with a POSIX path too.
        if '\\' in lua_dir:
            self.assertTrue(guard.patch_nginx_init_script(init_script, '/www/server/nginx/lib/lua'))
        else:
            self.assertTrue(res['init_patched'])
        with open(nginx_conf, 'r', encoding='utf-8') as handle:
            updated_conf = handle.read()
        self.assertIn('lua_package_path "{}/?.lua;;";'.format(lua_dir), updated_conf)
        with open(nginx_conf + '.ocean-guard.bak', 'r', encoding='utf-8') as handle:
            self.assertEqual(handle.read(), original_conf)
        with open(init_script, 'r', encoding='utf-8') as handle:
            updated_init = handle.read()
        self.assertIn('grep -qsE "^[[:space:]]*lua_package_path[[:space:]]"', updated_init)
        self.assertIn('bt_restart || { echo " failed"; exit 1; }', updated_init)
        self.assertNotIn('bt_restart >/dev/null 2>&1', updated_init)
        # First branch (when btwaf.conf does not exist) must stay untouched.
        self.assertTrue(updated_init.startswith(
            'if [ ! -f "/www/server/panel/vhost/nginx/btwaf.conf" ]; then\n'
            '\tsed -i "/lua_package_path/d" /www/server/nginx/conf/nginx.conf\n'
        ))
        # Second call sees the configured directive and does not rewrite.
        again = guard.repair_nginx_lua_path(
            vhost_root=os.path.join(self.tmp, 'vhost'),
            nginx_conf=nginx_conf,
            init_script=init_script,
            lua_dirs=(lua_dir,),
            tester=lambda: True,
        )
        self.assertFalse(again['repaired'])
        self.assertEqual(again['reason'], 'already-configured')
        self.assertFalse(again['init_patched'])

    def test_repair_lua_path_skips_when_vhost_defines_active_directive(self):
        vhost_nginx = os.path.join(self.tmp, 'vhost', 'nginx')
        lua_dir = os.path.join(self.tmp, 'lua')
        os.makedirs(vhost_nginx)
        os.makedirs(os.path.join(lua_dir, 'resty'))
        with open(os.path.join(lua_dir, 'resty', 'core.lua'), 'w', encoding='utf-8') as handle:
            handle.write('return {}\n')
        with open(os.path.join(vhost_nginx, 'btwaf.conf'), 'w', encoding='utf-8') as handle:
            handle.write('lua_package_path "/www/server/btwaf/?.lua";\n')
        nginx_conf = os.path.join(self.tmp, 'nginx.conf')
        original = 'http {\n    include proxy.conf;\n}\n'
        with open(nginx_conf, 'w', encoding='utf-8') as handle:
            handle.write(original)

        res = guard.repair_nginx_lua_path(
            vhost_root=os.path.join(self.tmp, 'vhost'),
            nginx_conf=nginx_conf,
            init_script='',
            lua_dirs=(lua_dir,),
            tester=lambda: True,
        )
        self.assertFalse(res['repaired'])
        self.assertEqual(res['reason'], 'active-vhost-lua-path')
        with open(nginx_conf, 'r', encoding='utf-8') as handle:
            self.assertEqual(handle.read(), original)

    def test_repair_lua_path_rolls_back_when_config_test_fails(self):
        lua_dir = os.path.join(self.tmp, 'lua')
        os.makedirs(os.path.join(lua_dir, 'resty'))
        with open(os.path.join(lua_dir, 'resty', 'core.lua'), 'w', encoding='utf-8') as handle:
            handle.write('return {}\n')
        nginx_conf = os.path.join(self.tmp, 'nginx.conf')
        original = 'http {\n    include proxy.conf;\n}\n'
        with open(nginx_conf, 'w', encoding='utf-8') as handle:
            handle.write(original)

        res = guard.repair_nginx_lua_path(
            vhost_root=os.path.join(self.tmp, 'vhost'),
            nginx_conf=nginx_conf,
            init_script='',
            lua_dirs=(lua_dir,),
            tester=lambda: False,
        )
        self.assertFalse(res['repaired'])
        self.assertEqual(res['reason'], 'config-test-failed')
        with open(nginx_conf, 'r', encoding='utf-8') as handle:
            self.assertEqual(handle.read(), original)

    def test_repair_lua_path_reports_missing_resty_core(self):
        nginx_conf = os.path.join(self.tmp, 'nginx.conf')
        original = 'http {\n    include proxy.conf;\n}\n'
        with open(nginx_conf, 'w', encoding='utf-8') as handle:
            handle.write(original)
        res = guard.repair_nginx_lua_path(
            vhost_root=os.path.join(self.tmp, 'vhost'),
            nginx_conf=nginx_conf,
            init_script='',
            lua_dirs=(os.path.join(self.tmp, 'missing-lua'),),
            tester=lambda: True,
        )
        self.assertFalse(res['repaired'])
        self.assertEqual(res['reason'], 'resty-core-not-found')
        with open(nginx_conf, 'r', encoding='utf-8') as handle:
            self.assertEqual(handle.read(), original)

    def test_recover_retries_once_after_resty_core_repair(self):
        state = {'starts': 0, 'repairs': 0}

        def starter():
            state['starts'] += 1
            if state['starts'] == 1:
                return False, "failed to load the 'resty.core' module"
            return True, 'ok'

        def repair():
            state['repairs'] += 1
            return {'repaired': True, 'reason': 'ok', 'lua_dir': '/www/server/nginx/lib/lua', 'init_patched': True}

        res = guard.recover_nginx(
            os.path.join(self.tmp, 'vhost'),
            panel_path=self.tmp,
            tester=lambda: True,
            starter=starter,
            lua_repair=repair,
        )
        self.assertTrue(res['running'])
        self.assertTrue(res['started'])
        self.assertEqual(state['starts'], 2)
        self.assertEqual(state['repairs'], 1)
        self.assertTrue(res['lua_repair']['repaired'])

        other_repairs = []
        failed = guard.recover_nginx(
            os.path.join(self.tmp, 'vhost'),
            panel_path=self.tmp,
            tester=lambda: True,
            starter=lambda: (False, 'bind() to 0.0.0.0:80 failed'),
            lua_repair=lambda: other_repairs.append(1) or {'repaired': True},
        )
        self.assertFalse(failed['running'])
        self.assertEqual(other_repairs, [])

    def test_v2_loader_exports_nginx_helpers(self):
        v2_path = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'class_v2', 'web_guard.py'))
        spec = importlib.util.spec_from_file_location('ocean_web_guard_v2', v2_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertTrue(callable(mod.nginx_reload_command))
        self.assertTrue(callable(mod.patch_nginx_init_script))
        self.assertTrue(callable(mod.repair_nginx_lua_path))


if __name__ == '__main__':
    unittest.main()
