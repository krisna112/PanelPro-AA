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


if __name__ == '__main__':
    unittest.main()
