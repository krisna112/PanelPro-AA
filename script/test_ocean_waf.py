# coding: utf-8
import importlib.util
import os
import shutil
import tempfile
import unittest

_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'class', 'ocean_waf.py'))
_SPEC = importlib.util.spec_from_file_location('ocean_waf_impl', _PATH)
waf = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(waf)

_SITE = """server
{
    server_name example.com;
    include /www/server/panel/vhost/nginx/extension/example.com/*.conf;
}
"""

_PLAIN = """server
{
    server_name plain.example;
}
"""


class OceanWafTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='ocean-waf-')
        self.vhost = os.path.join(self.tmp, 'vhost', 'nginx')
        os.makedirs(self.vhost)
        with open(os.path.join(self.vhost, 'example.com.conf'), 'w', encoding='utf-8') as handle:
            handle.write(_SITE)
        with open(os.path.join(self.vhost, 'plain.example.conf'), 'w', encoding='utf-8') as handle:
            handle.write(_PLAIN)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_rejects_unsafe_path_and_open_network(self):
        with self.assertRaises(ValueError):
            waf.clean_path('/ok;return 200')
        with self.assertRaises(ValueError):
            waf.clean_path('/')
        with self.assertRaises(ValueError):
            waf.clean_ip('0.0.0.0/0')
        with self.assertRaises(ValueError):
            waf.clean_agent('sql"map')

    def test_render_escapes_user_agent_and_writes_literal_locations(self):
        text = waf.render_nginx(waf.normalize_rules({
            'enabled': True,
            'blocked_ips': ['203.0.113.8', '203.0.113.0/24'],
            'blocked_paths': ['/.env', '/wp-config.php'],
            'blocked_agents': ['sqlmap', 'a+b'],
        }))
        self.assertIn('deny 203.0.113.8/32;', text)
        self.assertIn('deny 203.0.113.0/24;', text)
        self.assertIn('location ^~ /.env {', text)
        self.assertIn('sqlmap', text)
        self.assertIn(r'a\+b', text)
        self.assertNotIn('lua_', text.lower())
        self.assertNotIn('init_by_lua', text.lower())
        self.assertEqual(waf.render_nginx(waf.normalize_rules({'enabled': False})), '')

    def test_apply_writes_only_included_sites_and_restores_on_failure(self):
        target = os.path.join(self.vhost, 'extension', 'example.com', waf.CONF_NAME)
        os.makedirs(os.path.dirname(target))
        with open(target, 'w', encoding='utf-8') as handle:
            handle.write('# old\n')

        def fail(_conf):
            return False, 'nginx: test failed'

        result = waf.apply_rules({
            'enabled': True,
            'blocked_ips': ['203.0.113.9'],
            'sites': ['example.com', 'plain.example', 'missing.example'],
        }, self.vhost, fail)
        self.assertFalse(result['ok'])
        with open(target, 'r', encoding='utf-8') as handle:
            self.assertEqual(handle.read(), '# old\n')
        self.assertIn('plain.example', result['skipped'])

    def test_apply_removes_rules_when_disabled(self):
        target = os.path.join(self.vhost, 'extension', 'example.com', waf.CONF_NAME)
        os.makedirs(os.path.dirname(target))
        with open(target, 'w', encoding='utf-8') as handle:
            handle.write('deny 203.0.113.9;\n')
        other = os.path.join(os.path.dirname(target), 'custom.conf')
        with open(other, 'w', encoding='utf-8') as handle:
            handle.write('return 200;\n')

        result = waf.apply_rules({'enabled': False}, self.vhost, lambda _conf: (True, 'ok'))
        self.assertTrue(result['ok'])
        self.assertIn('example.com', result['written'])
        self.assertFalse(os.path.exists(target))
        self.assertTrue(os.path.isfile(other))

    def test_save_keeps_store_only_after_a_good_test(self):
        panel = os.path.join(self.tmp, 'panel')
        vhost = os.path.join(panel, 'vhost', 'nginx')
        os.makedirs(vhost)
        with open(os.path.join(vhost, 'example.com.conf'), 'w', encoding='utf-8') as handle:
            handle.write(_SITE)
        service = waf.ocean_waf(panel, tester=lambda _conf: (True, 'syntax ok'), reloader=lambda: (True, 'reloaded'))
        payload = type('Get', (), {})()
        payload.enabled = True
        payload.blocked_paths = ['/.env']
        payload.blocked_ips = []
        payload.blocked_agents = []
        payload.sites = []
        saved = service.save_rules(payload)
        self.assertTrue(saved['status'])
        self.assertTrue(saved['data']['reloaded'])
        stored = service.read_rules()
        self.assertEqual(stored['blocked_paths'], ['/.env'])
        target = os.path.join(vhost, 'extension', 'example.com', waf.CONF_NAME)
        with open(target, 'r', encoding='utf-8') as handle:
            self.assertIn('location ^~ /.env {', handle.read())


if __name__ == '__main__':
    unittest.main()
