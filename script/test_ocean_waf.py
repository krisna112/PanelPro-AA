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

    def test_allowlists_methods_extensions_keywords_and_headers(self):
        text = waf.render_nginx(waf.normalize_rules({
            'enabled': True,
            'allowed_ips': ['203.0.113.10'],
            'blocked_ips': ['203.0.113.0/24'],
            'allowed_paths': ['/admin/health'],
            'blocked_paths': ['/admin', '/.env'],
            'allowed_agents': ['Googlebot'],
            'blocked_agents': ['bot'],
            'block_methods': ['trace', 'track'],
            'block_extensions': ['.sql', '*.bak'],
            'blocked_query_keywords': ['union select', '../'],
            'response_code': 444,
            'security_headers': True,
        }))
        self.assertLess(text.index('allow 203.0.113.10/32;'), text.index('deny 203.0.113.0/24;'))
        self.assertIn('set $ocean_waf_skip 0;', text)
        self.assertIn('if ($request_method ~* "^(TRACE|TRACK)$") {', text)
        self.assertIn('return 405;', text)
        self.assertIn('if ($ocean_waf_ua = 1) {', text)
        self.assertIn('return 444;', text)
        self.assertIn('location ^~ /.env {', text)
        self.assertIn('set $ocean_waf_p_0 0;', text)
        self.assertIn(r'location ~* \.(sql|bak)$ {', text)
        self.assertIn('union select', text)
        self.assertIn('add_header X-Content-Type-Options "nosniff" always;', text)
        self.assertNotIn('lua_', text.lower())

    def test_rejects_invalid_extension_method_and_response_code(self):
        with self.assertRaises(ValueError):
            waf.clean_extension('php;return 200')
        with self.assertRaises(ValueError):
            waf.clean_method('GET')
        with self.assertRaises(ValueError):
            waf.clean_response_code(200)
        with self.assertRaises(ValueError):
            waf.clean_keyword('bad"kw')

    def test_connect_site_inserts_include_and_rolls_back_on_failure(self):
        conf = os.path.join(self.vhost, 'plain.example.conf')
        fail_res = waf.connect_site_conf('plain.example', self.vhost, lambda _c: (False, 'bad conf'))
        self.assertFalse(fail_res['ok'])
        with open(conf, 'r', encoding='utf-8') as handle:
            self.assertNotIn('extension/plain.example/', handle.read())
        ok_res = waf.connect_site_conf('plain.example', self.vhost, lambda _c: (True, 'ok'))
        self.assertTrue(ok_res['ok'])
        with open(conf, 'r', encoding='utf-8') as handle:
            updated = handle.read()
        self.assertIn('include /www/server/panel/vhost/nginx/extension/plain.example/*.conf;', updated)
        self.assertTrue(os.path.isfile(conf + '.ocean-waf.bak'))

    def test_connect_site_ignores_single_line_server_block(self):
        single = os.path.join(self.vhost, 'single.example.conf')
        with open(single, 'w', encoding='utf-8') as handle:
            handle.write('server { listen 80; server_name single.example; }\n')
        res = waf.connect_site_conf('single.example', self.vhost, lambda _c: (True, 'ok'))
        self.assertFalse(res['ok'])

    def test_parse_access_logs_classifies_real_hits(self):
        log_root = os.path.join(self.tmp, 'logs')
        os.makedirs(log_root)
        log_file = os.path.join(log_root, 'example.com.log')
        with open(log_file, 'w', encoding='utf-8') as handle:
            handle.write(
                '198.51.100.5 - - [29/Dec/2026:10:15:00 +0800] "GET / HTTP/1.1" 200 1200 "-" "Mozilla/5.0"\n'
                '198.51.100.9 - - [29/Dec/2026:10:16:00 +0800] "GET /.env HTTP/1.1" 403 153 "-" "sqlmap/1.7"\n'
                '198.51.100.9 - - [29/Dec/2026:11:20:00 +0800] "GET /wp-config.php HTTP/1.1" 404 153 "-" "curl/8.0"\n'
                '203.0.113.7 - - [28/Dec/2026:09:00:00 +0800] "TRACE / HTTP/1.1" 405 150 "-" "Nikto"\n'
            )
        rules = waf.normalize_rules({
            'enabled': True,
            'blocked_paths': ['/.env'],
            'blocked_agents': ['sqlmap'],
            'block_methods': ['TRACE'],
        })
        sites = [{'name': 'example.com', 'log_path': log_file}]
        import datetime
        parsed = waf.parse_access_logs(
            sites, rules, log_roots=(log_root,), now=datetime.datetime(2026, 12, 29, 12, 0, 0)
        )
        self.assertEqual(parsed['stats']['total_requests_scanned'], 4)
        self.assertEqual(parsed['stats']['total_blocked'], 3)
        self.assertEqual(parsed['stats']['today_blocked'], 2)
        self.assertEqual(parsed['stats']['by_hour'][10]['count'], 1)
        self.assertEqual(parsed['stats']['by_hour'][11]['count'], 1)
        self.assertEqual(parsed['stats']['top_ips'][0]['ip'], '198.51.100.9')
        self.assertEqual(parsed['stats']['top_ips'][0]['count'], 2)
        self.assertEqual(len(parsed['events']), 3)

        only_403 = waf.parse_access_logs(
            sites, rules, log_roots=(log_root,), status_filter='403',
            now=datetime.datetime(2026, 12, 29, 12, 0, 0),
        )
        self.assertEqual(len(only_403['events']), 1)
        self.assertEqual(only_403['events'][0]['rule_type'], 'User-Agent')

    def test_v2_loader_exports_new_helpers(self):
        v2_path = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'class_v2', 'ocean_waf.py'))
        spec = importlib.util.spec_from_file_location('ocean_waf_v2', v2_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertTrue(callable(mod.connect_site_conf))
        self.assertTrue(callable(mod.parse_access_logs))


if __name__ == '__main__':
    unittest.main()
