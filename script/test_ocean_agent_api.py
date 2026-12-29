# coding: utf-8
import importlib.util
import os
import shutil
import tempfile
import unittest

_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'class', 'agent_api.py'))
_SPEC = importlib.util.spec_from_file_location('ocean_agent_api_impl', _PATH)
api = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(api)


class AgentApiTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='ocean-agent-')
        self.root = os.path.join(self.tmp, 'wwwroot')
        self.private = os.path.join(self.root, 'private')
        self.outside = os.path.join(self.tmp, 'outside.txt')
        os.makedirs(os.path.join(self.root, 'site'))
        os.makedirs(self.private)
        with open(os.path.join(self.root, 'site', 'index.html'), 'w', encoding='utf-8') as handle:
            handle.write('hello ocean')
        with open(os.path.join(self.private, 'secret.txt'), 'w', encoding='utf-8') as handle:
            handle.write('secret')
        with open(self.outside, 'w', encoding='utf-8') as handle:
            handle.write('nope')
        self.policy = api.PathPolicy([self.root], [self.private])
        self.files = api.FileOps(self.policy)
        self.store = api.AgentStore(os.path.join(self.tmp, 'keys.json'))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_key_is_hashed_and_shown_once(self):
        created = self.store.create('Cursor', ['files', 'terminal'])
        self.assertNotIn('hash', created)
        self.assertTrue(created['key'].startswith('opk_'))
        with open(self.store.path, 'r', encoding='utf-8') as handle:
            saved = handle.read()
        self.assertNotIn(created['key'], saved)
        self.assertEqual(self.store.verify(created['key'])['name'], 'Cursor')
        self.assertIsNone(self.store.verify(created['key'] + 'aa'))
        listed = self.store.list_public()
        self.assertNotIn('key', listed[0])
        self.assertNotIn('hash', listed[0])
        self.store.set_enabled(created['id'], False)
        with self.assertRaises(api.AgentError):
            self.store.verify(created['key'])
        self.store.revoke(created['id'])
        self.assertIsNone(self.store.verify(created['key']))

    def test_path_jail(self):
        inside = os.path.join(self.root, 'site', 'index.html')
        self.assertEqual(self.files.read(inside)['content'], 'hello ocean')
        with self.assertRaises(api.AgentError):
            self.files.read(self.outside)
        with self.assertRaises(api.AgentError):
            self.files.read(os.path.join(self.root, '..', 'outside.txt'))
        with self.assertRaises(api.AgentError):
            self.files.read(os.path.join(self.private, 'secret.txt'))
        with self.assertRaises(api.AgentError):
            self.files.delete(self.root, True)

    def test_file_edit_copy_and_search(self):
        path = os.path.join(self.root, 'site', 'app.txt')
        self.files.write(path, 'one')
        self.files.write(path, 'two')
        self.assertTrue(os.path.isfile(path + '.oceanbak'))
        self.assertEqual(self.files.read(path)['content'], 'two')
        self.files.append(path, '\nthree')
        copied = os.path.join(self.root, 'site', 'copy.txt')
        self.files.copy(path, copied)
        moved = os.path.join(self.root, 'moved.txt')
        self.files.move(copied, moved)
        self.assertFalse(os.path.exists(copied))
        self.assertIn('three', self.files.read(moved)['content'])
        self.files.mkdir(os.path.join(self.root, 'nested', 'dir'))
        self.assertTrue(os.path.isdir(os.path.join(self.root, 'nested', 'dir')))
        folder = os.path.join(self.root, 'site')
        with self.assertRaises(api.AgentError):
            self.files.delete(folder, False)
        found = self.files.search(self.root, 'hello')
        self.assertTrue(any(row['path'].endswith('index.html') for row in found['matches']))
        hidden = self.files.search(self.root, 'secret')
        self.assertEqual(hidden['matches'], [])
        names = [row['name'] for row in self.files.list_dir(self.root)['items']]
        self.assertNotIn('private', names)
        self.files.chmod(path, '640')
        with self.assertRaises(api.AgentError):
            self.files.chmod(path, '4755')
        self.files.delete(path)
        self.assertFalse(os.path.exists(path))

    def test_scopes_and_terminal_guard(self):
        record = {'id': 'abcd', 'scopes': ['files']}
        ctx = {'run': lambda command, cwd, timeout: {'exit': 0, 'stdout': 'ok', 'stderr': '', 'timed_out': False}}
        tool = api.Dispatcher(self.policy, ctx)
        with self.assertRaises(api.AgentError):
            tool.dispatch(record, {'action': 'terminal.run', 'command': 'ls'})
        record['scopes'] = ['terminal']
        result = tool.dispatch(record, {'action': 'terminal.run', 'command': 'echo hi'})
        self.assertEqual(result['stdout'], 'ok')
        with self.assertRaises(api.AgentError):
            tool.dispatch(record, {'action': 'terminal.run', 'command': 'rm -rf /'})
        self.assertIsNone(api.command_blocked('rm -rf /www/wwwroot/site/cache'))
        self.assertIsNotNone(api.command_blocked('mkfs.ext4 /dev/sda'))
        self.assertIsNotNone(api.command_blocked('mysqldump -uroot app'))
        self.assertIsNotNone(api.command_blocked('/usr/bin/mysql -e "select 1"'))
        self.assertIsNotNone(api.command_blocked('cat /www/wwwroot/site/.env'))
        self.assertIsNone(api.command_blocked('/etc/init.d/mysql restart'))
        self.assertEqual(api.parse_scopes(None), ['files', 'service', 'deploy'])
        self.assertIn('terminal', api.parse_scopes(['files', 'terminal']))

    def test_service_names_are_fixed(self):
        init = os.path.join(self.tmp, 'init.d')
        os.makedirs(init)
        nginx = os.path.join(init, 'nginx')
        php = os.path.join(init, 'php-fpm-82')
        for path in (nginx, php):
            with open(path, 'w', encoding='utf-8') as handle:
                handle.write('#!/bin/sh\n')
        jobs = api.resolve_service('nginx', 'reload', None, init, {})
        self.assertEqual(jobs[0]['command'], nginx + ' reload')
        php_jobs = api.resolve_service('php', 'restart', '82', init, {})
        self.assertIn('php-fpm-82', php_jobs[0]['command'])
        with self.assertRaises(api.AgentError):
            api.resolve_service('custom', 'restart', None, init, {})
        with self.assertRaises(api.AgentError):
            api.resolve_service('php', 'reload', '8', init, {})

    def test_v2_loader_exports_the_api(self):
        path = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'class_v2', 'agent_api.py'))
        spec = importlib.util.spec_from_file_location('ocean_agent_api_v2_loader', path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertTrue(callable(mod.handle_request))
        self.assertTrue(callable(mod.admin_create))
        self.assertTrue(callable(mod.settings_page))

    def test_symlink_cannot_leave_the_root(self):
        link = os.path.join(self.root, 'escape')
        try:
            os.symlink(self.outside, link)
        except OSError:
            self.skipTest('symlink is not available')
        with self.assertRaises(api.AgentError):
            self.files.read(link)

    def test_secret_and_dump_files_stay_unreadable(self):
        site = os.path.join(self.root, 'site')
        env = os.path.join(site, '.env')
        dump = os.path.join(site, 'backup.sql')
        page = os.path.join(site, 'index.php')
        for path, text in ((env, 'DB_PASSWORD=hidden'), (dump, 'CREATE TABLE'), (page, '<?php echo 1;')):
            with open(path, 'w', encoding='utf-8') as handle:
                handle.write(text)
        os.makedirs(os.path.join(site, '.ssh'))
        with open(os.path.join(site, '.ssh', 'id_rsa'), 'w', encoding='utf-8') as handle:
            handle.write('key')
        for path in (env, dump, os.path.join(site, '.ssh', 'id_rsa'), os.path.join(site, 'wp-config.php')):
            with self.assertRaises(api.AgentError):
                self.files.read(path)
        with self.assertRaises(api.AgentError):
            self.files.write(env, 'DB_PASSWORD=changed')
        names = [row['name'] for row in self.files.list_dir(site)['items']]
        self.assertNotIn('.env', names)
        self.assertNotIn('backup.sql', names)
        self.assertNotIn('.ssh', names)
        self.assertIn('index.php', names)
        found = self.files.search(site, 'DB_PASSWORD')
        self.assertEqual(found['matches'], [])
        copied = os.path.join(self.root, 'copied-site')
        self.files.copy(site, copied)
        self.assertTrue(os.path.isfile(os.path.join(copied, 'index.php')))
        self.assertFalse(os.path.exists(os.path.join(copied, '.env')))
        self.assertFalse(os.path.exists(os.path.join(copied, 'backup.sql')))


if __name__ == '__main__':
    unittest.main()
