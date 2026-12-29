# coding: utf-8
import importlib.util
import os
import shutil
import tempfile
import time
import unittest

_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'class', 'ocean_disk_analysis.py'))
_SPEC = importlib.util.spec_from_file_location('ocean_disk_analysis_impl', _PATH)
disk = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(disk)


class OceanDiskAnalysisTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='ocean-disk-')
        self.panel = os.path.join(self.tmp, 'panel')
        self.plugin_dir = os.path.join(self.tmp, 'plugins')
        self.stage_root = os.path.join(self.tmp, 'temp')
        os.makedirs(self.panel)
        os.makedirs(self.plugin_dir)
        os.makedirs(self.stage_root)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_stage_plugin_package_creates_all_files(self):
        meta = disk.stage_plugin_package(self.stage_root, self.plugin_dir)
        self.assertEqual(meta['name'], 'disk_analysis')
        self.assertTrue(os.path.isdir(meta['tmp_path']))
        for name in ('info.json', 'install.sh', 'disk_analysis_main.py', 'index.html', 'version_check.pl'):
            self.assertTrue(os.path.isfile(os.path.join(meta['tmp_path'], name)), name)
        desc = disk.build_plugin_descriptor(self.plugin_dir)
        self.assertEqual(desc['endtime'], 0)
        self.assertFalse(desc['setup'])
        shutil.copytree(meta['tmp_path'], os.path.join(self.plugin_dir, 'disk_analysis'))
        desc2 = disk.build_plugin_descriptor(self.plugin_dir)
        self.assertTrue(desc2['setup'])
        self.assertTrue(desc2['status'])
        self.assertTrue(desc2['admin'])

    def test_scan_path_and_largest_files(self):
        root = os.path.join(self.tmp, 'data')
        big_dir = os.path.join(root, 'big')
        small_dir = os.path.join(root, 'small')
        os.makedirs(big_dir)
        os.makedirs(small_dir)
        big_file = os.path.join(big_dir, 'video.bin')
        with open(big_file, 'wb') as f:
            f.write(b'x' * (2 * 1024 * 1024))
        with open(os.path.join(small_dir, 'a.txt'), 'wb') as f:
            f.write(b'hi')
        svc = disk.ocean_disk_analysis(self.panel)
        res = svc.scan_path({'path': root})
        self.assertTrue(res['status'])
        items = res['data']['items']
        self.assertEqual(items[0]['name'], 'big')
        self.assertEqual(items[0]['size'], 2 * 1024 * 1024)
        self.assertGreater(items[0]['percent'], 99.0)
        lf = svc.largest_files({'path': root, 'min_mb': 1})
        self.assertTrue(lf['status'])
        self.assertEqual(len(lf['data']['files']), 1)
        self.assertEqual(lf['data']['files'][0]['name'], 'video.bin')

    def test_scan_and_clean_junk_truncates_active_logs(self):
        p_tmp = os.path.join(self.panel, 'temp')
        wwwlogs = os.path.join(self.tmp, 'wwwlogs')
        sys_tmp = os.path.join(self.tmp, 'sys_tmp')
        bak_dir = os.path.join(self.tmp, 'bak')
        for d in (p_tmp, wwwlogs, sys_tmp, bak_dir):
            os.makedirs(d)
        temp_file = os.path.join(p_tmp, 'leftover.zip')
        active_log = os.path.join(wwwlogs, 'site.log')
        rot_log = os.path.join(wwwlogs, 'site.log.1.gz')
        old_tmp = os.path.join(sys_tmp, 'old.cache')
        sock_like = os.path.join(sys_tmp, 'mysql.sock')
        old_bak = os.path.join(bak_dir, 'site-old.tar.gz')
        for path, payload in (
            (temp_file, b'z' * 500),
            (active_log, b'l' * 700),
            (rot_log, b'r' * 400),
            (old_tmp, b't' * 300),
            (sock_like, b's' * 100),
            (old_bak, b'b' * 900),
        ):
            with open(path, 'wb') as f:
                f.write(payload)
        past = time.time() - 40 * 86400
        os.utime(old_tmp, (past, past))
        os.utime(sock_like, (past, past))
        os.utime(old_bak, (past, past))

        svc = disk.ocean_disk_analysis(self.panel, junk_roots={
            'panel_temp': p_tmp,
            'tmp_panel_zip': os.path.join(self.tmp, 'missing.zip'),
            'tmp_panel_shell': os.path.join(self.tmp, 'missing.pl'),
            'panel_data': os.path.join(self.tmp, 'missing_data'),
            'recycle_bin': os.path.join(self.tmp, 'missing_rb'),
            'root_recycle_bin': os.path.join(self.tmp, 'missing_rb2'),
            'wwwlogs': wwwlogs,
            'nginx_logs': os.path.join(self.tmp, 'missing_nl'),
            'apache_logs': os.path.join(self.tmp, 'missing_al'),
            'panel_logs': os.path.join(self.tmp, 'missing_plogs'),
            'apt_cache': os.path.join(self.tmp, 'missing_apt'),
            'yum_cache': os.path.join(self.tmp, 'missing_yum'),
            'dnf_cache': os.path.join(self.tmp, 'missing_dnf'),
            'pip_cache': os.path.join(self.tmp, 'missing_pip'),
            'npm_cache': os.path.join(self.tmp, 'missing_npm'),
            'pyenv_cache': os.path.join(self.tmp, 'missing_pyenv'),
            'sys_tmp': sys_tmp,
            'var_tmp': os.path.join(self.tmp, 'missing_vtmp'),
            'var_log': os.path.join(self.tmp, 'missing_vlog'),
            'backup_site': bak_dir,
            'backup_db': os.path.join(self.tmp, 'missing_bdb'),
            'backup_panel': os.path.join(self.tmp, 'missing_bp'),
            'vhost_dir': os.path.join(self.tmp, 'missing_vh'),
        })
        scan = svc.scan_junk()
        self.assertTrue(scan['status'])
        by_id = {c['id']: c for c in scan['data']['categories']}
        self.assertEqual(by_id['panel_temp']['size'], 500)
        self.assertEqual(by_id['web_logs']['size'], 1100)
        self.assertEqual(by_id['system_tmp']['size'], 300)
        self.assertFalse(by_id['old_backups']['default_checked'])

        clean = svc.clean_junk({'categories': ['panel_temp', 'web_logs', 'system_tmp']})
        self.assertTrue(clean['status'])
        self.assertEqual(clean['data']['freed_bytes'], 1900)
        self.assertFalse(os.path.exists(temp_file))
        self.assertFalse(os.path.exists(rot_log))
        self.assertTrue(os.path.exists(active_log))
        self.assertEqual(os.path.getsize(active_log), 0)
        self.assertFalse(os.path.exists(old_tmp))
        self.assertTrue(os.path.exists(sock_like))
        self.assertTrue(os.path.exists(old_bak))

    def test_delete_path_guards(self):
        svc = disk.ocean_disk_analysis(self.panel)
        target = os.path.join(self.tmp, 'junk.log')
        with open(target, 'wb') as f:
            f.write(b'abcd')
        self.assertFalse(svc.delete_path({'path': target, 'mode': 'delete', 'confirm': False})['status'])
        self.assertTrue(svc.delete_path({'path': target, 'mode': 'truncate', 'confirm': True})['status'])
        self.assertEqual(os.path.getsize(target), 0)
        self.assertTrue(svc.delete_path({'path': target, 'mode': 'delete', 'confirm': True})['status'])
        self.assertFalse(os.path.exists(target))
        self.assertFalse(svc.delete_path({'path': os.path.abspath(os.sep), 'mode': 'delete', 'confirm': True})['status'])

    def test_v2_loader_exports(self):
        v2_path = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'class_v2', 'ocean_disk_analysis.py'))
        spec = importlib.util.spec_from_file_location('ocean_disk_analysis_v2', v2_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        for name in ('ocean_disk_analysis', 'build_plugin_descriptor', 'stage_plugin_package', 'render_index_html'):
            self.assertTrue(callable(getattr(mod, name)))
        self.assertIn('ocean-disk-analysis.js?v=1796111369064', mod.render_index_html())


if __name__ == '__main__':
    unittest.main()
