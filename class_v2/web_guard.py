# coding: utf-8
# Ocean Panel web guard loader. The implementation lives in class/web_guard.py.
import importlib.util
import os

_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'class', 'web_guard.py'))
_SPEC = importlib.util.spec_from_file_location('ocean_web_guard_impl', _PATH)
_MOD = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MOD)

MARKER = _MOD.MARKER
NGINX_GUARD = _MOD.NGINX_GUARD
APACHE_GUARD = _MOD.APACHE_GUARD
nginx_guard_for_format = _MOD.nginx_guard_for_format
patch_text = _MOD.patch_text
protect_deployed_sites = _MOD.protect_deployed_sites
recover_nginx = _MOD.recover_nginx
restore_guard_backups = _MOD.restore_guard_backups
nginx_test_command = _MOD.nginx_test_command
nginx_reload_command = _MOD.nginx_reload_command
patch_nginx_init_script = _MOD.patch_nginx_init_script
repair_nginx_lua_path = _MOD.repair_nginx_lua_path
download_blocked = _MOD.download_blocked
share_blocked = _MOD.share_blocked
parse_panel_version = _MOD.parse_panel_version
github_version = _MOD.github_version
apply_ocean_version = _MOD.apply_ocean_version
