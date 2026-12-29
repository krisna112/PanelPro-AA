# coding: utf-8
# Ocean Panel local WAF loader. The implementation lives in class/ocean_waf.py.
import importlib.util
import os

_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'class', 'ocean_waf.py'))
_SPEC = importlib.util.spec_from_file_location('ocean_waf_impl', _PATH)
_MOD = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MOD)

MARKER = _MOD.MARKER
ocean_waf = _MOD.ocean_waf
normalize_rules = _MOD.normalize_rules
render_nginx = _MOD.render_nginx
apply_rules = _MOD.apply_rules
list_sites = _MOD.list_sites
empty_rules = _MOD.empty_rules
connect_site_conf = _MOD.connect_site_conf
parse_access_logs = _MOD.parse_access_logs
