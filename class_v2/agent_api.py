# coding: utf-8
# Ocean Panel Agent API loader. The implementation lives in class/agent_api.py
# so the v1 and v2 panels cannot drift.
import importlib.util
import os

_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'class', 'agent_api.py'))
_SPEC = importlib.util.spec_from_file_location('ocean_agent_api_impl', _PATH)
_MOD = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MOD)

handle_request = _MOD.handle_request
admin_list = _MOD.admin_list
admin_create = _MOD.admin_create
admin_revoke = _MOD.admin_revoke
admin_set = _MOD.admin_set
settings_page = _MOD.settings_page
agent_prompt = _MOD.agent_prompt
