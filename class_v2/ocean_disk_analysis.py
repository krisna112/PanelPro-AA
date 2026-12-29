# coding: utf-8
# Ocean Panel built-in Disk Analysis loader. Implementation lives in
# class/ocean_disk_analysis.py so v1 and v2 panels cannot drift.
import importlib.util
import os

_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'class', 'ocean_disk_analysis.py'))
_SPEC = importlib.util.spec_from_file_location('ocean_disk_analysis_impl', _PATH)
_MOD = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MOD)

PLUGIN_NAME = _MOD.PLUGIN_NAME
PLUGIN_TITLE = _MOD.PLUGIN_TITLE
PLUGIN_VERSION = _MOD.PLUGIN_VERSION
ocean_disk_analysis = _MOD.ocean_disk_analysis
build_plugin_descriptor = _MOD.build_plugin_descriptor
stage_plugin_package = _MOD.stage_plugin_package
render_index_html = _MOD.render_index_html
_plugin_files = _MOD._plugin_files
