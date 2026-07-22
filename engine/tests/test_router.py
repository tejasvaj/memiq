"""
Tests for the plugin registry (engine.core.plugins) and question router
(engine.core.router).

These cover the offline routing logic — the part that must work with no model
present — and the short_name helper whose earlier bug caused mis-tagged
findings.
"""

from __future__ import annotations

from engine.core import plugins
from engine.core.router import route, route_by_keywords


class TestPluginRegistry:
    def test_registry_not_empty(self):
        assert len(plugins.all_keys()) >= 10

    def test_get_returns_spec(self):
        spec = plugins.get("windows.malware.malfind.Malfind")
        assert spec.label == "Malicious Injection Finder"
        assert "injection" in spec.keywords

    def test_catalog_for_prompt_lists_all(self):
        catalog = plugins.catalog_for_prompt()
        for key in plugins.all_keys():
            assert key in catalog


class TestShortName:
    """The bug that mis-tagged findings lived here — guard it carefully."""

    def test_deep_namespace_plugin(self):
        # malfind moved into a `malware` sub-namespace; naive [1] indexing
        # would return "malware" instead of "malfind".
        assert plugins.short_name("windows.malware.malfind.Malfind") == "malfind"

    def test_normal_plugin(self):
        assert plugins.short_name("windows.pslist.PsList") == "pslist"
        assert plugins.short_name("windows.netscan.NetScan") == "netscan"

    def test_linux_plugin(self):
        assert plugins.short_name("linux.pslist.PsList") == "pslist"


class TestRouter:
    def test_injection_question_prefers_malfind(self):
        result = route("Any hidden or injected malicious process?")
        assert any("malfind" in k for k in result.plugin_keys)
        # malfind should lead, since the question is specifically about injection
        assert "malfind" in result.plugin_keys[0]

    def test_network_question_routes_to_netscan(self):
        result = route("What network connections were active?")
        assert "windows.netscan.NetScan" in result.plugin_keys

    def test_powershell_question_routes_to_cmdline(self):
        result = route("Were there suspicious PowerShell command lines?")
        assert "windows.cmdline.CmdLine" in result.plugin_keys

    def test_service_question_routes_to_svcscan(self):
        result = route("Was there a service used for persistence?")
        assert "windows.svcscan.SvcScan" in result.plugin_keys

    def test_nonsense_falls_back_to_triage(self):
        result = route("Tell me about the weather today")
        # Should still return a usable default set, never empty.
        assert len(result.plugin_keys) > 0
        assert result.method == "keyword"

    def test_route_method_is_keyword_without_model(self):
        result = route("Any injected process?")
        assert result.method == "keyword"

    def test_rationale_is_present(self):
        result = route("Any injected process?")
        assert len(result.rationale) > 0
