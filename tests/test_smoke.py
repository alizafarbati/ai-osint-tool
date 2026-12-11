"""Smoke tests for OmniSight AI.

These tests are side-effect free: they never resolve a DNS name, never open a
socket, never call an external API (Shodan, VirusTotal, Groq, URLScan...), and
never write into the repository. They verify that the module graph imports, that
the result/config primitives behave, and that every intelligence module exposes
the contract the tool relies on.

Anything that actually gathers intelligence requires network access to third
parties and is therefore out of scope for an automated offline test run.
"""

import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from modules import (  # noqa: E402
    BreachIntel,
    CryptoTracing,
    DarkWebIntel,
    GroqAIAnalysis,
    MetadataExtract,
    ModuleResult,
    OSINTModule,
    ReverseImageIntel,
    ShodanIntel,
    SocialMediaIntel,
    SSLAnalysis,
    TechnologyStack,
    ThreatIntel,
)

ALL_MODULES = [
    SocialMediaIntel,
    DarkWebIntel,
    CryptoTracing,
    BreachIntel,
    ShodanIntel,
    ReverseImageIntel,
    MetadataExtract,
    ThreatIntel,
    SSLAnalysis,
    TechnologyStack,
    GroqAIAnalysis,
]


# ---------------------------------------------------------------------------
# Import surface
# ---------------------------------------------------------------------------

def test_all_modules_import():
    assert len(ALL_MODULES) == 11


def test_support_packages_import():
    import reports  # noqa: F401
    import utils  # noqa: F401
    import dashboard  # noqa: F401


# ---------------------------------------------------------------------------
# ModuleResult contract
# ---------------------------------------------------------------------------

def test_module_result_defaults():
    result = ModuleResult("social_media")
    assert result.module_name == "social_media"
    assert result.status == "completed"
    assert result.data == {}
    assert result.error is None
    assert bool(result) is True


def test_module_result_failure_is_falsey():
    result = ModuleResult("shodan", status="failed", error="no api key")
    assert bool(result) is False
    assert result.to_dict()["error"] == "no api key"


def test_module_result_serialises(tmp_path):
    result = ModuleResult("ssl_analysis", data={"grade": "A", "protocols": ["TLS1.3"]})
    as_dict = result.to_dict()
    assert as_dict["data"]["grade"] == "A"

    payload = json.loads(result.to_json())
    assert payload["module"] == "ssl_analysis"

    out = tmp_path / "result.json"
    out.write_text(result.to_json(), encoding="utf-8")
    assert json.loads(out.read_text(encoding="utf-8"))["status"] == "completed"


# ---------------------------------------------------------------------------
# Module registry contract
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("module_cls", ALL_MODULES, ids=[m.__name__ for m in ALL_MODULES])
def test_module_declares_contract(module_cls):
    """Every module must be instantiable and declare name/description."""
    module = module_cls()
    assert isinstance(module, OSINTModule)
    assert isinstance(module.name, str) and module.name
    assert isinstance(module.description, str) and module.description
    assert isinstance(module.requires_api_key, bool)


def test_module_names_are_unique():
    names = [cls().name for cls in ALL_MODULES]
    assert len(names) == len(set(names)), f"duplicate module names: {names}"


def test_modules_accept_config():
    module = ShodanIntel({"api_keys": {"shodan_api_key": "dummy"}})
    assert module.config["api_keys"]["shodan_api_key"] == "dummy"


def test_base_execute_is_abstract():
    with pytest.raises(NotImplementedError):
        OSINTModule().execute("example.com")


# ---------------------------------------------------------------------------
# Configuration + cache
# ---------------------------------------------------------------------------

def test_config_loads_yaml():
    from utils.config import load_config

    config = load_config()
    assert isinstance(config, dict)
    assert "scan_options" in config
    assert config["scan_options"]["timeout"] > 0


def test_cache_store_and_fetch():
    from utils.cache import get_cache

    cache = get_cache()
    cache.set("smoke-test-key", {"value": 42})
    assert cache.get("smoke-test-key") == {"value": 42}
    assert cache.get("smoke-test-key-missing") is None


# ---------------------------------------------------------------------------
# Dashboard wiring
# ---------------------------------------------------------------------------

def test_dashboard_builds_fastapi_app():
    from dashboard.app import create_app

    app = create_app()
    assert app.title == "OmniSight AI Dashboard"
    paths = {getattr(route, "path", None) for route in app.routes}
    assert "/" in paths or "/api/" in paths
    assert len(app.routes) >= 10


def test_cli_parser_exposes_expected_options():
    """The CLI entry point must stay importable without running a scan."""
    import inspect

    import advanced_osint_tool

    source = inspect.getsource(advanced_osint_tool.main)
    for flag in ("--modules", "--format", "--groq-key", "--dashboard", "--output"):
        assert flag in source, f"missing CLI flag {flag}"
