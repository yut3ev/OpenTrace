"""Unit tests for Dynamic Plugin Loader."""

from __future__ import annotations

import tempfile
from pathlib import Path

from opentrace.core.plugin_loader import PluginLoader
from opentrace.modules.registry import ModuleRegistry


def test_dynamic_plugin_loading() -> None:
    """Verify loading custom OSINTModule from external directory."""
    plugin_code = """
from opentrace.api.schemas.common import TargetType
from opentrace.modules.base import OSINTModule, ModuleMetadata

class CustomDynamicPlugin(OSINTModule):
    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="custom.dynamic_source",
            name="Custom Dynamic Source",
            version="1.0.0",
            supported_targets=[TargetType.username],
            source_name="Custom Community Source",
            source_url="https://custom.example.org",
            description="Dynamic drop-in plugin test.",
        )

    async def run(self, target, context=None):
        return []
"""
    with tempfile.TemporaryDirectory() as tmp_dir:
        plugin_file = Path(tmp_dir) / "custom_plugin.py"
        plugin_file.write_text(plugin_code, encoding="utf-8")

        registry = ModuleRegistry()
        loader = PluginLoader(registry=registry)
        loaded = loader.load_plugins_from_directory(tmp_dir)

        assert len(loaded) == 1
        assert loaded[0].metadata.id == "custom.dynamic_source"
        assert registry.get("custom.dynamic_source") is not None
        assert registry.get("custom.dynamic_source").metadata.name == "Custom Dynamic Source"
