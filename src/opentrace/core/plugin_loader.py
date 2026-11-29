"""Dynamic plugin loader and external module discovery engine."""

from __future__ import annotations

import importlib.util
import inspect
import logging
from pathlib import Path
from typing import TYPE_CHECKING

from opentrace.modules.base import OSINTModule

if TYPE_CHECKING:
    from opentrace.modules.registry import ModuleRegistry

logger = logging.getLogger("opentrace.core.plugin_loader")


class PluginLoader:
    """Discovers, validates, and dynamically registers custom OSINT plugins from disk."""

    def __init__(self, registry: ModuleRegistry | None = None) -> None:
        self._registry = registry

    def load_plugins_from_directory(
        self,
        directory_path: str | Path,
        target_registry: ModuleRegistry | None = None,
    ) -> list[OSINTModule]:
        """Scan directory for Python plugins and dynamically instantiate OSINTModule classes."""
        reg = target_registry or self._registry
        plugins_dir = Path(directory_path)
        if not plugins_dir.exists() or not plugins_dir.is_dir():
            return []

        loaded_modules: list[OSINTModule] = []

        for file_path in plugins_dir.glob("*.py"):
            if file_path.name.startswith(("_", ".")):
                continue

            try:
                module_name = f"opentrace_plugin_{file_path.stem}"
                spec = importlib.util.spec_from_file_location(module_name, file_path)
                if not spec or not spec.loader:
                    continue

                py_mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(py_mod)

                # Find any subclass of OSINTModule defined in the file
                for _, obj in inspect.getmembers(py_mod, inspect.isclass):
                    if (
                        issubclass(obj, OSINTModule)
                        and obj is not OSINTModule
                        and not inspect.isabstract(obj)
                    ):
                        try:
                            instance = obj()
                            # Validate metadata
                            meta = instance.metadata
                            if meta and meta.id and meta.name:
                                loaded_modules.append(instance)
                                if reg:
                                    reg.register(instance)
                                logger.info(
                                    f"Loaded external plugin '{meta.id}' from {file_path.name}"
                                )
                        except Exception as inst_err:
                            logger.warning(
                                f"Failed to instantiate plugin class {obj.__name__} in {file_path.name}: {inst_err}"
                            )

            except Exception as e:
                logger.error(f"Error loading plugin file {file_path.name}: {e}")

        return loaded_modules
