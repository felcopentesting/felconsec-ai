"""Plugin system — dynamically load and register extensions."""
from __future__ import annotations

import importlib
import inspect
import logging
import os
import pkgutil
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

logger = logging.getLogger(__name__)


class IPlugin(Protocol):
    """Every plugin must implement this protocol."""
    name: str
    version: str
    description: str

    async def initialize(self) -> None:
        """Called once when plugin is loaded."""
        ...

    async def shutdown(self) -> None:
        """Called on graceful shutdown."""
        ...


@dataclass
class PluginMeta:
    name: str
    module: str
    version: str
    description: str
    cls: type
    instance: Any | None = None


class PluginRegistry:
    """Registry for dynamically loaded plugins."""

    def __init__(self, plugin_dirs: list[str] | None = None) -> None:
        self._plugins: dict[str, PluginMeta] = {}
        self._plugin_dirs = plugin_dirs or []

    def add_path(self, path: str) -> None:
        """Add a directory to search for plugins."""
        if path not in sys.path:
            sys.path.insert(0, path)
        self._plugin_dirs.append(path)

    def discover(self) -> list[str]:
        """Discover available plugin modules."""
        discovered = []
        for path in self._plugin_dirs:
            path_obj = Path(path)
            if not path_obj.exists():
                continue
            for item in path_obj.iterdir():
                if item.is_dir() and (item / "__init__.py").exists():
                    discovered.append(item.name)
                elif item.suffix == ".py" and item.name != "__init__.py":
                    discovered.append(item.stem)
        return discovered

    def load_plugin(self, module_name: str) -> PluginMeta | None:
        """Load a single plugin by module name."""
        try:
            module = importlib.import_module(module_name)
            # Find the plugin class
            for _, obj in inspect.getmembers(module, inspect.isclass):
                if hasattr(obj, "name") and hasattr(obj, "version"):
                    plugin_cls = obj
                    meta = PluginMeta(
                        name=getattr(plugin_cls, "name", module_name),
                        module=module_name,
                        version=getattr(plugin_cls, "version", "1.0.0"),
                        description=getattr(plugin_cls, "description", ""),
                        cls=plugin_cls,
                    )
                    self._plugins[meta.name] = meta
                    logger.info("Loaded plugin: %s v%s", meta.name, meta.version)
                    return meta
        except Exception as e:
            logger.warning("Failed to load plugin %s: %s", module_name, e)
        return None

    def load_all(self) -> list[PluginMeta]:
        """Discover and load all plugins."""
        names = self.discover()
        return [m for name in names if (m := self.load_plugin(name))]

    async def initialize_all(self) -> None:
        """Initialize all loaded plugins."""
        for meta in self._plugins.values():
            try:
                if meta.instance is None:
                    meta.instance = meta.cls()
                await meta.instance.initialize()
            except Exception as e:
                logger.error("Plugin %s init failed: %s", meta.name, e)

    async def shutdown_all(self) -> None:
        """Shutdown all plugins."""
        for meta in self._plugins.values():
            if meta.instance:
                try:
                    await meta.instance.shutdown()
                except Exception as e:
                    logger.error("Plugin %s shutdown failed: %s", meta.name, e)

    def get(self, name: str) -> Any | None:
        """Get a plugin instance by name."""
        meta = self._plugins.get(name)
        return meta.instance if meta else None

    def list(self) -> list[PluginMeta]:
        """List all registered plugins."""
        return list(self._plugins.values())
