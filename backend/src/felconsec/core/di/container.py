"""Dependency injection container — everything goes through this."""
from __future__ import annotations

import inspect
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, TypeVar

T = TypeVar("T")


class Lifecycle(Enum):
    SINGLETON = "singleton"
    TRANSIENT = "transient"
    SCOPED = "scoped"


@dataclass
class Registration:
    implementation: Callable | type
    lifecycle: Lifecycle = Lifecycle.SINGLETON
    instance: Any = None
    is_factory: bool = False


class ServiceNotFoundError(Exception):
    def __init__(self, service_type: str) -> None:
        self.service_type = service_type
        super().__init__(f"No service registered for '{service_type}'. "
                         f"Register it with container.register() before injection.")


class CircularDependencyError(Exception):
    def __init__(self, chain: list[str]) -> None:
        self.chain = chain
        super().__init__(f"Circular dependency detected: {' -> '.join(chain)}")


class Container:
    """Thread-safe DI container with auto-resolution."""

    def __init__(self) -> None:
        self._registry: dict[str, Registration] = {}
        self._scoped_instances: dict[str, Any] = {}
        self._resolving: set[str] = set()
        self._parent: Container | None = None
        self._children: list[Container] = []

    # ── Registration ────────────────────────────────────────────────────

    def register(
        self,
        interface: type,
        implementation: type | Callable | None = None,
        *,
        instance: Any | None = None,
        lifecycle: Lifecycle = Lifecycle.SINGLETON,
        name: str = "",
    ) -> Container:
        interface_key = self._key(interface, name)
        if instance is not None:
            self._registry[interface_key] = Registration(
                implementation=type(instance),
                lifecycle=Lifecycle.SINGLETON,
                instance=instance,
            )
        elif implementation is not None:
            is_factory = not isinstance(implementation, type)
            self._registry[interface_key] = Registration(
                implementation=implementation,
                lifecycle=lifecycle,
                is_factory=is_factory,
            )
        else:
            self._registry[interface_key] = Registration(
                implementation=interface,
                lifecycle=lifecycle,
            )
        return self

    def register_singleton(self, interface: type, implementation: type | Any) -> Container:
        if not isinstance(implementation, type):
            return self.register(interface, instance=implementation)
        return self.register(interface, implementation, lifecycle=Lifecycle.SINGLETON)

    def register_transient(self, interface: type, implementation: type) -> Container:
        return self.register(interface, implementation, lifecycle=Lifecycle.TRANSIENT)

    def register_factory(self, interface: type, factory: Callable) -> Container:
        key = self._key(interface)
        self._registry[key] = Registration(
            implementation=factory,
            lifecycle=Lifecycle.TRANSIENT,
            is_factory=True,
        )
        return self

    def is_registered(self, interface: type, name: str = "") -> bool:
        return self._key(interface, name) in self._registry

    # ── Resolution ──────────────────────────────────────────────────────

    def resolve(self, interface: type, name: str = "") -> Any:
        key = self._key(interface, name)
        reg = self._registry.get(key)

        if reg is None:
            # Try self-registration (concrete class)
            if isinstance(interface, type) and not self._is_abstract(interface):
                self.register(interface, interface)
                reg = self._registry[key]
            else:
                raise ServiceNotFoundError(key)

        # Singleton check
        if reg.lifecycle == Lifecycle.SINGLETON and reg.instance is not None:
            return reg.instance

        # Scoped check
        if reg.lifecycle == Lifecycle.SCOPED and key in self._scoped_instances:
            return self._scoped_instances[key]

        # Circular detection
        if key in self._resolving:
            raise CircularDependencyError(list(self._resolving) + [key])

        self._resolving.add(key)
        try:
            if reg.is_factory:
                instance = reg.implementation(self)
            else:
                instance = self._build(reg.implementation)
        finally:
            self._resolving.discard(key)

        # Cache singleton/scoped
        if reg.lifecycle == Lifecycle.SINGLETON:
            reg.instance = instance
        elif reg.lifecycle == Lifecycle.SCOPED:
            self._scoped_instances[key] = instance

        return instance

    def resolve_all(self, interface: type) -> list[Any]:
        prefix = self._key(interface) + ":"
        return [
            self.resolve(interface, name=k.split(":", 1)[1])
            for k in self._registry
            if k.startswith(prefix)
        ]

    def _build(self, cls: type) -> Any:
        # Get constructor signature
        sig = inspect.signature(cls.__init__)
        params = {}
        for pname, param in sig.parameters.items():
            if pname == "self":
                continue
            if param.annotation is param.empty:
                continue
            # Handle Optional[SomeType] and Union[SomeType, None]
            annotation = param.annotation
            origin = getattr(annotation, "__origin__", None)
            if origin is Union:
                args = annotation.__args__
                non_none = [a for a in args if a is not type(None)]
                annotation = non_none[0] if non_none else annotation

            # Resolve the parameter
            try:
                params[pname] = self.resolve(annotation)
            except ServiceNotFoundError:
                if param.default is not param.empty:
                    continue
                raise

        return cls(**params)

    # ── Scoped lifecycle ────────────────────────────────────────────────

    def create_scope(self) -> Container:
        child = Container()
        child._parent = self
        child._registry = self._registry
        self._children.append(child)
        return child

    def dispose_scope(self) -> None:
        self._scoped_instances.clear()
        if self._parent and self in self._parent._children:
            self._parent._children.remove(self)

    # ── Introspection ───────────────────────────────────────────────────

    def list_services(self) -> list[dict[str, str]]:
        return [
            {"service": k, "lifecycle": reg.lifecycle.value}
            for k, reg in self._registry.items()
        ]

    def clear(self) -> None:
        self._registry.clear()
        self._scoped_instances.clear()
        self._resolving.clear()

    # ── Helpers ─────────────────────────────────────────────────────────

    @staticmethod
    def _key(interface: type, name: str = "") -> str:
        parts = []
        if hasattr(interface, "__module__"):
            parts.append(interface.__module__)
        parts.append(interface.__name__)
        key = ".".join(parts)
        if name:
            key = f"{key}:{name}"
        return key

    @staticmethod
    def _is_abstract(cls: type) -> bool:
        for attr_name in dir(cls):
            attr = getattr(cls, attr_name, None)
            if hasattr(attr, "__isabstractmethod__") and attr.__isabstractmethod__:
                return True
        return False


# Module-level singleton
from typing import Union  # noqa: E402

container = Container()
