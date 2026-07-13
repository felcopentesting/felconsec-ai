"""Core module — lazy imports to avoid circular dependencies."""
# Lazy imports: only import when accessed, not at module load
# This breaks the core→tools→core circular chain

__all__ = ["AgentCoordinator", "PipelineEngine", "SessionManager"]


def __getattr__(name):
    if name == "AgentCoordinator":
        from .coordinator import AgentCoordinator
        return AgentCoordinator
    if name == "PipelineEngine":
        from .pipeline import PipelineEngine
        return PipelineEngine
    if name == "SessionManager":
        from .session import SessionManager
        return SessionManager
    if name == "schema":
        from . import schema
        return schema
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
