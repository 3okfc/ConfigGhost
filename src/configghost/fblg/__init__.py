"""CAF Identifier Stage 3: Data-Flow-Guided CAF-Family Recovery via FBLG (Section III-C, Algorithm 1)."""

from typing import Any

__all__ = ["FBLGEngine", "recover_from_summary", "recover_for_binary"]


def __getattr__(name: str) -> Any:
    if name == "FBLGEngine":
        from .engine import FBLGEngine

        return FBLGEngine
    if name in {"recover_from_summary", "recover_for_binary"}:
        from . import service

        return getattr(service, name)
    raise AttributeError(name)
