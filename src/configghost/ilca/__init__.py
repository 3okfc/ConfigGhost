"""Exploitable LCA Analyzer Stage 1: Boot-Guided Persistence Confirmation (BGPC, Section III-D, Algorithm 2)."""

__all__ = ["VolatileAttributeDetector"]


def __getattr__(name):
    if name == "VolatileAttributeDetector":
        from .detector import VolatileAttributeDetector

        return VolatileAttributeDetector
    raise AttributeError(name)
