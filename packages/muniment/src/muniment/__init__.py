"""Muniment — AI-BOM generator for AI systems (part of the Hornwork suite)."""

from __future__ import annotations

__version__ = "0.5.0"
__author__ = "Mohit Kumar"

# Register Muniment's B* categories into the shared hornwork_core registry.
from muniment import taxonomy as _taxonomy  # noqa: F401

__all__ = ["__version__"]
