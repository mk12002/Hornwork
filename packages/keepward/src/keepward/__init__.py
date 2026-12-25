"""Keepward — least-privilege auditor for AI agents (part of the Hornwork suite)."""

from __future__ import annotations

__version__ = "0.5.0"
__author__ = "Mohit Kumar"

# Register Keepward's A* categories into the shared hornwork_core registry.
from keepward import taxonomy as _taxonomy  # noqa: F401

__all__ = ["__version__"]
