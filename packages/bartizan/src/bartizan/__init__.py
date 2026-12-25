"""Bartizan — static security scanner for the AI agent supply chain."""

from __future__ import annotations

__version__ = "0.5.0"
__author__ = "Mohit Kumar"

# Register Bartizan's M*/P* categories into the shared hornwork_core registry so
# rule-category validation and report lookups work for any `import bartizan`.
from bartizan import taxonomy as _taxonomy  # noqa: F401

__all__ = ["__version__"]
