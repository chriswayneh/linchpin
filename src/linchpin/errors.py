"""Errors shared by the loader and the export parsers."""

from __future__ import annotations


class LoadError(Exception):
    """Raised when an export is missing or malformed."""
