"""Detectors: each one takes (relative_path, text) and returns a list of Findings."""
from .config import scan_config
from .deps import scan_dependencies
from .keys import scan_key_material
from .python_ast import scan_python
from .source_regex import scan_source

ALL_DETECTORS = (scan_python, scan_source, scan_config, scan_dependencies, scan_key_material)

__all__ = ["ALL_DETECTORS", "scan_python", "scan_source", "scan_config", "scan_dependencies",
           "scan_key_material"]
