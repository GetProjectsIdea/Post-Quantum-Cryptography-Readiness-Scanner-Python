"""Walk a project folder safely: skip vendored/binary/huge files and never follow symlinks."""
from __future__ import annotations

import fnmatch
import os
from collections.abc import Iterator
from pathlib import Path

DEFAULT_EXCLUDES = (
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", "__pycache__", ".tox",
    ".mypy_cache", ".pytest_cache", "dist", "build", ".idea", ".vscode", "site-packages",
)
MAX_FILE_BYTES = 2 * 1024 * 1024

TEXT_SUFFIXES = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".java", ".kt", ".go", ".rs", ".c", ".h",
    ".cc", ".cpp", ".hpp", ".cs", ".php", ".rb", ".swift", ".scala", ".sh", ".bash",
    ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".conf", ".env", ".properties", ".xml",
    ".pem", ".crt", ".cer", ".key", ".pub", ".txt", ".lock", ".tf", ".gradle",
}
TEXT_NAMES = {
    "requirements.txt", "pyproject.toml", "package.json", "pipfile", "dockerfile", "sshd_config",
    "ssh_config", "authorized_keys", "known_hosts", "nginx.conf", "httpd.conf", ".env", "go.mod",
    "pom.xml", "cargo.toml", "gemfile",
}


def is_candidate(path: Path) -> bool:
    name = path.name.lower()
    if name in TEXT_NAMES or name.startswith("requirements") and name.endswith(".txt"):
        return True
    if name.startswith(".env"):
        return True
    return path.suffix.lower() in TEXT_SUFFIXES


def iter_files(root: Path, excludes: tuple[str, ...] = DEFAULT_EXCLUDES,
               extra_globs: tuple[str, ...] = ()) -> Iterator[Path]:
    """Yield readable candidate files under ``root`` in a stable order."""
    root = Path(root)
    if root.is_file():
        if is_candidate(root):
            yield root
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in excludes)
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            rel = p.relative_to(root).as_posix()
            if any(fnmatch.fnmatch(rel, g) for g in extra_globs):
                continue
            if p.is_symlink() or not is_candidate(p):
                continue
            try:
                if p.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            yield p


def read_text(path: Path) -> str | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", errors="replace")
