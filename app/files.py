"""Which files a folder scan reads: it skips dependency, build and cache
folders, binaries (by extension and by a NUL byte), and files over the
size limit."""

import fnmatch
import os
from pathlib import Path
from typing import Iterator, List, Optional, Sequence, Tuple

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", "__pycache__", ".mypy_cache", ".pytest_cache",
             ".ruff_cache", ".tox", ".nox", "dist", "build", "out", "target", ".next", ".nuxt", ".svelte-kit", ".cache",
             ".gradle", ".idea", ".vs", "bower_components", "jspm_packages", "coverage", "htmlcov", ".terraform",
             "Pods", "DerivedData", "site-packages", ".parcel-cache", ".turbo", "vendor"}
BINARY = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".tif", ".tiff", ".psd", ".svgz", ".mp3", ".mp4",
          ".wav", ".ogg", ".flac", ".avi", ".mov", ".mkv", ".webm", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar",
          ".tar", ".jar", ".war", ".class", ".exe", ".dll", ".so", ".dylib", ".o", ".a", ".lib", ".obj", ".pdb", ".bin",
          ".dat", ".db", ".sqlite", ".sqlite3", ".pyc", ".pyo", ".whl", ".egg", ".woff", ".woff2", ".ttf", ".otf", ".eot",
          ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".iso", ".img", ".dmg", ".msi", ".apk", ".ipa",
          ".wasm", ".min.js.map", ".map", ".lockb", ".parquet", ".avro", ".onnx", ".pt", ".pth", ".safetensors", ".npy"}


def ignored(name: str, extra: Sequence[str]) -> bool:
    return name in SKIP_DIRS or any(fnmatch.fnmatch(name, pattern) for pattern in extra)


def is_binary_name(path: str) -> bool:
    lower = path.lower()
    return any(lower.endswith(ext) for ext in BINARY)


def walk(root: Path, extra: Sequence[str] = ()) -> Iterator[Path]:
    root = Path(root)
    if root.is_file():
        yield root
        return
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if not ignored(d, extra))
        for name in sorted(files):
            if ignored(name, extra) or is_binary_name(name):
                continue
            yield Path(folder) / name


def read_text(path: Path, max_bytes: int) -> Tuple[Optional[str], str]:
    try:
        size = path.stat().st_size
        if size > max_bytes:
            return None, "too big"
        with open(path, "rb") as handle:
            data = handle.read(max_bytes + 1)
    except OSError as e:
        return None, e.strerror or "unreadable"
    if b"\x00" in data[:8192]:
        return None, "binary"
    return data.decode("utf-8", errors="replace"), ""


def extra_patterns(setting: str) -> List[str]:
    return [p.strip() for p in (setting or "").replace(";", ",").split(",") if p.strip()]
