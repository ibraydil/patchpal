import os
from collections.abc import Iterator
from pathlib import Path

SKIPPED_FOLDERS = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build"}


def walk_files(root: Path) -> Iterator[Path]:
    for folder, subfolders, filenames in os.walk(root):
        subfolders[:] = sorted(name for name in subfolders if name not in SKIPPED_FOLDERS)
        for filename in sorted(filenames):
            yield Path(folder) / filename


def relative(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()
