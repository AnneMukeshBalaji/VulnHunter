"""Clone public Git repositories and list C/C++ source files."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from git import Repo

SOURCE_SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"}
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "vendor", "build", "dist"}


def clone_repo(url: str, destination: str | Path) -> Repo:
    """Shallow-clone URL into a new destination; refuse to overwrite existing data."""
    destination = Path(destination).expanduser().resolve()
    if destination.exists():
        if (destination / ".git").exists():
            raise FileExistsError(f"repository already exists: {destination}")
        if any(destination.iterdir()):
            raise FileExistsError(f"destination is not empty: {destination}")
    else:
        destination.parent.mkdir(parents=True, exist_ok=True)
    return Repo.clone_from(url, destination, depth=1)


def list_source_files(repository: str | Path | Repo) -> list[str]:
    """Return sorted repo-relative paths ending in C/C++ source/header suffixes."""
    location = repository.working_tree_dir if isinstance(repository, Repo) else repository
    root = Path(location).resolve()
    if not root.is_dir():
        raise NotADirectoryError(root)
    found = []
    for path in root.rglob("*"):
        relative = path.relative_to(root)
        if not path.is_file() or any(part in SKIP_DIRS for part in relative.parts[:-1]):
            continue
        if path.suffix.lower() in SOURCE_SUFFIXES:
            found.append(relative.as_posix())
    return sorted(found)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", help="Git URL of a public repository")
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    repo = clone_repo(args.url, args.destination)
    files = list_source_files(repo.working_tree_dir)
    print(json.dumps({"repository": str(args.destination), "source_file_count": len(files), "files": files}, indent=2))


if __name__ == "__main__":
    main()
