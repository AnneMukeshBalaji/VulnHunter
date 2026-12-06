"""Stream the CVEfixes SQL dump from its ZIP into a SQLite database.

This script is intentionally separate from the C/C++ exporter. It requires the
SQLite command-line client and substantial free disk space; it does not execute
SQL using Python's in-memory ``executescript``.
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import zipfile
from pathlib import Path

DEFAULT_MEMBER = "CVEfixes_v1.0.8/Data/CVEfixes_v1.0.8.sql.gz"
REQUIRED_TABLES = {
    "cve", "fixes", "repository", "commits", "file_change",
    "method_change", "cwe_classification",
}


def import_dump(archive_path: str | Path, database_path: str | Path,
                member: str = DEFAULT_MEMBER, sqlite_cli: str = "sqlite3",
                overwrite: bool = False) -> dict[str, object]:
    """Import a gzip-compressed SQLite SQL dump without extracting it to disk."""
    archive_path, database_path = Path(archive_path), Path(database_path)
    if not archive_path.is_file():
        raise FileNotFoundError(archive_path)
    database_path.parent.mkdir(parents=True, exist_ok=True)
    if database_path.exists() and not overwrite:
        raise FileExistsError(f"refusing to replace existing database: {database_path}")

    temp_handle = tempfile.NamedTemporaryFile(
        prefix=f".{database_path.name}.", suffix=".tmp",
        dir=database_path.parent, delete=False,
    )
    temp_path = Path(temp_handle.name)
    temp_handle.close()
    stderr_file = tempfile.TemporaryFile(mode="w+b", dir=database_path.parent)
    process: subprocess.Popen[bytes] | None = None
    try:
        with zipfile.ZipFile(archive_path) as archive:
            info = archive.getinfo(member)
            with archive.open(info, "r") as zipped_dump:
                with gzip.GzipFile(fileobj=zipped_dump, mode="rb") as sql_stream:
                    process = subprocess.Popen(
                        [sqlite_cli, "-bail", str(temp_path)], stdin=subprocess.PIPE,
                        stdout=subprocess.DEVNULL, stderr=stderr_file,
                    )
                    assert process.stdin is not None
                    try:
                        shutil.copyfileobj(sql_stream, process.stdin, length=1024 * 1024)
                    finally:
                        process.stdin.close()
                    return_code = process.wait()
        if return_code != 0:
            stderr_file.seek(0)
            message = stderr_file.read().decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"sqlite3 import failed ({return_code}): {message}")

        with sqlite3.connect(f"file:{temp_path.resolve()}?mode=ro", uri=True) as connection:
            tables = {
                row[0] for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
        missing = sorted(REQUIRED_TABLES - tables)
        if missing:
            raise ValueError(f"imported database is missing required tables: {', '.join(missing)}")
        os.replace(temp_path, database_path)
        return {
            "archive": str(archive_path), "sql_member": member,
            "database": str(database_path), "database_bytes": database_path.stat().st_size,
            "tables_found": sorted(tables), "required_tables_verified": True,
        }
    except BaseException:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait()
        temp_path.unlink(missing_ok=True)
        raise
    finally:
        stderr_file.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("database", type=Path)
    parser.add_argument("--member", default=DEFAULT_MEMBER)
    parser.add_argument("--sqlite-cli", default="sqlite3")
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args()
    result = import_dump(args.archive, args.database, args.member, args.sqlite_cli, args.overwrite)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
