"""Extract C function definitions and source line ranges with tree-sitter."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from tree_sitter import Language, Parser
import tree_sitter_c
import tree_sitter_cpp

_C_LANGUAGE = Language(tree_sitter_c.language())
_CPP_LANGUAGE = Language(tree_sitter_cpp.language())
_LANGUAGE_BY_SUFFIX = {
    ".c": _C_LANGUAGE, ".h": _C_LANGUAGE,
    ".cc": _CPP_LANGUAGE, ".cpp": _CPP_LANGUAGE, ".cxx": _CPP_LANGUAGE,
    ".hpp": _CPP_LANGUAGE, ".hh": _CPP_LANGUAGE, ".hxx": _CPP_LANGUAGE,
}
_SUPPORTED_SUFFIXES = set(_LANGUAGE_BY_SUFFIX)
_SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "vendor", "build", "dist"}


def _node_text(source: bytes, node: Any) -> str:
    return source[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


def _function_name(source: bytes, declarator: Any) -> str:
    """Find the identifier inside nested pointer/function/C++ method declarators."""
    if declarator is None:
        return "<unknown>"
    if declarator.type in {"identifier", "field_identifier", "operator_name", "destructor_name"}:
        return _node_text(source, declarator)
    if declarator.type == "qualified_identifier":
        name_node = declarator.child_by_field_name("name")
        if name_node is not None:
            return _function_name(source, name_node)
    direct = declarator.child_by_field_name("declarator")
    if direct is not None:
        name = _function_name(source, direct)
        if name != "<unknown>":
            return name
    for child in declarator.children:
        if child.type in {"identifier", "field_identifier", "operator_name", "destructor_name"}:
            return _node_text(source, child)
    for child in declarator.children:
        if child.type == "parameter_list":
            continue
        name = _function_name(source, child)
        if name != "<unknown>":
            return name
    return "<unknown>"


def extract_functions(code: str, language: str = "c") -> list[dict[str, Any]]:
    """Return function definitions with 1-based inclusive source lines.

    ``language`` selects the C or C++ grammar; path-based extraction chooses
    from the file suffix. The default preserves the original C-only API.
    """
    if language not in {"c", "cpp"}:
        raise ValueError("language must be 'c' or 'cpp'")
    source = code.encode("utf-8")
    parser = Parser(_CPP_LANGUAGE if language == "cpp" else _C_LANGUAGE)
    tree = parser.parse(source)
    results: list[dict[str, Any]] = []

    def visit(node: Any) -> None:
        if node.type == "function_definition":
            declarator = node.child_by_field_name("declarator")
            results.append({
                "name": _function_name(source, declarator),
                "start_line": node.start_point.row + 1,
                "end_line": node.end_point.row + 1,
                "code": _node_text(source, node),
            })
            return
        for child in node.children:
            visit(child)

    visit(tree.root_node)
    return results


def extract_paths(paths: list[str | Path]) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Batch-extract functions; record file read and parser failures."""
    output: list[dict[str, Any]] = []
    failures: list[dict[str, str]] = []
    candidates: list[Path] = []
    for value in paths:
        path = Path(value).expanduser()
        if path.is_dir():
            candidates.extend(p for p in path.rglob("*") if p.is_file() and p.suffix.lower() in _SUPPORTED_SUFFIXES and not any(part in _SKIP_DIRS for part in p.relative_to(path).parts[:-1]))
        elif path.is_file() and path.suffix.lower() in _SUPPORTED_SUFFIXES:
            candidates.append(path)
        else:
            failures.append({"path": str(path), "error": "not a supported C/C++ source file or directory"})
    for path in sorted(set(candidates)):
        try:
            code = path.read_text(encoding="utf-8", errors="replace")
            language = "cpp" if path.suffix.lower() in {".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx"} else "c"
            for function in extract_functions(code, language=language):
                output.append({"file": str(path), **function})
        except OSError as exc:
            failures.append({"path": str(path), "error": str(exc)})
    return output, failures


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", help="C/C++ files or repository directories")
    parser.add_argument("--output", type=Path, default=Path("data/sample_functions.json"))
    args = parser.parse_args()
    functions, failures = extract_paths(args.paths)
    payload = {"function_count": len(functions), "functions": functions, "failure_count": len(failures), "failures": failures}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(args.output), "function_count": len(functions), "failure_count": len(failures)}, indent=2))


if __name__ == "__main__":
    main()
