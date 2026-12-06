# Repository scan and extraction demo

The scanner and extractor are `src/clone_repo.py` and `src/extract_functions.py`. `clone_repo.py` shallow-clones into a new path and refuses to overwrite an existing non-empty destination. `extract_functions.py` emits function code, name, source path, and 1-based inclusive line range.

| Repository | C/C++ files scanned | Function definitions extracted | File failures |
|---|---:|---:|---:|
| antirez/kilo | 1 | 36 | 0 |
| benhoyt/inih | 14 | 55 (20 `.cpp`, 35 `.c`/`.h`) | 0 |
| rxi/lite (`src/` only) | 69 (300 total repo C/C++ files) | 1,027 | 0 |
| **Total** | **84** | **1,118** | **0** |

The current source dispatches `.cc`, `.cpp`, `.cxx`, and common C++ header suffixes to the `tree-sitter-cpp` grammar; `.c` and `.h` use `tree-sitter-c`. Rerun verified on the current tree with `tree-sitter-cpp` installed (`field_identifier`, `destructor_name`, and `operator_name` method declarators fixed and tested): `data/sample_functions.json` contains 1,118 extracted functions with 0 failures.
