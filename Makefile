PYTHON ?= python3
ENV := .venv-offline
PY := $(ENV)/bin/python

.PHONY: demo check setup smoke

demo: $(ENV)/.charts
	$(PY) -c 'from pathlib import Path; from scripts.generate_charts import generate_all_charts; print(*generate_all_charts(Path("examples/metrics"), Path("reports/demo")), sep="\n")'

check: setup
	HF_HUB_OFFLINE=1 $(PY) -m pytest -q tests

setup: $(ENV)/.installed

$(ENV)/.charts: Makefile
	test -x $(PY) || $(PYTHON) -m venv $(ENV)
	uv pip install --python $(PY) numpy==2.5.5 matplotlib==3.11.2
	touch $@

$(ENV)/.installed: requirements-cpu.txt $(ENV)/.charts
	uv pip install --python $(PY) --index https://download.pytorch.org/whl/cpu -r requirements-cpu.txt
	uv pip check --python $(PY)
	touch $@

smoke:
	$(PYTHON) -m unittest discover -s tests -p test_line_labels.py -v
