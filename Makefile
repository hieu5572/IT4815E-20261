# Thin wrappers around tools/wafctl.py. The Python CLI is the real interface
# (it also runs on Windows); make is just what we type most of the time.
#
# Examples:
#   make up                        # start with WAF in blocking mode
#   make up ENGINE=DetectionOnly   # start with the WAF in log-only mode
#   make init                      # create the DVWA database and log in
#   make attack                    # run the payload matrix once
#   make evidence                  # run Off/DetectionOnly/On + bench, write docs/results.md
#   make test                      # unit tests, no Docker needed

SHELL := /bin/sh
PYTHON ?= python
ENGINE ?= On
PARANOIA ?= 1

.PHONY: help up down restart reset status logs init setup attack fp bench evidence test lint clean

help:
	@sed -n 's/^#  /  /p' Makefile | head -n 20

up:
	$(PYTHON) tools/wafctl.py up --engine $(ENGINE) --paranoia $(PARANOIA)

down:
	$(PYTHON) tools/wafctl.py down

restart: down up

reset:
	$(PYTHON) tools/wafctl.py reset

status:
	$(PYTHON) tools/wafctl.py status

logs:
	$(PYTHON) tools/wafctl.py logs --follow

init:
	$(PYTHON) tools/wafctl.py init

setup:
	$(PYTHON) tools/wafctl.py setup

attack:
	$(PYTHON) tools/wafctl.py attack

fp:
	$(PYTHON) tools/wafctl.py fp

bench:
	$(PYTHON) tools/wafctl.py bench

evidence:
	$(PYTHON) tools/wafctl.py evidence

test:
	$(PYTHON) -m pytest -q

lint:
	$(PYTHON) -m compileall -q tools tests

clean:
	$(PYTHON) tools/wafctl.py down --volumes
	rm -rf evidence .pytest_cache
