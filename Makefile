PY ?= python3

.PHONY: all test fuzz fuzz-quick

all: test fuzz

test:
	$(PY) run_tests.py
	$(PY) -m unittest tests.test_framework

fuzz:
	$(PY) run_fuzz.py --seeds 1337,7,42

fuzz-quick:
	$(PY) run_fuzz.py --seed 1337 --n 300 --heldout-n 200
