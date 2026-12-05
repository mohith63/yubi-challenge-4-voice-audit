PYTHON ?= python

.PHONY: run test benchmark serve clean

run:
	PYTHONPATH=src $(PYTHON) -m voice_audit.cli run --calls 100000

test:
	PYTHONPATH=src $(PYTHON) -m pytest

benchmark:
	PYTHONPATH=src $(PYTHON) -m voice_audit.cli benchmark --calls 100000

serve:
	PYTHONPATH=src $(PYTHON) -m voice_audit.cli serve --host 127.0.0.1 --port 8080

clean:
	rm -rf artifacts __pycache__ .pytest_cache
