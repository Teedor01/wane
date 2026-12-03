PY ?= .venv/bin/python
.PHONY: setup test test-fast test-docker verify-example
setup:
	python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
test:            ## everything that does not need Docker
	$(PY) -m pytest -m "not docker"
test-fast:       ## skip slow property/crash tests
	$(PY) -m pytest -m "not docker and not slow"
test-docker:     ## Compose isolation and end-to-end tests (needs Docker)
	$(PY) -m pytest -m docker
verify-example:  ## verify the committed real Compose run (no Docker needed)
	PYTHONPATH=src $(PY) -m wane.verifier --trust-root examples/demo-run/trust_root.json --bundle examples/demo-run/bundle
