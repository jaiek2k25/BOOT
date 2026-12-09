# BOOT — the commands that matter, in one place.
#
# The security core is verified only if `make verify` exits 0. It is deliberately
# not part of a default target: a check that runs by accident is a check that
# gets ignored.

PY ?= .venv/bin/python

.PHONY: help verify rust python scenarios pack image daemon demo online offline clean

help:
	@sed -n '3,8p' $(MAKEFILE_LIST)

verify: rust python scenarios
	@$(PY) scripts/check_rust_parity.py

rust:
	@cargo test --manifest-path executor/Cargo.toml

python:
	@$(PY) -m pytest

scenarios:
	@$(PY) agent_core.py

pack:
	@$(PY) scripts/ingest_pack.py packs/battery-materials --check

image:
	@./scripts/build_image.sh --keys-dir build/keys

daemon:
	@$(PY) -m core.daemon --payload-root build/payload --public-key build/boot.pub \
	    --endpoint /tmp/boot/endpoint --memory /tmp/boot/mem.db

demo:
	@./scripts/demo.sh

# Explicit modes: no guessing about which brain answered.
offline:
	@$(PY) agent_core.py --backend offline

online:
	@test -n "$$NVIDIA_API_KEY" || (echo "set NVIDIA_API_KEY first (free at build.nvidia.com)" >&2; exit 1)
	@$(PY) agent_core.py --backend online

clean:
	@rm -rf build executor/target executor/pybind/target
	@find . -name __pycache__ -type d -prune -exec rm -rf {} + 2>/dev/null || true
