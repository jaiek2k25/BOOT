#!/usr/bin/env python3
"""Smoke-test a real model against the frozen contracts, end to end.

This is the check that answers "does the model actually do the job", which no
unit test with a scripted backend can answer. It runs the real pipeline:

    pin check -> load -> Reader.read -> Claim objects -> quarantine -> report

and it reports failures instead of hiding them. A model that cannot emit the
Claim schema is a *finding*, not a reason to loosen the schema.

    python scripts/smoke_model.py                        # models/ + MANIFEST
    python scripts/smoke_model.py --model path.gguf
    python scripts/smoke_model.py --backend node         # use node-llama-cpp

The node backend exists because the appliance's Python binding (llama-cpp-python)
may not be installed in every environment; it runs the same prompts through the
same contracts so the *model's* behaviour can still be measured.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

FIXTURES = ROOT / "packs" / "battery-materials" / "documents"
URL = "https://battery.example.org/papers/lfp-fast-charge"


def load_source() -> tuple[str, str]:
    path = FIXTURES / "lfp_fast_charge.txt"
    if not path.is_file():
        raise SystemExit(f"fixture missing: {path}")
    return path.read_text(encoding="utf-8"), URL


def find_model(explicit: Path | None) -> Path:
    if explicit:
        if not explicit.is_file():
            raise SystemExit(f"model not found: {explicit}")
        return explicit
    from core.models import verify_weights

    try:
        verified = verify_weights(ROOT / "models")
    except Exception as exc:  # noqa: BLE001 - report, do not trace
        raise SystemExit(
            f"{exc}\n\nRun: python scripts/fetch_model.py --models models"
        ) from exc
    if not verified:
        raise SystemExit("models/MANIFEST pins no weights")
    return verified[0]


def run_python_backend(model: Path, text: str, url: str) -> tuple[int, str]:
    """The real appliance path: llama-cpp-python + Reader."""
    try:
        from core.backends import LlamaCppBackend, ModelError
    except ImportError as exc:
        raise SystemExit(f"backend import failed: {exc}") from exc

    from core.reader import Reader

    print("  loading via llama-cpp-python ...")
    try:
        backend = LlamaCppBackend(str(model))
    except ModelError as exc:
        raise SystemExit(f"load failed: {exc}") from exc

    reader = Reader(backend)
    print("  reading ...")
    claims = reader.read(text, url)
    return len(claims), json.dumps([c.to_obj() for c in claims], indent=2)


NODE_SCRIPT = r"""
import { getLlama, LlamaChatSession } from "node-llama-cpp";
const [modelPath, systemPrompt, userPrompt] = process.argv.slice(2);
const llama = await getLlama();
const model = await llama.loadModel({ modelPath });
const ctx = await model.createContext({ contextSize: 2048 });
const session = new LlamaChatSession({ contextSequence: ctx.getSequence() });
const out = await session.prompt(userPrompt, { systemPrompt, maxTokens: 200, temperature: 0 });
process.stdout.write(out);
await ctx.dispose(); await model.dispose(); await llama.dispose();
"""


def run_node_backend(model: Path, text: str, url: str) -> tuple[int, str]:
    """Same prompts, same parsing, via node-llama-cpp."""
    from core.reader import SYSTEM_PROMPT, build_prompt
    from schemas import Claim, SchemaError
    from core.backends import extract_json

    node_dir = Path("/tmp/nlctest")
    if not (node_dir / "node_modules" / "node-llama-cpp").is_dir():
        raise SystemExit(
            "node backend needs node-llama-cpp:\n"
            "  mkdir -p /tmp/nlctest && cd /tmp/nlctest && npm i node-llama-cpp"
        )

    script = node_dir / "boot_smoke.mjs"
    script.write_text(NODE_SCRIPT, encoding="utf-8")
    print("  running via node-llama-cpp ...")
    result = subprocess.run(
        ["node", str(script), str(model), SYSTEM_PROMPT, build_prompt(text, url)],
        cwd=str(node_dir),
        capture_output=True,
        text=True,
        timeout=1800,
    )
    if result.returncode != 0:
        raise SystemExit(f"node backend failed:\n{result.stderr[-2000:]}")

    raw = result.stdout
    print("\n  --- raw model output ---")
    print("  " + raw.strip().replace("\n", "\n  ")[:1200])
    print("  ------------------------\n")

    try:
        parsed = extract_json(raw)
    except ValueError as exc:
        print(f"  PARSE FAILED: {exc}")
        return 0, "[]"

    if not isinstance(parsed, list):
        print(f"  CONTRACT VIOLATION: expected a JSON array, got {type(parsed).__name__}")
        return 0, "[]"

    claims = []
    for item in parsed:
        try:
            claim = Claim.from_obj(item)
        except SchemaError as exc:
            print(f"  rejected element: {exc}")
            continue
        if claim.citation != url:
            print(f"  rejected: citation {claim.citation!r} != source {url!r}")
            continue
        claims.append(claim)
    return len(claims), json.dumps([c.to_obj() for c in claims], indent=2)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--model", type=Path, default=None)
    parser.add_argument("--backend", choices=("auto", "python", "node"), default="auto")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    text, url = load_source()
    model = find_model(args.model)

    print(f"model : {model.name} ({model.stat().st_size / 1e6:.0f} MB)")
    print("sha256: ", end="", flush=True)
    import hashlib

    digest = hashlib.sha256()
    with model.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    print(digest.hexdigest())

    backend = args.backend
    if backend == "auto":
        try:
            import llama_cpp  # type: ignore

            # The import is the probe; its presence selects the backend.
            backend = "python" if llama_cpp is not None else "node"
        except ImportError:
            backend = "node"

    if backend == "python":
        count, payload = run_python_backend(model, text, url)
    else:
        count, payload = run_node_backend(model, text, url)

    print(f"claims extracted: {count}")
    if count:
        print(payload)

    if args.json:
        print(json.dumps({"backend": backend, "claims": count, "model": model.name}))
    else:
        print()
        if count == 0:
            print("RESULT: the model did not produce contract-valid claims.")
            print("        That is a model finding, not a harness bug. Keep the schema.")
            return 1
        print("RESULT: the model satisfies the Claim contract on this fixture.")
    return 0 if count else 1


if __name__ == "__main__":
    raise SystemExit(main())
