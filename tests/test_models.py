"""Weight provenance and the llama.cpp code path.

The weights themselves cannot be exercised here (no GGUF, no compiled
extension). What CAN be exercised is everything that decides *whether* inference
runs: manifest parsing, hash verification, refusal order, and the exact
create_chat_completion call shape. A fake loader stands in for llama_cpp, so the
plumbing is real even though the model is not.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from conftest import claims_json
from core.models import (
    ManifestError,
    WeightIntegrityError,
    build_manifest,
    check_env_for_llama,
    find_weights,
    parse_manifest,
    render_manifest,
    sha256_file,
    verify_weights,
)
from core.backends import LlamaCppBackend, ModelError


# --- manifest -------------------------------------------------------------


def write_weights(models_dir: Path, name: str, content: bytes) -> str:
    models_dir.mkdir(parents=True, exist_ok=True)
    path = models_dir / name
    path.write_bytes(content)
    return hashlib.sha256(content).hexdigest()


def manifest_for(models_dir: Path, entries: dict[str, str]) -> Path:
    path = models_dir / "MANIFEST"
    path.write_text(
        "# test manifest\n" + "".join(f"{digest}  {name}\n" for name, digest in entries.items())
    )
    return path


@pytest.fixture
def pinned(tmp_path):
    models = tmp_path / "models"
    digest = write_weights(models, "qwen3-1.7b-q4.gguf", b"weights-bytes")
    manifest_for(models, {"qwen3-1.7b-q4.gguf": digest})
    return models, digest


def test_valid_manifest_parses(pinned):
    models, digest = pinned
    entries = parse_manifest(models / "MANIFEST")
    assert len(entries) == 1
    assert entries[0].sha256 == digest
    assert entries[0].filename == "qwen3-1.7b-q4.gguf"


def test_comments_and_blank_lines_are_ignored(pinned):
    models, _ = pinned
    text = (models / "MANIFEST").read_text()
    (models / "MANIFEST").write_text(f"# a comment\n\n{text}\n# trailing\n")
    assert len(parse_manifest(models / "MANIFEST")) == 1


@pytest.mark.parametrize(
    "line,reason",
    [
        ("deadbeef  file.gguf", "64 hex"),
        ("z" * 64 + "  file.gguf", "not hex"),
        ("a" * 64, "expected"),
        ("a" * 64 + "  ../escape.gguf", "bare name"),
        ("a" * 64 + "  .hidden.gguf", "bare name"),
    ],
)
def test_malformed_manifest_lines_are_rejected(tmp_path, line, reason):
    path = tmp_path / "MANIFEST"
    path.write_text(line + "\n")
    with pytest.raises(ManifestError, match=reason):
        parse_manifest(path)


def test_manifest_with_no_entries_is_rejected(tmp_path):
    path = tmp_path / "MANIFEST"
    path.write_text("# nothing here\n")
    with pytest.raises(ManifestError, match="no weight entries"):
        parse_manifest(path)


def test_duplicate_digest_is_rejected(tmp_path):
    d = "a" * 64
    path = tmp_path / "MANIFEST"
    path.write_text(f"{d}  one.gguf\n{d}  two.gguf\n")
    with pytest.raises(ManifestError, match="duplicate digest"):
        parse_manifest(path)


def test_pinned_weights_verify(pinned):
    models, _ = pinned
    verified = verify_weights(models)
    assert [p.name for p in verified] == ["qwen3-1.7b-q4.gguf"]


def test_modified_weight_is_refused(pinned):
    models, _ = pinned
    (models / "qwen3-1.7b-q4.gguf").write_bytes(b"swapped-for-evil")
    with pytest.raises(WeightIntegrityError, match="sha256"):
        verify_weights(models)


def test_missing_weight_is_refused(pinned):
    models, _ = pinned
    (models / "qwen3-1.7b-q4.gguf").unlink()
    with pytest.raises(WeightIntegrityError, match="missing weight"):
        verify_weights(models)


def test_missing_manifest_is_refused(tmp_path):
    with pytest.raises(ManifestError, match="not found"):
        verify_weights(tmp_path)


def test_presence_only_mode_is_explicit_not_a_fallback(pinned):
    """verify_content=False still enforces presence; it never happens silently."""
    models, _ = pinned
    (models / "qwen3-1.7b-q4.gguf").write_bytes(b"different but present")
    assert verify_weights(models, verify_content=False)
    with pytest.raises(WeightIntegrityError):
        verify_weights(models, verify_content=True)


def test_build_manifest_hashes_real_files(tmp_path):
    models = tmp_path / "models"
    write_weights(models, "a.gguf", b"aaa")
    write_weights(models, "b.gguf", b"bbb")
    text = build_manifest(models, quant_hint="Q4_K_M")
    entries = parse_manifest_text(tmp_path, text)
    assert {e.filename for e in entries} == {"a.gguf", "b.gguf"}
    assert all(e.quant == "Q4_K_M" for e in entries)


def parse_manifest_text(tmp_path, text):
    path = tmp_path / "MANIFEST.generated"
    path.write_text(text)
    return parse_manifest(path)


def test_build_manifest_with_no_weights_is_an_error(tmp_path):
    with pytest.raises(ManifestError, match="no .gguf"):
        build_manifest(tmp_path)


def test_find_weights_lists_gguf_only(tmp_path):
    write_weights(tmp_path, "a.gguf", b"a")
    write_weights(tmp_path, "b.bin", b"b")
    assert [p.name for p in find_weights(tmp_path)] == ["a.gguf"]


def test_render_manifest_roundtrips(tmp_path):
    models = tmp_path / "models"
    write_weights(models, "a.gguf", b"aaa")
    entries = parse_manifest_text(tmp_path, build_manifest(models))
    again = parse_manifest_text(tmp_path, render_manifest(entries))
    assert again == entries


# --- llama.cpp path, with a fake loader -----------------------------------


class FakeLlama:
    """Records the exact call the backend makes, so the contract is asserted."""

    instances: list["FakeLlama"] = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.calls: list[dict] = []
        FakeLlama.instances.append(self)

    def create_chat_completion(self, **kwargs):
        self.calls.append(kwargs)
        return {"choices": [{"message": {"content": '{"claims": []}'}}]}


class FakeModule:
    Llama = FakeLlama


@pytest.fixture
def fake_module(monkeypatch):
    FakeLlama.instances = []

    class Mod:
        Llama = FakeLlama

    return Mod


def test_backend_loads_a_pinned_model(pinned, fake_module):
    models, _ = pinned
    backend = LlamaCppBackend(models / "qwen3-1.7b-q4.gguf", llama_module=fake_module)
    assert backend.name == "llamacpp"
    kwargs = FakeLlama.instances[0].kwargs
    assert kwargs["n_ctx"] == 4096
    assert kwargs["verbose"] is False
    assert kwargs["model_path"].endswith("qwen3-1.7b-q4.gguf")


def test_backend_refuses_an_unpinned_model(pinned, fake_module, tmp_path):
    models, _ = pinned
    stray = models / "other.gguf"
    stray.write_bytes(b"unpinned")
    with pytest.raises(ModelError, match="not pinned"):
        LlamaCppBackend(stray, llama_module=fake_module)


def test_backend_refuses_a_tampered_model(pinned, fake_module):
    models, _ = pinned
    (models / "qwen3-1.7b-q4.gguf").write_bytes(b"tampered")
    with pytest.raises(ModelError, match="weight verification failed"):
        LlamaCppBackend(models / "qwen3-1.7b-q4.gguf", llama_module=fake_module)


def test_backend_refuses_to_load_before_verifying(pinned, fake_module):
    """Order matters: verification must fail before the native loader runs."""
    models, _ = pinned
    (models / "qwen3-1.7b-q4.gguf").write_bytes(b"tampered")
    with pytest.raises(ModelError):
        LlamaCppBackend(models / "qwen3-1.7b-q4.gguf", llama_module=fake_module)
    assert FakeLlama.instances == [], "the loader must not be reached for an unverified weight"


def test_backend_defaults_to_verifying(pinned):
    """Forgetting the flag must not disable verification."""
    import inspect

    sig = inspect.signature(LlamaCppBackend.__init__)
    assert sig.parameters["verify_manifest"].default is True


def test_completion_sends_deterministic_chat_messages(pinned, fake_module):
    models, _ = pinned
    backend = LlamaCppBackend(models / "qwen3-1.7b-q4.gguf", llama_module=fake_module)
    backend.complete("SYS", "USER", max_tokens=321)
    call = FakeLlama.instances[0].calls[0]
    assert call["messages"] == [
        {"role": "system", "content": "SYS"},
        {"role": "user", "content": "USER"},
    ]
    assert call["temperature"] == 0.0, "temperature must be 0 for reproducible extraction"
    assert call["max_tokens"] == 321


def test_completion_returns_text(pinned, fake_module):
    models, _ = pinned
    backend = LlamaCppBackend(models / "qwen3-1.7b-q4.gguf", llama_module=fake_module)
    assert json.loads(backend.complete("s", "u")) == {"claims": []}


def test_unexpected_loader_output_is_a_model_error(pinned):
    models, _ = pinned

    class Broken:
        def __init__(self, **kwargs):
            pass

        def create_chat_completion(self, **kwargs):
            return {"unexpected": True}

    class Mod:
        Llama = Broken

    backend = LlamaCppBackend(models / "qwen3-1.7b-q4.gguf", llama_module=Mod)
    with pytest.raises(ModelError, match="unexpected shape"):
        backend.complete("s", "u")


def test_non_text_content_is_a_model_error(pinned):
    models, _ = pinned

    class NullContent:
        def __init__(self, **kwargs):
            pass

        def create_chat_completion(self, **kwargs):
            return {"choices": [{"message": {"content": None}}]}

    class Mod:
        Llama = NullContent

    backend = LlamaCppBackend(models / "qwen3-1.7b-q4.gguf", llama_module=Mod)
    with pytest.raises(ModelError, match="non-text"):
        backend.complete("s", "u")


def test_inference_crash_is_a_model_error(pinned):
    models, _ = pinned

    class Crashes:
        def __init__(self, **kwargs):
            pass

        def create_chat_completion(self, **kwargs):
            raise RuntimeError("ggml assertion failed")

    class Mod:
        Llama = Crashes

    backend = LlamaCppBackend(models / "qwen3-1.7b-q4.gguf", llama_module=Mod)
    with pytest.raises(ModelError, match="inference failed"):
        backend.complete("s", "u")


def test_missing_model_file_is_a_model_error(tmp_path):
    with pytest.raises(ModelError, match="model not found"):
        LlamaCppBackend(tmp_path / "absent.gguf")


def test_reader_survives_a_backend_that_crashes(pinned):
    """End to end: a crashed model becomes zero claims, never an exception."""
    from core.reader import Reader

    models, _ = pinned

    class Crashes:
        def __init__(self, **kwargs):
            pass

        def create_chat_completion(self, **kwargs):
            raise RuntimeError("boom")

    class Mod:
        Llama = Crashes

    reader = Reader(LlamaCppBackend(models / "qwen3-1.7b-q4.gguf", llama_module=Mod))
    assert reader.read("some source text", "https://battery.example.org/x") == []


def test_reader_extracts_claims_through_the_real_backend(pinned):
    """Proves the whole model->JSON->Claim chain, with a stubbed token stream."""
    from core.reader import Reader

    models, _ = pinned
    url = "https://battery.example.org/papers/lfp-fast-charge"
    payload = claims_json([("2C retained 91.2% after 1200 cycles.", url, 0.9)])

    class Good:
        def __init__(self, **kwargs):
            pass

        def create_chat_completion(self, **kwargs):
            return {"choices": [{"message": {"content": payload}}]}

    class Mod:
        Llama = Good

    reader = Reader(LlamaCppBackend(models / "qwen3-1.7b-q4.gguf", llama_module=Mod))
    claims = reader.read("source body", url)
    assert len(claims) == 1
    assert claims[0].citation == url
    assert claims[0].tier == "C"


# --- environment pre-flight ----------------------------------------------


def test_preflight_reports_missing_llama_without_importing_it():
    report = check_env_for_llama("/nonexistent/model.gguf")
    assert report["model_exists"] is False
    assert isinstance(report["llama_cpp_installed"], bool)
    assert "reason" in report


# --- the actual user flow: download a model, drop it in, run ---


def test_a_dropped_in_model_is_pinned_automatically(tmp_path):
    """The flow this project actually needed: a user downloads a GGUF and puts it
    in models/. There is no separate pinning step, and the app must start."""
    models = tmp_path / "models"
    digest = write_weights(models, "qwen.gguf", b"weights")
    (models / "MANIFEST").write_text("# empty\n")  # exactly what a fresh clone has

    from core.models import ManifestError, pin_single, verify_weights

    with pytest.raises(ManifestError):
        verify_weights(models)  # before pinning: refuses, correctly

    recorded = pin_single(models / "qwen.gguf")
    assert recorded == digest
    assert [p.name for p in verify_weights(models)] == ["qwen.gguf"]


def test_auto_pinning_does_not_weaken_verification(tmp_path):
    """A file that changes after pinning is still refused."""
    models = tmp_path / "models"
    write_weights(models, "m.gguf", b"original")
    (models / "MANIFEST").write_text("# empty\n")

    from core.models import WeightIntegrityError, pin_single, verify_weights

    pin_single(models / "m.gguf")
    (models / "m.gguf").write_bytes(b"swapped")
    with pytest.raises(WeightIntegrityError, match="sha256"):
        verify_weights(models)


def test_auto_pin_records_that_it_was_created_on_first_use(tmp_path):
    models = tmp_path / "models"
    write_weights(models, "m.gguf", b"x")
    (models / "MANIFEST").write_text("# empty\n")

    from core.models import pin_single

    pin_single(models / "m.gguf")
    text = (models / "MANIFEST").read_text()
    assert "created on first use" in text, "an auto-created pin must say so"
    assert "m.gguf" in text


def test_auto_pin_preserves_other_entries(tmp_path):
    models = tmp_path / "models"
    a = write_weights(models, "a.gguf", b"aaa")
    b = write_weights(models, "b.gguf", b"bbb")
    manifest_for(models, {"a.gguf": a})

    from core.models import pin_single, verify_weights

    pin_single(models / "b.gguf")
    assert {p.name for p in verify_weights(models)} == {"a.gguf", "b.gguf"}
