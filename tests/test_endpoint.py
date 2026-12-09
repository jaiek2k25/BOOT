"""The endpoint file: one implementation, private, atomic, unforgiving of junk."""

from __future__ import annotations

import os
import stat

import pytest

from core import endpoint


def test_writes_host_port_token_in_order(tmp_path):
    path = tmp_path / "run" / "endpoint"
    endpoint.write(path, 1234, "tok_abc")
    assert endpoint.read(path) == ("127.0.0.1", 1234, "tok_abc")


def test_mode_is_0600(tmp_path):
    path = tmp_path / "endpoint"
    endpoint.write(path, 1234, "t")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_leaves_no_temp_files(tmp_path):
    path = tmp_path / "endpoint"
    endpoint.write(path, 1, "t")
    assert [p.name for p in tmp_path.iterdir()] == ["endpoint"]


def test_rewrite_replaces_atomically(tmp_path):
    path = tmp_path / "endpoint"
    endpoint.write(path, 1, "first")
    endpoint.write(path, 2, "second")
    assert endpoint.read(path) == ("127.0.0.1", 2, "second")


@pytest.mark.parametrize(
    "kwargs,reason",
    [
        ({"port": 0}, "valid TCP port"),
        ({"port": 70000}, "valid TCP port"),
        ({"port": "80"}, "valid TCP port"),
        ({"token": ""}, "token must be"),
        ({"token": "a\nb"}, "token must be"),
        ({"host": "a\nb"}, "host must not"),
    ],
)
def test_rejects_dangerous_values(kwargs, reason):
    args = {"host": "127.0.0.1", "port": 1, "token": "t", **kwargs}
    with pytest.raises(endpoint.EndpointError, match=reason):
        endpoint.render(**args)


def test_reading_a_truncated_file_fails_loudly(tmp_path):
    path = tmp_path / "endpoint"
    path.write_text("127.0.0.1\n80\n")
    with pytest.raises(endpoint.EndpointError, match="expected 3 lines"):
        endpoint.read(path)


def test_reading_a_bad_port_fails_loudly(tmp_path):
    path = tmp_path / "endpoint"
    path.write_text("127.0.0.1\nnotaport\ntok\n")
    with pytest.raises(endpoint.EndpointError, match="not an integer"):
        endpoint.read(path)


def test_remove_is_explicit_about_missing_files(tmp_path):
    path = tmp_path / "endpoint"
    assert endpoint.remove(path) is False
    endpoint.write(path, 1, "t")
    assert endpoint.remove(path) is True
    assert not path.exists()


def test_daemon_and_serve_share_the_writer(tmp_path):
    """The two call sites must not have their own copies again."""
    from core import daemon

    path = tmp_path / "endpoint"
    daemon.write_endpoint(path, 4321, "shared")
    assert endpoint.read(path) == ("127.0.0.1", 4321, "shared")

    ui_source = (__import__("pathlib").Path("core/ui/app.py")).read_text()
    assert "endpoint_file.write" in ui_source, "the UI must use the shared writer"
    assert "path.chmod(0o600)" not in ui_source, "no second copy of the mode logic"
