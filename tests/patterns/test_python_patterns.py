"""Runs the code printed in each Python pattern: the check for a topic must pass
on its Safe block and fail on its Unsafe one."""

from __future__ import annotations

import io
import random
import sqlite3
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from secfoo.patterns import Pattern, load_patterns


def _parameterized_queries(code, tmp_path):
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (id INTEGER, name TEXT)")
    conn.executemany("INSERT INTO users VALUES (?, ?)", [(1, "peter"), (2, "bruce")])
    try:
        assert code.find_users(conn, "peter") == [(1, "peter")]
        assert code.find_users(conn, "' OR '1'='1") == []
        with pytest.raises(KeyError):
            code.find_users(conn, "peter", sort="(SELECT 1)")
    finally:
        conn.close()


def _password_hashing(code, tmp_path):
    stored = code.hash_password("correct horse")
    assert code.verify_password("correct horse", stored)
    assert not code.verify_password("wrong horse", stored)
    assert code.hash_password("correct horse") != stored, "the same password hashes the same way twice"


def _random_tokens(code, tmp_path):
    state = random.getstate()
    try:
        random.seed(1)
        first = code.new_reset_token()
        random.seed(1)
        assert code.new_reset_token() != first, "the token can be predicted from the generator's state"
    finally:
        random.setstate(state)
    assert len(first) >= 43


def _file_upload(code, tmp_path):
    folder = tmp_path / "uploads"
    folder.mkdir()
    saved = code.save_upload(folder, "../../photo.png", io.BytesIO(b"image"))
    assert saved.resolve().parent == folder.resolve()
    assert saved.read_bytes() == b"image"
    for name, size in (("page.html", 1), ("big.png", 5 * 1024 * 1024 + 1)):
        with pytest.raises(ValueError):
            code.save_upload(folder, name, io.BytesIO(b"0" * size))


def _route_authorization(code, tmp_path):
    invoices = {7: {"id": 7, "owner": "peter"}}
    client = TestClient(code.create_app({"t-peter": "peter", "t-bruce": "bruce"}, invoices))

    def status(path, token=None):
        return client.get(path, headers={"Authorization": f"Bearer {token}"} if token else {}).status_code

    assert status("/invoices/7", "t-peter") == 200
    assert status("/invoices/7") == 401
    assert status("/invoices/7", "made-up") == 401
    assert status("/invoices/7", "t-bruce") == status("/invoices/8", "t-bruce") == 404


def _input_validation(code, tmp_path):
    user = {"name": "peter", "is_admin": False}
    client = TestClient(code.create_app(user))
    assert client.patch("/me", json={"name": "clark"}).status_code == 200
    assert user["name"] == "clark"
    assert client.patch("/me", json={"name": "clark", "is_admin": True}).status_code == 422
    assert client.patch("/me", json={"name": "x" * 81}).status_code == 422
    assert user == {"name": "clark", "is_admin": False}


CHECKS = {
    "file-upload": _file_upload,
    "input-validation": _input_validation,
    "parameterized-queries": _parameterized_queries,
    "password-hashing": _password_hashing,
    "random-tokens": _random_tokens,
    "route-authorization": _route_authorization,
}
PATTERNS = [pattern for pattern in load_patterns() if pattern.language == "python"]


def _run(source: str, pattern: Pattern) -> SimpleNamespace:
    namespace: dict = {"__name__": f"pattern_{pattern.topic.replace('-', '_')}"}
    # dont_inherit: the pattern must not pick up this file's `annotations` future import.
    exec(compile(source, f"{pattern.topic}.md", "exec", dont_inherit=True), namespace)  # noqa: S102 -- our own pattern files
    return SimpleNamespace(**namespace)


def test_every_python_pattern_has_a_check() -> None:
    assert {pattern.topic for pattern in PATTERNS} == set(CHECKS)


@pytest.mark.parametrize("pattern", PATTERNS, ids=lambda pattern: pattern.topic)
def test_the_safe_code_passes(pattern: Pattern, tmp_path) -> None:
    CHECKS[pattern.topic](_run(pattern.safe, pattern), tmp_path)


@pytest.mark.parametrize("pattern", PATTERNS, ids=lambda pattern: pattern.topic)
def test_the_unsafe_code_fails(pattern: Pattern, tmp_path) -> None:
    # AssertionError only: a typo in the unsafe block must not count as a failed check.
    with pytest.raises(AssertionError):
        CHECKS[pattern.topic](_run(pattern.unsafe, pattern), tmp_path)
