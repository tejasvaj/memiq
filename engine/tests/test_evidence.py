"""
Tests for the evidence manager (engine.core.evidence).

Hashing and chain of custody are the forensic backbone of MEMIQ, so these
tests are deliberately strict about determinism and integrity.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from engine.core.evidence import (
    CustodyLedger,
    hash_file,
    hash_text,
    short_hash,
)


class TestHashText:
    def test_returns_64_hex_chars(self):
        h = hash_text("some evidence")
        assert len(h) == 64
        assert all(c in "0123456789abcdef" for c in h)

    def test_is_deterministic(self):
        assert hash_text("same input") == hash_text("same input")

    def test_different_input_different_hash(self):
        assert hash_text("a") != hash_text("b")

    def test_empty_string_is_known_sha256(self):
        # The SHA-256 of empty input is a well-known constant.
        assert hash_text("") == (
            "e3b0c44298fc1c149afbf4c8996fb924"
            "27ae41e4649b934ca495991b7852b855"
        )


class TestHashFile:
    def test_hashes_a_real_file(self):
        tmp = Path(tempfile.gettempdir()) / "_memiq_test_hashfile.bin"
        tmp.write_bytes(b"hello memiq")
        try:
            h = hash_file(str(tmp))
            assert len(h) == 64
            # File hash of these exact bytes must match hashing the same bytes
            # as text (both are SHA-256 over identical byte content).
            assert h == hash_text("hello memiq")
        finally:
            tmp.unlink(missing_ok=True)

    def test_missing_file_raises(self):
        with pytest.raises(FileNotFoundError):
            hash_file("/definitely/not/here.raw")


class TestShortHash:
    def test_shortens_with_ellipsis(self):
        full = "a" * 64
        s = short_hash(full)
        assert "…" in s
        assert s.startswith("aaaaaa")

    def test_short_input_unchanged(self):
        assert short_hash("abc") == "abc"


class TestCustodyLedger:
    def test_records_events_in_order(self):
        ledger = CustodyLedger()
        ledger.record("dump_loaded", "loaded x")
        ledger.record("plugin_run", "ran malfind")
        assert len(ledger) == 2
        assert ledger.events[0].action == "dump_loaded"
        assert ledger.events[1].action == "plugin_run"

    def test_verify_order_true_for_normal_use(self):
        ledger = CustodyLedger()
        for i in range(5):
            ledger.record("event", f"detail {i}")
        assert ledger.verify_order() is True

    def test_events_returns_a_copy(self):
        ledger = CustodyLedger()
        ledger.record("a")
        events = ledger.events
        events.clear()  # mutating the returned list must not affect the ledger
        assert len(ledger) == 1

    def test_record_returns_the_event(self):
        ledger = CustodyLedger()
        e = ledger.record("test", "detail", hash_ref="abc123")
        assert e.action == "test"
        assert e.hash_ref == "abc123"
