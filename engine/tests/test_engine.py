"""
Tests for the engine orchestrator (engine.core.engine).

These cover the parts that don't need a real memory dump: lifecycle guards,
graceful failure, custody recording, and status reporting. The full pipeline
against a real dump is exercised separately by verify_engine.py, which needs
an actual image file.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from engine.core.engine import EngineStatus, MemiqEngine
from engine.models.schema import CaseInfo, Confidence


def _case() -> CaseInfo:
    return CaseInfo(case_number="2026-TEST", analyst="tester")


class TestLifecycle:
    def test_constructs_without_dump(self):
        engine = MemiqEngine("/no/such/dump.raw", _case())
        assert engine.profile is None

    def test_ask_before_load_is_inconclusive(self):
        engine = MemiqEngine("/no/such/dump.raw", _case())
        f = engine.ask("Any injected process?")
        assert f.confidence == Confidence.INCONCLUSIVE
        assert "load()" in f.answer

    def test_load_missing_file_raises(self):
        engine = MemiqEngine("/no/such/dump.raw", _case())
        with pytest.raises(FileNotFoundError):
            engine.load()


class TestStatus:
    def test_status_type(self):
        engine = MemiqEngine("/no/such/dump.raw", _case())
        assert isinstance(engine.status(), EngineStatus)

    def test_initial_status(self):
        engine = MemiqEngine("/no/such/dump.raw", _case())
        s = engine.status()
        assert s.dump_loaded is False
        assert s.findings_count == 0
        assert s.plugins_cached == 0
        assert len(s.model_name) > 0


class TestCustody:
    def test_failed_ask_is_recorded(self):
        engine = MemiqEngine("/no/such/dump.raw", _case())
        engine.ask("Any injected process?")
        actions = [e.action for e in engine.custody.events]
        assert "finding_inconclusive" in actions

    def test_custody_order_intact(self):
        engine = MemiqEngine("/no/such/dump.raw", _case())
        engine.ask("q1")
        engine.ask("q2")
        assert engine.custody.verify_order() is True


class TestInvalidDump:
    """A readable-but-unusable file (zeros) must degrade, never crash."""

    def test_zeros_dump_degrades(self):
        fake = Path(tempfile.gettempdir()) / "_memiq_pytest_zeros.raw"
        fake.write_bytes(b"\x00" * (512 * 1024))
        engine = None
        try:
            engine = MemiqEngine(str(fake), _case())
            try:
                profile = engine.load()
                # If load succeeds, hashing must have worked.
                assert len(profile.sha256) == 64
                f = engine.ask("Any injected process?")
                # Plugins can't run on zeros → inconclusive, but no crash.
                assert f.confidence == Confidence.INCONCLUSIVE
                assert f.dump_sha256 == profile.sha256
            except RuntimeError:
                # Volatility refusing the image outright is also acceptable.
                pass
        finally:
            if engine is not None:
                engine.close()
            fake.unlink(missing_ok=True)

    def test_close_is_idempotent(self):
        engine = MemiqEngine("/no/such/dump.raw", _case())
        engine.close()
        engine.close()  # second call must not raise


class TestContextManager:
    def test_with_statement_closes(self):
        with MemiqEngine("/no/such/dump.raw", _case()) as engine:
            assert engine is not None
        # No assertion needed — the point is that __exit__ ran without error.
