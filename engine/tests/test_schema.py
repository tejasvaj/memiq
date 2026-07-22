"""
Tests for the data models (engine.models.schema).

These verify the shapes and helpers that every other module depends on. If
these break, everything downstream is suspect, so they run first.
"""

from __future__ import annotations

from datetime import datetime, timezone

from engine.models.schema import (
    CaseInfo,
    Confidence,
    CustodyEvent,
    DumpProfile,
    Finding,
)


class TestDumpProfile:
    def test_human_size_gb(self):
        dump = DumpProfile(
            file_path="/x/test.raw", file_name="test.raw",
            size_bytes=2254857830, sha256="a" * 64,
        )
        assert dump.size_human == "2.1 GB"

    def test_human_size_scales(self):
        assert DumpProfile(
            file_path="/x", file_name="x", size_bytes=512, sha256="a" * 64
        ).size_human == "512.0 B"
        assert DumpProfile(
            file_path="/x", file_name="x", size_bytes=5 * 1024, sha256="a" * 64
        ).size_human == "5.0 KB"

    def test_loaded_at_is_utc_aware(self):
        dump = DumpProfile(
            file_path="/x", file_name="x", size_bytes=1, sha256="a" * 64
        )
        assert dump.loaded_at.tzinfo is not None


class TestFinding:
    def test_generates_unique_ids(self):
        f1 = Finding(question="q", answer="a", dump_sha256="a" * 64)
        f2 = Finding(question="q", answer="a", dump_sha256="a" * 64)
        assert f1.id != f2.id
        assert len(f1.id) == 12

    def test_mitre_label_combines(self):
        f = Finding(
            question="q", answer="a", dump_sha256="a" * 64,
            mitre_technique="T1055", mitre_name="Process Injection",
        )
        assert f.mitre_label() == "T1055 · Process Injection"

    def test_mitre_label_none_when_no_technique(self):
        f = Finding(question="q", answer="a", dump_sha256="a" * 64)
        assert f.mitre_label() is None

    def test_default_confidence_inconclusive(self):
        f = Finding(question="q", answer="a", dump_sha256="a" * 64)
        assert f.confidence == Confidence.INCONCLUSIVE


class TestCaseInfo:
    def test_builds_with_defaults(self):
        case = CaseInfo(case_number="2026-1", analyst="Tejasva")
        assert case.classification == "Confidential — Internal"
        assert case.opened_at.tzinfo is not None


class TestCustodyEvent:
    def test_has_id_and_timestamp(self):
        e = CustodyEvent(action="test")
        assert len(e.id) == 12
        assert e.timestamp.tzinfo is not None
