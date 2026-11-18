"""Sign-in is case-insensitive for names stored lowercase, and exact for
legacy mixed-case ids. See `_resolve_client_id_case` in app/routes/token.py."""

import pytest

from conftest import patch_core_symbol


@pytest.fixture
def stored(monkeypatch):
    records = {}
    patch_core_symbol(monkeypatch, "_get_client_record", lambda cid: records.get(cid))
    return records


def _resolve(client_id):
    from app.routes.token import _resolve_client_id_case

    return _resolve_client_id_case(client_id)


def test_a_mixed_case_sign_in_reaches_the_lowercase_account(stored):
    stored["bastian"] = {"status": "active"}
    assert _resolve("Bastian") == "bastian"


def test_a_legacy_mixed_case_id_is_used_exactly(stored):
    stored["ScanBot"] = {"status": "active"}
    assert _resolve("ScanBot") == "ScanBot"


def test_an_exact_match_wins_over_its_lowercase_form(stored):
    stored["ScanBot"] = {"status": "active"}
    stored["scanbot"] = {"status": "soft-deleted"}
    assert _resolve("ScanBot") == "ScanBot"


def test_a_lowercase_sign_in_is_never_widened(stored):
    stored["ScanBot"] = {"status": "active"}
    assert _resolve("scanbot") == "scanbot"


def test_an_unknown_name_is_passed_through(stored):
    assert _resolve("Nobody") == "Nobody"
