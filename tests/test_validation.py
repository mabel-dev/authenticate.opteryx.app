"""Tests for input validation.

`validate_scopes` and `validate_worker` used to be tested here too. Both were
removed in c2ea8e8 ("registration") along with the `/v1/admin/register`
endpoint that was their only caller -- self-service registration moved to
register.opteryx. Their tests are gone with them rather than left importing
names that no longer exist.
"""

import pytest
from app.validation import validate_client_id
from app.validation import validate_kid
from fastapi import HTTPException


class TestClientIdValidation:
    """Test client_id validation rules.

    The contract is the shared PRINCIPAL_PATTERN plus an explicit length
    guard: a leading letter, then 3-63 more of letter/digit/underscore/hyphen,
    so 4-64 characters in total. Hyphens stay accepted here so accounts
    created before the no-hyphen rule can still sign in.
    """

    def test_valid_client_ids(self):
        valid_ids = [
            "client123",
            "MyClient",
            "abcd",  # the four-character floor
            "test_client",
            "test-client",
            "Client_123-ABC",
            "a" * 64,  # the sixty-four character ceiling
        ]
        for client_id in valid_ids:
            validate_client_id(client_id)  # Should not raise

    def test_invalid_client_ids(self):
        invalid_ids = [
            "",  # empty
            "abc",  # one short of the floor
            "a" * 65,  # one past the ceiling
            "client\n",  # trailing newline: `$` would have allowed it
            "123client",  # starts with number
            "_client",  # starts with underscore
            "-client",  # starts with hyphen
            "client@123",  # invalid character
            "client.name",  # dot not allowed
        ]
        for client_id in invalid_ids:
            with pytest.raises(HTTPException) as exc_info:
                validate_client_id(client_id)
            assert exc_info.value.status_code == 401
            assert exc_info.value.detail == "authentication failed"

    def test_rejection_is_opaque_to_the_caller(self):
        """A malformed client_id must not be distinguishable from a wrong one.

        Both answer 401 with the same body; the specific reason goes to the
        log. Otherwise the error text is an oracle telling a prober which
        client_ids are well-formed.
        """
        with pytest.raises(HTTPException) as exc_info:
            validate_client_id("!!!")
        assert exc_info.value.detail == "authentication failed"
        assert "Malformed client_id" in exc_info.value.headers["WWW-Authenticate"]


class TestKidValidation:
    """Test KID (Key ID) validation rules."""

    def test_valid_kids(self):
        """Test valid KID formats (8 digits)."""
        valid_kids = [
            "20251203",  # today
            "20240101",  # valid date
            "99999999",  # any 8 digits
            "00000000",  # zeros
        ]
        for kid in valid_kids:
            validate_kid(kid)  # Should not raise

    def test_invalid_kids(self):
        """Test invalid KID formats."""
        invalid_kids = [
            "",  # empty
            "2025120",  # 7 digits
            "202512031",  # 9 digits
            "2025-12-03",  # with hyphens
            "abcdefgh",  # letters
            "2025120a",  # mixed
            None,  # None
            "../../secret",  # path traversal via the kid
        ]
        for kid in invalid_kids:
            with pytest.raises(HTTPException) as exc_info:
                validate_kid(kid)
            assert exc_info.value.status_code == 401
            assert exc_info.value.detail == "authentication failed"
