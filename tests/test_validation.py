"""Tests for input validation."""

import pytest
from app.validation import validate_client_id
from app.validation import validate_kid
from app.validation import validate_scopes
from app.validation import validate_worker
from fastapi import HTTPException


class TestClientIdValidation:
    """Test client_id validation rules."""

    def test_valid_client_ids(self):
        """Test valid client_id formats."""
        valid_ids = [
            "client123",
            "MyClient",
            "a",
            "A",
            "test_client",
            "test-client",
            "Client_123-ABC",
        ]
        for client_id in valid_ids:
            validate_client_id(client_id)  # Should not raise

    def test_invalid_client_ids(self):
        """Test invalid client_id formats."""
        invalid_ids = [
            "",  # empty
            "123client",  # starts with number
            "_client",  # starts with underscore
            "-client",  # starts with hyphen
            "client@123",  # invalid character
            "client.name",  # dot not allowed
            "a" * 65,  # too long (>64 chars)
        ]
        for client_id in invalid_ids:
            with pytest.raises(HTTPException) as exc_info:
                validate_client_id(client_id)
            assert exc_info.value.status_code == 401
            assert exc_info.value.detail == "authentication failed"


class TestScopesValidation:
    """Test scopes validation rules."""

    def test_valid_scopes(self):
        """Test valid scope formats."""
        valid_scopes = [
            "read",
            "write",
            "read,write",
            "user_profile",
            "user-profile",
            "Read-Write_Access",
            "openid, profile, email",  # with spaces
        ]
        for scopes in valid_scopes:
            validate_scopes(scopes)  # Should not raise

    def test_invalid_scopes(self):
        """Test invalid scope formats."""
        invalid_scopes = [
            "read@write",  # invalid character
            "scope.name",  # dot not allowed in scope
            "123scope",  # starts with number
            "scope!",  # invalid character
        ]
        for scopes in invalid_scopes:
            with pytest.raises(HTTPException) as exc_info:
                validate_scopes(scopes)
            assert exc_info.value.status_code == 400

    def test_none_and_empty_scopes(self):
        """Test that None and empty scopes are allowed."""
        validate_scopes(None)  # Should not raise
        validate_scopes("")  # Should not raise


class TestWorkerValidation:
    """Test worker name validation rules."""

    def test_valid_workers(self):
        """Test valid worker name formats."""
        valid_workers = [
            "worker1",
            "my-worker",
            "worker.service",
            "api-gateway-v2",
            "service.example.com",
            "worker123.prod.cluster",
            "a",  # single character
            "1",  # single digit
        ]
        for worker in valid_workers:
            validate_worker(worker)  # Should not raise

    def test_invalid_workers(self):
        """Test invalid worker name formats."""
        invalid_workers = [
            "-worker",  # starts with hyphen
            "worker-",  # ends with hyphen
            ".worker",  # starts with dot
            "worker.",  # ends with dot
            "worker@host",  # invalid character
            "worker_name",  # underscore not allowed
            "a" * 254,  # too long (>253 chars)
        ]
        for worker in invalid_workers:
            with pytest.raises(HTTPException) as exc_info:
                validate_worker(worker)
            assert exc_info.value.status_code == 400

    def test_none_and_empty_worker(self):
        """Test that None and empty worker are allowed."""
        validate_worker(None)  # Should not raise
        validate_worker("")  # Should not raise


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
        ]
        for kid in invalid_kids:
            with pytest.raises(HTTPException) as exc_info:
                validate_kid(kid)
            assert exc_info.value.status_code == 401
            assert exc_info.value.detail == "authentication failed"
