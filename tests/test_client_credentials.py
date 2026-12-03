"""
Tests for client credentials (PAT) management: creation, verification, listing, and revocation.
"""

import datetime
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("argon2")


class MockFirestoreDoc:
    """Mock Firestore document."""

    def __init__(self, data=None, exists=True):
        self._data = data or {}
        self._exists = exists
        self.reference = MagicMock()

    def get(self):
        if self._exists:
            return SimpleNamespace(exists=True, to_dict=lambda: self._data)
        return SimpleNamespace(exists=False, to_dict=lambda: {})

    def set(self, data):
        self._data = data
        self._exists = True

    def delete(self):
        self._data = {}
        self._exists = False

    def update(self, data):
        self._data.update(data)

    def collection(self, name):
        """Return a sub-collection."""
        return MockFirestoreCollection()


class MockFirestoreCollection:
    """Mock Firestore collection."""

    def __init__(self):
        self._docs = {}

    def document(self, doc_id):
        if doc_id not in self._docs:
            self._docs[doc_id] = MockFirestoreDoc(exists=False)
        return self._docs[doc_id]

    def stream(self):
        """Support iterating over documents."""
        for doc_id, doc in self._docs.items():
            if doc._exists:
                yield SimpleNamespace(
                    id=doc_id, to_dict=lambda d=doc._data: d, reference=MagicMock()
                )


class MockFirestoreClient:
    """Mock Firestore client."""

    def __init__(self):
        self._collections = {}

    def collection(self, name):
        if name not in self._collections:
            self._collections[name] = MockFirestoreCollection()
        return self._collections[name]


@pytest.fixture
def mock_firestore():
    """Fixture providing mock Firestore client."""
    return MockFirestoreClient()


def test_create_credential_success(mock_firestore, monkeypatch):
    """Test creating a new PAT credential."""
    from app.client_credentials import create_credential

    monkeypatch.setattr("app.client_credentials._get_accounts_firestore_client", lambda: mock_firestore)

    client_id = "test_client"
    credential_type = "test_credential"
    expires_in_days = 30

    cred_id, secret, metadata = create_credential(
        client_id=client_id, credential_type=credential_type, expires_in_days=expires_in_days
    )

    # Verify returned values
    assert cred_id is not None  # Generated as a UUID regardless of credential_type
    assert secret is not None
    assert len(secret) > 40  # URL-safe base64 encoded secret
    assert metadata is not None
    assert metadata["type"] == credential_type


def test_create_credential_stores_the_description(mock_firestore, monkeypatch):
    """A description is stored trimmed, and a blank one as None."""
    from app.client_credentials import create_credential

    monkeypatch.setattr("app.client_credentials._get_accounts_firestore_client", lambda: mock_firestore)

    _, _, metadata = create_credential(
        client_id="test_client", credential_type="laptop", description="  Nightly export  "
    )
    assert metadata["description"] == "Nightly export"

    _, _, metadata = create_credential(
        client_id="test_client", credential_type="laptop", description="   "
    )
    assert metadata["description"] is None

    _, _, metadata = create_credential(client_id="test_client", credential_type="laptop")
    assert metadata["description"] is None


def test_create_credential_with_max_expiry(mock_firestore, monkeypatch):
    """Test that credentials cannot exceed 365-day max expiry."""
    from app.client_credentials import create_credential

    monkeypatch.setattr("app.client_credentials._get_accounts_firestore_client", lambda: mock_firestore)

    client_id = "test_client"
    credential_type = "test_credential"

    # Try to create with >365 days - should raise error
    with pytest.raises(ValueError, match="cannot exceed"):
        create_credential(
            client_id=client_id,
            credential_type=credential_type,
            expires_in_days=400,
        )


def test_create_credential_one_year(mock_firestore, monkeypatch):
    """Test that a 1-year (365-day) credential is allowed."""
    from app.client_credentials import create_credential

    monkeypatch.setattr("app.client_credentials._get_accounts_firestore_client", lambda: mock_firestore)

    cred_id, secret, metadata = create_credential(
        client_id="test_client",
        credential_type="test_credential",
        expires_in_days=365,
    )

    assert cred_id is not None
    assert secret is not None
    expected_expiry = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365)
    assert abs((metadata["expires_at"] - expected_expiry).total_seconds()) < 5


def test_create_credential_never_expires(mock_firestore, monkeypatch):
    """Test that expires_in_days=None creates a credential with no expiry."""
    from app.client_credentials import create_credential

    monkeypatch.setattr("app.client_credentials._get_accounts_firestore_client", lambda: mock_firestore)

    cred_id, secret, metadata = create_credential(
        client_id="test_client",
        credential_type="test_credential",
        expires_in_days=None,
    )

    assert cred_id is not None
    assert secret is not None
    assert metadata["expires_at"] is None


def test_create_credential_interactive_type(mock_firestore, monkeypatch):
    """Test creating an interactive credential."""
    from app.client_credentials import create_credential

    monkeypatch.setattr("app.client_credentials._get_accounts_firestore_client", lambda: mock_firestore)

    client_id = "test_client"

    # Create interactive credential (generates UUID)
    cred_id, secret, metadata = create_credential(
        client_id=client_id, credential_type="interactive", expires_in_days=30
    )

    # Interactive type generates UUID, not fixed ID
    assert cred_id is not None
    assert secret is not None
    assert metadata["type"] == "interactive"


def test_verify_credential_success(mock_firestore, monkeypatch):
    """Test successful credential verification."""
    from app.client_credentials import verify_credential
    from argon2 import PasswordHasher

    monkeypatch.setattr("app.client_credentials._get_accounts_firestore_client", lambda: mock_firestore)

    client_id = "test_client"
    cred_id = "test_cred"
    secret = "test_secret_abc123"

    # Hash the secret for storage simulation
    ph = PasswordHasher()
    secret_hash = ph.hash(secret)

    # Mock the Firestore document retrieval
    def mock_get_client_collection(cid):
        collection = MockFirestoreCollection()
        doc = MockFirestoreDoc(
            data={
                "type": "test",
                "secret_hash": secret_hash,
                "created_at": datetime.datetime.now(datetime.timezone.utc),
                "expires_at": datetime.datetime.now(datetime.timezone.utc)
                + datetime.timedelta(days=30),
                "last_used_at": None,
                "scopes": [],
            },
            exists=True,
        )
        collection._docs[cred_id] = doc
        return collection

    # Patch to return our mocked collection
    original_get = mock_firestore.collection

    def patched_collection(name):
        if name == "clients":
            mock_clients = MockFirestoreCollection()
            mock_client_doc = MockFirestoreDoc(exists=True)
            mock_client_doc.collection = lambda subcol: (
                mock_get_client_collection(client_id)
                if subcol == "auth_tokens"
                else MockFirestoreCollection()
            )
            mock_clients._docs[client_id] = mock_client_doc
            return mock_clients
        return original_get(name)

    monkeypatch.setattr(mock_firestore, "collection", patched_collection)

    # Verify credential
    result = verify_credential(client_id=client_id, cred_id=cred_id, secret=secret)

    assert result is not None  # Returns metadata dict if valid
    assert result.get("type") == "test"


def test_verify_credential_wrong_secret(mock_firestore, monkeypatch):
    """Test credential verification fails with wrong secret."""
    from app.client_credentials import verify_credential
    from argon2 import PasswordHasher

    monkeypatch.setattr("app.client_credentials._get_accounts_firestore_client", lambda: mock_firestore)

    client_id = "test_client"
    cred_id = "test_cred_id"
    correct_secret = "correct_secret_1234567890abcdef"
    wrong_secret = "wrong_secret_xxxxxxxxxxxxxxxx"

    # Hash the correct secret
    ph = PasswordHasher()
    secret_hash = ph.hash(correct_secret)

    # Mock the Firestore document
    def mock_get_client_collection(cid):
        collection = MockFirestoreCollection()
        doc = MockFirestoreDoc(
            data={
                "type": "test",
                "secret_hash": secret_hash,
                "created_at": datetime.datetime.now(datetime.timezone.utc),
                "expires_at": datetime.datetime.now(datetime.timezone.utc)
                + datetime.timedelta(days=30),
                "scopes": [],
            },
            exists=True,
        )
        collection._docs[cred_id] = doc
        return collection

    original_get = mock_firestore.collection

    def patched_collection(name):
        if name == "clients":
            mock_clients = MockFirestoreCollection()
            mock_client_doc = MockFirestoreDoc(exists=True)
            mock_client_doc.collection = lambda subcol: (
                mock_get_client_collection(client_id)
                if subcol == "auth_tokens"
                else MockFirestoreCollection()
            )
            mock_clients._docs[client_id] = mock_client_doc
            return mock_clients
        return original_get(name)

    monkeypatch.setattr(mock_firestore, "collection", patched_collection)

    # Verify with wrong secret - should fail
    result = verify_credential(client_id=client_id, cred_id=cred_id, secret=wrong_secret)

    assert result is None  # Returns None if invalid


def test_verify_credential_expired(mock_firestore, monkeypatch):
    """Test that expired credentials are rejected."""
    from app.client_credentials import verify_credential
    from argon2 import PasswordHasher

    monkeypatch.setattr("app.client_credentials._get_accounts_firestore_client", lambda: mock_firestore)

    client_id = "test_client"
    cred_id = "test_cred_id"
    secret = "test_secret_1234567890abcdef"

    # Hash the secret
    ph = PasswordHasher()
    secret_hash = ph.hash(secret)

    # Mock expired credential
    def mock_get_client_collection(cid):
        collection = MockFirestoreCollection()
        doc = MockFirestoreDoc(
            data={
                "type": "test",
                "secret_hash": secret_hash,
                "created_at": datetime.datetime.now(datetime.timezone.utc)
                - datetime.timedelta(days=100),
                "expires_at": datetime.datetime.now(datetime.timezone.utc)
                - datetime.timedelta(days=1),  # Expired
                "scopes": [],
            },
            exists=True,
        )
        collection._docs[cred_id] = doc
        return collection

    original_get = mock_firestore.collection

    def patched_collection(name):
        if name == "clients":
            mock_clients = MockFirestoreCollection()
            mock_client_doc = MockFirestoreDoc(exists=True)
            mock_client_doc.collection = lambda subcol: (
                mock_get_client_collection(client_id)
                if subcol == "auth_tokens"
                else MockFirestoreCollection()
            )
            mock_clients._docs[client_id] = mock_client_doc
            return mock_clients
        return original_get(name)

    monkeypatch.setattr(mock_firestore, "collection", patched_collection)

    # Verify expired credential - should fail
    result = verify_credential(client_id=client_id, cred_id=cred_id, secret=secret)

    assert result is None  # Returns None if expired


def test_list_credentials(mock_firestore, monkeypatch):
    """Test listing credentials without exposing secrets."""
    from app.client_credentials import list_credentials
    from argon2 import PasswordHasher

    monkeypatch.setattr("app.client_credentials._get_accounts_firestore_client", lambda: mock_firestore)

    client_id = "test_client"
    ph = PasswordHasher()

    # Mock multiple credentials
    cred1_data = {
        "type": "api_key",
        "secret_hash": ph.hash("secret1"),
        "created_at": datetime.datetime.now(datetime.timezone.utc),
        "expires_at": datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=30),
        "last_used_at": None,
        "scopes": ["read"],
    }

    cred2_data = {
        "type": "ci_token",
        "secret_hash": ph.hash("secret2"),
        "created_at": datetime.datetime.now(datetime.timezone.utc),
        "expires_at": datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=60),
        "last_used_at": datetime.datetime.now(datetime.timezone.utc),
        "scopes": ["read", "write"],
    }

    # Setup mock collection
    def mock_get_client_collection(cid):
        collection = MockFirestoreCollection()
        collection._docs["cred001"] = MockFirestoreDoc(data=cred1_data, exists=True)
        collection._docs["cred002"] = MockFirestoreDoc(data=cred2_data, exists=True)
        return collection

    original_get = mock_firestore.collection

    def patched_collection(name):
        if name == "clients":
            mock_clients = MockFirestoreCollection()
            mock_client_doc = MockFirestoreDoc(exists=True)
            mock_client_doc.collection = lambda subcol: (
                mock_get_client_collection(client_id)
                if subcol == "auth_tokens"
                else MockFirestoreCollection()
            )
            mock_clients._docs[client_id] = mock_client_doc
            return mock_clients
        return original_get(name)

    monkeypatch.setattr(mock_firestore, "collection", patched_collection)

    # List credentials
    credentials = list_credentials(client_id=client_id)

    assert len(credentials) == 2

    # Verify secrets not included
    for cred in credentials:
        assert "secret_hash" not in cred
        assert "credential_id" in cred
        assert "type" in cred
        assert "created_at" in cred
        assert "expires_at" in cred
        assert "scopes" in cred


def test_revoke_credential(mock_firestore, monkeypatch):
    """Test credential revocation (deletion)."""
    from app.client_credentials import revoke_credential
    from argon2 import PasswordHasher

    monkeypatch.setattr("app.client_credentials._get_accounts_firestore_client", lambda: mock_firestore)

    client_id = "test_client"
    cred_id = "cred001"

    ph = PasswordHasher()
    cred_data = {
        "type": "test",
        "secret_hash": ph.hash("secret123"),
        "created_at": datetime.datetime.now(datetime.timezone.utc),
        "scopes": [],
    }

    # Setup mock with credential
    credentials_collection = MockFirestoreCollection()
    credentials_collection._docs[cred_id] = MockFirestoreDoc(data=cred_data, exists=True)

    original_get = mock_firestore.collection

    def patched_collection(name):
        if name == "clients":
            mock_clients = MockFirestoreCollection()
            mock_client_doc = MockFirestoreDoc(exists=True)
            mock_client_doc.collection = lambda subcol: (
                credentials_collection if subcol == "auth_tokens" else MockFirestoreCollection()
            )
            mock_clients._docs[client_id] = mock_client_doc
            return mock_clients
        return original_get(name)

    monkeypatch.setattr(mock_firestore, "collection", patched_collection)

    # Verify credential exists
    assert cred_id in credentials_collection._docs
    assert credentials_collection._docs[cred_id]._exists

    # Revoke credential
    result = revoke_credential(client_id=client_id, cred_id=cred_id)

    # Verify credential deleted
    assert result is True
    assert not credentials_collection._docs[cred_id]._exists
