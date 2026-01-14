"""
Tests for refresh token lifecycle: creation, rotation, revocation, and reuse detection.
"""
import datetime
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from jose import jwt

pytest.importorskip("fastapi")
pytest.importorskip("argon2")


class MockFirestoreDoc:
    """Mock Firestore document."""
    def __init__(self, data=None, exists=True):
        self._data = data or {}
        self._exists = exists
        self.reference = MagicMock()
        
    def exists(self):
        return self._exists
    
    def to_dict(self):
        return self._data
    
    def get(self, transaction=None):
        return SimpleNamespace(exists=self._exists, to_dict=lambda: self._data)


class MockFirestoreCollection:
    """Mock Firestore collection."""
    def __init__(self):
        self._docs = {}
    
    def document(self, doc_id):
        mock_doc = MagicMock()
        mock_doc.id = doc_id
        
        # Create a mock get method that returns a document snapshot
        def mock_get():
            if doc_id in self._docs:
                return SimpleNamespace(
                    exists=True,
                    to_dict=lambda: self._docs[doc_id],
                    id=doc_id
                )
            return SimpleNamespace(exists=False, to_dict=lambda: {}, id=doc_id)
        
        mock_doc.get = mock_get
        mock_doc.set = lambda data: self._docs.update({doc_id: data})
        mock_doc.delete = lambda: self._docs.pop(doc_id, None)
        mock_doc.collection = lambda name: MockFirestoreCollection()
        
        return mock_doc
    
    def stream(self):
        """Support iterating over documents."""
        for doc_id, data in self._docs.items():
            yield SimpleNamespace(
                id=doc_id,
                to_dict=lambda d=data: d,
                reference=MagicMock()
            )


class MockFirestoreClient:
    """Mock Firestore client."""
    def __init__(self):
        self._collections = {}
    
    def collection(self, name):
        if name not in self._collections:
            self._collections[name] = MockFirestoreCollection()
        return self._collections[name]
    
    def transaction(self):
        """Mock transaction context manager."""
        return MagicMock(__enter__=lambda self: None, __exit__=lambda *args: None)


@pytest.fixture
def mock_firestore():
    """Fixture providing mock Firestore client."""
    return MockFirestoreClient()


@pytest.fixture
def mock_keys(monkeypatch):
    """Fixture providing mock RSA keys."""
    from app import keys
    
    priv, pub = keys.generate_keypair()
    today_kid = datetime.date.today().strftime("%Y%m%d")
    
    monkeypatch.setattr(keys, "ensure_key_for_date", lambda date: today_kid)
    monkeypatch.setattr(keys, "get_private_pem_for_date", lambda kid: priv)
    monkeypatch.setattr(keys, "public_pem_for_date", lambda kid: pub)
    
    return priv, pub, today_kid


@pytest.mark.asyncio
async def test_create_refresh_token(mock_firestore, mock_keys, monkeypatch):
    """Test creating a new refresh token."""
    from app.auth.refresh_tokens import create_refresh_token
    from app.core import _get_firestore_client
    
    monkeypatch.setattr("app.core._get_firestore_client", lambda: mock_firestore)
    monkeypatch.setattr("app.auth.refresh_tokens._get_firestore_client", lambda: mock_firestore)
    
    priv, pub, kid = mock_keys
    
    # Create refresh token
    username = "test_user"
    idp = "google"
    device_metadata = {"user_agent": "Test Browser", "ip": "127.0.0.1"}
    
    refresh_token_jwt, expires_in = await create_refresh_token(
        username=username,
        idp=idp,
        device_metadata=device_metadata
    )
    
    # Verify token structure
    assert refresh_token_jwt is not None
    assert expires_in == 2419200  # 28 days in seconds
    
    # Decode and verify claims
    decoded = jwt.decode(
        refresh_token_jwt,
        pub,
        algorithms=["RS256"],
        options={"verify_aud": False}
    )
    
    assert decoded["sub"] == username
    assert decoded["idp"] == idp
    assert decoded["type"] == "refresh"
    assert decoded["seq"] == 0
    assert "jti" in decoded
    assert "exp" in decoded
    assert "iat" in decoded


@pytest.mark.asyncio
async def test_rotate_refresh_token_success(mock_firestore, mock_keys, monkeypatch):
    """Test successful refresh token rotation with sequence increment."""
    from app.auth.refresh_tokens import create_refresh_token, rotate_refresh_token
    
    monkeypatch.setattr("app.core._get_firestore_client", lambda: mock_firestore)
    monkeypatch.setattr("app.auth.refresh_tokens._get_firestore_client", lambda: mock_firestore)
    
    priv, pub, kid = mock_keys
    
    # Create initial refresh token
    username = "test_user"
    refresh_token_jwt, _ = await create_refresh_token(
        username=username,
        idp="google",
        device_metadata={}
    )
    
    # Decode to get jti
    decoded = jwt.decode(
        refresh_token_jwt,
        pub,
        algorithms=["RS256"],
        options={"verify_aud": False}
    )
    jti = decoded["jti"]
    
    # Manually set up the Firestore document with sequence 0
    users_collection = mock_firestore.collection("users")
    user_doc = users_collection.document(username)
    refresh_tokens_collection = MockFirestoreCollection()
    refresh_tokens_collection._docs[jti] = {
        "jti": jti,
        "username": username,
        "idp": "google",
        "sequence": 0,
        "device_metadata": {},
        "created_at": datetime.datetime.now(datetime.timezone.utc),
        "last_rotated_at": datetime.datetime.now(datetime.timezone.utc),
    }
    
    # Mock the collection method to return our refresh_tokens collection
    def mock_collection(name):
        if name == "refresh-tokens":
            return refresh_tokens_collection
        return MockFirestoreCollection()
    
    user_doc.collection = mock_collection
    
    # Mock transaction for rotation
    class MockTransaction:
        def __enter__(self):
            return self
        
        def __exit__(self, *args):
            pass
        
        def get(self, doc_ref):
            # Return the document from our collection
            data = refresh_tokens_collection._docs.get(jti, {})
            return SimpleNamespace(
                exists=bool(data),
                to_dict=lambda: data,
                id=jti
            )
        
        def update(self, doc_ref, updates):
            if jti in refresh_tokens_collection._docs:
                refresh_tokens_collection._docs[jti].update(updates)
    
    monkeypatch.setattr(mock_firestore, "transaction", lambda: MockTransaction())
    
    # Rotate the token
    new_refresh_token, new_access_token, expires_in = await rotate_refresh_token(
        refresh_token=refresh_token_jwt
    )
    
    # Verify new tokens returned
    assert new_refresh_token is not None
    assert new_access_token is not None
    assert expires_in == 2419200
    
    # Decode new refresh token
    new_decoded = jwt.decode(
        new_refresh_token,
        pub,
        algorithms=["RS256"],
        options={"verify_aud": False}
    )
    
    # Verify sequence incremented
    assert new_decoded["seq"] == 1
    assert new_decoded["jti"] == jti  # Same jti
    assert new_decoded["sub"] == username
    
    # Verify access token
    access_decoded = jwt.decode(
        new_access_token,
        pub,
        algorithms=["RS256"],
        options={"verify_aud": False}
    )
    assert access_decoded["sub"] == username
    assert access_decoded.get("type") is None  # Access tokens don't have type claim


@pytest.mark.asyncio
async def test_rotate_refresh_token_reuse_detection(mock_firestore, mock_keys, monkeypatch):
    """Test that token reuse (sequence mismatch) triggers revocation."""
    from app.auth.refresh_tokens import create_refresh_token, rotate_refresh_token
    from fastapi import HTTPException
    
    monkeypatch.setattr("app.core._get_firestore_client", lambda: mock_firestore)
    monkeypatch.setattr("app.auth.refresh_tokens._get_firestore_client", lambda: mock_firestore)
    
    priv, pub, kid = mock_keys
    
    # Create initial refresh token
    username = "test_user"
    refresh_token_jwt, _ = await create_refresh_token(
        username=username,
        idp="google",
        device_metadata={}
    )
    
    # Decode to get jti
    decoded = jwt.decode(
        refresh_token_jwt,
        pub,
        algorithms=["RS256"],
        options={"verify_aud": False}
    )
    jti = decoded["jti"]
    
    # Set up Firestore with sequence=5 (simulating already rotated 5 times)
    users_collection = mock_firestore.collection("users")
    user_doc = users_collection.document(username)
    refresh_tokens_collection = MockFirestoreCollection()
    refresh_tokens_collection._docs[jti] = {
        "jti": jti,
        "username": username,
        "idp": "google",
        "sequence": 5,  # Already at sequence 5
        "device_metadata": {},
        "created_at": datetime.datetime.now(datetime.timezone.utc),
        "last_rotated_at": datetime.datetime.now(datetime.timezone.utc),
    }
    
    def mock_collection(name):
        if name == "refresh-tokens":
            return refresh_tokens_collection
        return MockFirestoreCollection()
    
    user_doc.collection = mock_collection
    
    # Mock transaction
    revoked_tokens = []
    
    class MockTransaction:
        def __enter__(self):
            return self
        
        def __exit__(self, *args):
            pass
        
        def get(self, doc_ref):
            data = refresh_tokens_collection._docs.get(jti, {})
            return SimpleNamespace(
                exists=bool(data),
                to_dict=lambda: data,
                id=jti,
                reference=MagicMock()
            )
        
        def update(self, doc_ref, updates):
            pass
    
    # Mock the revocation function to track calls
    async def mock_revoke_all(username_to_revoke):
        revoked_tokens.append(username_to_revoke)
    
    monkeypatch.setattr(mock_firestore, "transaction", lambda: MockTransaction())
    monkeypatch.setattr("app.auth.refresh_tokens._revoke_all_user_tokens", mock_revoke_all)
    
    # Try to use old token (seq=0) when current is seq=5 - should fail
    with pytest.raises(HTTPException) as exc_info:
        await rotate_refresh_token(refresh_token=refresh_token_jwt)
    
    assert exc_info.value.status_code == 401
    assert "reuse" in str(exc_info.value.detail).lower()
    assert username in revoked_tokens


@pytest.mark.asyncio
async def test_rotate_expired_refresh_token(mock_firestore, mock_keys, monkeypatch):
    """Test that expired refresh tokens are rejected."""
    from app.auth.refresh_tokens import rotate_refresh_token
    from fastapi import HTTPException
    
    monkeypatch.setattr("app.core._get_firestore_client", lambda: mock_firestore)
    monkeypatch.setattr("app.auth.refresh_tokens._get_firestore_client", lambda: mock_firestore)
    
    priv, pub, kid = mock_keys
    
    # Create an expired token manually
    from app import keys
    
    expired_time = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=30)
    
    payload = {
        "sub": "test_user",
        "idp": "google",
        "type": "refresh",
        "seq": 0,
        "jti": str(uuid.uuid4()),
        "iat": int(expired_time.timestamp()),
        "exp": int((expired_time + datetime.timedelta(days=28)).timestamp()),
        "iss": "https://authenticate.opteryx.app",
        "aud": "opteryx"
    }
    
    expired_token = jwt.encode(payload, priv, algorithm="RS256", headers={"kid": kid})
    
    # Try to rotate - should fail with 401
    with pytest.raises(Exception):  # Will raise either HTTPException or jwt.ExpiredSignatureError
        await rotate_refresh_token(refresh_token=expired_token)


@pytest.mark.asyncio
async def test_rotate_nonexistent_token(mock_firestore, mock_keys, monkeypatch):
    """Test that tokens without Firestore metadata are rejected."""
    from app.auth.refresh_tokens import rotate_refresh_token
    from fastapi import HTTPException
    
    monkeypatch.setattr("app.core._get_firestore_client", lambda: mock_firestore)
    monkeypatch.setattr("app.auth.refresh_tokens._get_firestore_client", lambda: mock_firestore)
    
    priv, pub, kid = mock_keys
    
    # Create a valid JWT but don't create Firestore document
    now = datetime.datetime.now(datetime.timezone.utc)
    payload = {
        "sub": "test_user",
        "idp": "google",
        "type": "refresh",
        "seq": 0,
        "jti": str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "exp": int((now + datetime.timedelta(days=28)).timestamp()),
        "iss": "https://authenticate.opteryx.app",
        "aud": "opteryx"
    }
    
    token = jwt.encode(payload, priv, algorithm="RS256", headers={"kid": kid})
    
    # Mock transaction that returns non-existent document
    class MockTransaction:
        def __enter__(self):
            return self
        
        def __exit__(self, *args):
            pass
        
        def get(self, doc_ref):
            return SimpleNamespace(exists=False, to_dict=lambda: {})
        
        def update(self, doc_ref, updates):
            pass
    
    monkeypatch.setattr(mock_firestore, "transaction", lambda: MockTransaction())
    
    # Try to rotate - should fail
    with pytest.raises(HTTPException) as exc_info:
        await rotate_refresh_token(refresh_token=token)
    
    assert exc_info.value.status_code == 401


@pytest.mark.asyncio
async def test_revoke_refresh_token(mock_firestore, mock_keys, monkeypatch):
    """Test explicit token revocation (deletion)."""
    from app.auth.refresh_tokens import create_refresh_token, revoke_refresh_token
    
    monkeypatch.setattr("app.core._get_firestore_client", lambda: mock_firestore)
    monkeypatch.setattr("app.auth.refresh_tokens._get_firestore_client", lambda: mock_firestore)
    
    priv, pub, kid = mock_keys
    
    # Create refresh token
    username = "test_user"
    refresh_token_jwt, _ = await create_refresh_token(
        username=username,
        idp="google",
        device_metadata={}
    )
    
    decoded = jwt.decode(
        refresh_token_jwt,
        pub,
        algorithms=["RS256"],
        options={"verify_aud": False}
    )
    jti = decoded["jti"]
    
    # Manually add to Firestore
    users_collection = mock_firestore.collection("users")
    user_doc = users_collection.document(username)
    refresh_tokens_collection = MockFirestoreCollection()
    refresh_tokens_collection._docs[jti] = {
        "jti": jti,
        "username": username,
        "idp": "google",
        "sequence": 0,
    }
    
    def mock_collection(name):
        if name == "refresh-tokens":
            return refresh_tokens_collection
        return MockFirestoreCollection()
    
    user_doc.collection = mock_collection
    
    # Verify token exists
    assert jti in refresh_tokens_collection._docs
    
    # Revoke the token
    await revoke_refresh_token(username=username, jti=jti)
    
    # Verify token deleted
    assert jti not in refresh_tokens_collection._docs
