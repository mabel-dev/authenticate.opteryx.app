"""
Tests for refresh token lifecycle: creation, rotation, revocation, and reuse detection.
"""

import datetime
import uuid
from types import SimpleNamespace
from unittest.mock import MagicMock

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


class MockFirestoreDocRef:
    """A document reference that remembers its subcollections.

    The previous version handed back a fresh `MockFirestoreCollection` on
    every `.collection(name)` call, so a write through
    `refresh_token_ref(db, username, jti)` -- which is
    `clients/{username}/refresh_tokens/{jti}`, two levels deep -- landed in a
    collection that was thrown away before anything could read it back.
    """

    def __init__(self, collection, doc_id):
        self._collection = collection
        self.id = doc_id
        self._subcollections = {}
        self.reference = self

    def collection(self, name):
        if name not in self._subcollections:
            self._subcollections[name] = MockFirestoreCollection()
        return self._subcollections[name]

    def get(self, transaction=None):
        data = self._collection._docs.get(self.id)
        return SimpleNamespace(
            exists=data is not None,
            to_dict=lambda: data or {},
            id=self.id,
            reference=self,
        )

    def set(self, data):
        self._collection._docs[self.id] = dict(data)

    def update(self, data):
        self._collection._docs.setdefault(self.id, {}).update(data)

    def delete(self):
        self._collection._docs.pop(self.id, None)


class MockFirestoreCollection:
    """Mock Firestore collection."""

    def __init__(self):
        self._docs = {}
        self._refs = {}

    def document(self, doc_id):
        if doc_id not in self._refs:
            self._refs[doc_id] = MockFirestoreDocRef(self, doc_id)
        return self._refs[doc_id]

    def stream(self):
        """Support iterating over documents."""
        for doc_id, data in list(self._docs.items()):
            yield SimpleNamespace(
                id=doc_id, to_dict=lambda d=data: d, reference=self.document(doc_id)
            )


class MockFirestoreClient:
    """Mock Firestore client."""

    def __init__(self):
        self._collections = {}

    def collection(self, name):
        if name not in self._collections:
            self._collections[name] = MockFirestoreCollection()
        return self._collections[name]

    def refresh_tokens_for(self, username):
        """The nested collection `refresh_token_ref` actually writes into."""
        return self.collection("clients").document(username).collection("refresh_tokens")

    def batch(self):
        """`_revoke_all_user_tokens` deletes a whole session in one batch."""

        class _Batch:
            def __init__(self):
                self._deletes = []

            def delete(self, doc_ref):
                self._deletes.append(doc_ref)

            def commit(self):
                for doc_ref in self._deletes:
                    doc_ref.delete()
                self._deletes = []

        return _Batch()

    def transaction(self):
        """Mock transaction context manager."""
        return MagicMock(__enter__=lambda self: None, __exit__=lambda *args: None)


def _patch_db(monkeypatch, mock_firestore):
    """Point every Firestore handle `refresh_tokens` might use at the fake.

    `rotate_refresh_token` reads the accounts database while
    `create_oauth_refresh_token` still uses the default one, and the module
    binds both names at import, so all three have to be redirected.
    """
    monkeypatch.setattr("app.core._get_accounts_firestore_client", lambda: mock_firestore)
    monkeypatch.setattr("app.auth.refresh_tokens._get_firestore_client", lambda: mock_firestore)
    monkeypatch.setattr(
        "app.auth.refresh_tokens._get_accounts_firestore_client", lambda: mock_firestore
    )


@pytest.fixture
def mock_firestore():
    """Fixture providing mock Firestore client."""
    return MockFirestoreClient()


@pytest.fixture
def mock_keys(monkeypatch, signing_keypair):
    """Fixture providing mock RSA keys."""
    from app import keys

    priv, pub = signing_keypair  # conftest pins this pair for the whole suite
    today_kid = datetime.date.today().strftime("%Y%m%d")

    monkeypatch.setattr(keys, "ensure_key_for_date", lambda date: today_kid)
    monkeypatch.setattr(keys, "get_private_pem_for_date", lambda kid: priv)
    monkeypatch.setattr(keys, "public_pem_for_date", lambda kid: pub)

    return priv, pub, today_kid


@pytest.mark.asyncio
async def test_create_refresh_token(mock_firestore, mock_keys, monkeypatch, signing_keypair):
    """Test creating a new refresh token."""
    from app.auth.refresh_tokens import create_refresh_token

    monkeypatch.setattr("app.core._get_accounts_firestore_client", lambda: mock_firestore)
    monkeypatch.setattr("app.auth.refresh_tokens._get_firestore_client", lambda: mock_firestore)
    # rotate_refresh_token() reads the accounts database; create_oauth_refresh_token()
    # still uses the default one. Patch both so neither reaches live Firestore.
    monkeypatch.setattr("app.auth.refresh_tokens._get_accounts_firestore_client", lambda: mock_firestore)

    priv, pub, kid = mock_keys

    # Create refresh token
    username = "test_user"
    idp = "google"
    device_metadata = {"user_agent": "Test Browser", "ip": "127.0.0.1"}

    refresh_token_jwt, expires_in = await create_refresh_token(
        username=username, idp=idp, device_metadata=device_metadata
    )

    # Verify token structure
    assert refresh_token_jwt is not None
    assert expires_in == 57600  # 16 hours -- the default when remember_me is not set

    # "Remember me" opts into the long session
    _, remembered_expires_in = await create_refresh_token(
        username=username, idp=idp, device_metadata=device_metadata, remember_me=True
    )
    assert remembered_expires_in == 2419200  # 28 days in seconds

    # Decode and verify claims
    decoded = jwt.decode(
        refresh_token_jwt, pub, algorithms=["RS256"], options={"verify_aud": False}
    )

    assert decoded["sub"] == username
    # `token_type`, not `type`: rotate_refresh_token() rejects anything whose
    # `token_type` is not "refresh", so this is the name that carries weight.
    assert decoded["token_type"] == "refresh"
    assert decoded["seq"] == 0
    # `idp` is deliberately not a claim -- it is server-side state on the
    # Firestore record, so it cannot be replayed or tampered with in a token.
    assert "idp" not in decoded
    assert "jti" in decoded
    assert "exp" in decoded
    assert "iat" in decoded


@pytest.mark.asyncio
async def test_rotate_refresh_token_success(mock_firestore, mock_keys, monkeypatch, signing_keypair):
    """A valid refresh token rotates, bumping the stored sequence by one.

    `create_refresh_token` already writes the document at the real path, so
    nothing is stubbed by hand here -- that is what made the previous version
    of this test drift out of step with `firestore_paths`.
    """
    from app.auth.refresh_tokens import create_refresh_token, rotate_refresh_token

    _patch_db(monkeypatch, mock_firestore)
    priv, pub, kid = mock_keys

    username = "test_user"
    refresh_token_jwt, _ = await create_refresh_token(
        username=username, idp="google", device_metadata={"ua": "Test"}
    )
    jti = jwt.decode(refresh_token_jwt, pub, algorithms=["RS256"], options={"verify_aud": False})[
        "jti"
    ]

    new_refresh_token, user_data = await rotate_refresh_token(refresh_token=refresh_token_jwt)

    assert new_refresh_token is not None
    assert new_refresh_token != refresh_token_jwt
    # The identity travels in the returned dict, not in the token.
    assert user_data["username"] == username
    assert user_data["idp"] == "google"

    new_claims = jwt.decode(
        new_refresh_token, pub, algorithms=["RS256"], options={"verify_aud": False}
    )
    # Same session (same jti), next sequence.
    assert new_claims["jti"] == jti
    assert new_claims["seq"] == 1
    assert new_claims["token_type"] == "refresh"
    assert mock_firestore.refresh_tokens_for(username)._docs[jti]["sequence-id"] == 1


@pytest.mark.asyncio
async def test_rotated_token_keeps_the_original_session_expiry(
    mock_firestore, mock_keys, monkeypatch, signing_keypair
):
    """Rotation must not extend the session window.

    The session end is fixed at first login. If a rotated token advertised a
    fresh 16 hours, a caller could rotate indefinitely and hold a session far
    past the expiry the service intends to enforce.
    """
    from app.auth.refresh_tokens import create_refresh_token, rotate_refresh_token

    _patch_db(monkeypatch, mock_firestore)
    priv, pub, kid = mock_keys

    original, _ = await create_refresh_token(username="test_user", idp="google")
    original_exp = jwt.decode(
        original, pub, algorithms=["RS256"], options={"verify_aud": False}
    )["exp"]

    rotated, _ = await rotate_refresh_token(refresh_token=original)
    rotated_exp = jwt.decode(
        rotated, pub, algorithms=["RS256"], options={"verify_aud": False}
    )["exp"]

    assert rotated_exp == original_exp


@pytest.mark.asyncio
async def test_rotate_refresh_token_reuse_detection(
    mock_firestore, mock_keys, monkeypatch, signing_keypair
):
    """Replaying an already-rotated token revokes the whole session.

    The stored sequence has already moved on, so the stale token's `seq` no
    longer matches. That mismatch is the signal that a token leaked, and the
    response is to drop every refresh token the user holds rather than just
    refusing this one.
    """
    from app.auth.refresh_tokens import create_refresh_token, rotate_refresh_token

    _patch_db(monkeypatch, mock_firestore)
    priv, pub, kid = mock_keys

    username = "test_user"
    original, _ = await create_refresh_token(username=username, idp="google")

    # First rotation succeeds and advances the sequence.
    await rotate_refresh_token(refresh_token=original)

    # Replaying the original must now be refused.
    with pytest.raises(ValueError, match="reuse detected"):
        await rotate_refresh_token(refresh_token=original)

    # ...and the session is gone, so even the legitimately rotated token dies.
    assert mock_firestore.refresh_tokens_for(username)._docs == {}


@pytest.mark.asyncio
async def test_rotate_rejects_an_access_token(
    mock_firestore, mock_keys, monkeypatch, signing_keypair
):
    """An access token must not be usable as a refresh token.

    Both are RS256 and signed by the same key, so the signature check alone
    does not separate them -- only the `token_type` claim does.
    """
    from app.auth.refresh_tokens import rotate_refresh_token

    _patch_db(monkeypatch, mock_firestore)
    priv, pub, kid = mock_keys

    now = datetime.datetime.now(datetime.timezone.utc)
    access_token = jwt.encode(
        {
            "sub": "test_user",
            "aud": "opteryx",
            "token_type": "access",
            "seq": 0,
            "jti": str(uuid.uuid4()),
            "iat": int(now.timestamp()),
            "exp": int((now + datetime.timedelta(minutes=5)).timestamp()),
        },
        priv,
        algorithm="RS256",
        headers={"kid": kid},
    )

    with pytest.raises(ValueError, match="not a refresh token"):
        await rotate_refresh_token(refresh_token=access_token)



@pytest.mark.asyncio
async def test_rotate_expired_refresh_token(mock_firestore, mock_keys, monkeypatch, signing_keypair):
    """Test that expired refresh tokens are rejected."""
    from app.auth.refresh_tokens import rotate_refresh_token

    monkeypatch.setattr("app.core._get_accounts_firestore_client", lambda: mock_firestore)
    monkeypatch.setattr("app.auth.refresh_tokens._get_firestore_client", lambda: mock_firestore)
    # rotate_refresh_token() reads the accounts database; create_oauth_refresh_token()
    # still uses the default one. Patch both so neither reaches live Firestore.
    monkeypatch.setattr("app.auth.refresh_tokens._get_accounts_firestore_client", lambda: mock_firestore)

    priv, pub, kid = mock_keys

    # Create an expired token manually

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
        "aud": "opteryx",
    }

    expired_token = jwt.encode(payload, priv, algorithm="RS256", headers={"kid": kid})

    # Try to rotate - should fail with 401
    with pytest.raises(Exception):  # Will raise either HTTPException or jwt.ExpiredSignatureError
        await rotate_refresh_token(refresh_token=expired_token)


@pytest.mark.asyncio
async def test_rotate_nonexistent_token(mock_firestore, mock_keys, monkeypatch, signing_keypair):
    """A well-signed token with no Firestore record is treated as revoked.

    Deleting the document is how revocation is implemented, so "no record"
    and "revoked" are the same state and must not be distinguishable.
    """
    from app.auth.refresh_tokens import rotate_refresh_token

    _patch_db(monkeypatch, mock_firestore)
    priv, pub, kid = mock_keys

    now = datetime.datetime.now(datetime.timezone.utc)
    token = jwt.encode(
        {
            "sub": "test_user",
            "aud": "opteryx",
            "token_type": "refresh",
            "seq": 0,
            "jti": str(uuid.uuid4()),
            "iat": int(now.timestamp()),
            "exp": int((now + datetime.timedelta(days=28)).timestamp()),
        },
        priv,
        algorithm="RS256",
        headers={"kid": kid},
    )

    with pytest.raises(ValueError, match="revoked"):
        await rotate_refresh_token(refresh_token=token)


@pytest.mark.asyncio
async def test_revoke_refresh_token(mock_firestore, mock_keys, monkeypatch, signing_keypair):
    """Test explicit token revocation (deletion)."""
    from app.auth.refresh_tokens import create_refresh_token, revoke_refresh_token

    monkeypatch.setattr("app.core._get_accounts_firestore_client", lambda: mock_firestore)
    monkeypatch.setattr("app.auth.refresh_tokens._get_firestore_client", lambda: mock_firestore)
    # rotate_refresh_token() reads the accounts database; create_oauth_refresh_token()
    # still uses the default one. Patch both so neither reaches live Firestore.
    monkeypatch.setattr("app.auth.refresh_tokens._get_accounts_firestore_client", lambda: mock_firestore)

    priv, pub, kid = mock_keys

    # Create refresh token
    username = "test_user"
    refresh_token_jwt, _ = await create_refresh_token(
        username=username, idp="google", device_metadata={}
    )

    decoded = jwt.decode(
        refresh_token_jwt, pub, algorithms=["RS256"], options={"verify_aud": False}
    )
    jti = decoded["jti"]

    # Manually add to Firestore
    clients_collection = mock_firestore.collection("clients")
    user_doc = clients_collection.document(username)
    refresh_tokens_collection = MockFirestoreCollection()
    refresh_tokens_collection._docs[jti] = {
        "jti": jti,
        "username": username,
        "idp": "google",
        "sequence": 0,
    }

    def mock_collection(name):
        if name == "refresh_tokens":
            return refresh_tokens_collection
        return MockFirestoreCollection()

    user_doc.collection = mock_collection

    # Verify token exists
    assert jti in refresh_tokens_collection._docs

    # Revoke the token
    await revoke_refresh_token(username=username, jti=jti)

    # Verify token deleted
    assert jti not in refresh_tokens_collection._docs
