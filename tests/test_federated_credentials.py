"""
Tests for federated (credential-less) credentials: GitHub Actions OIDC token
verification and resolution to a registered binding.

The negative cases are the point of the file. A verifier that accepts a
correctly-signed token for the wrong repository, or an expired one, or one
minted for a different relying party, is worse than no federation at all - it
turns any GitHub workflow anywhere into an Opteryx client.
"""

import base64
import datetime
import hashlib
import hmac
import json
from types import SimpleNamespace

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("jose")

from jose import jwk  # noqa: E402
from jose import jwt  # noqa: E402

from app import federated_credentials as fc  # noqa: E402
from app import keys  # noqa: E402

AUDIENCE = fc.DEFAULT_AUDIENCE
REPOSITORY = "mabel-dev/opteryx-core"
REPOSITORY_ID = "123456789"
WORKFLOW_REF = f"{REPOSITORY}/.github/workflows/scan.yaml@refs/heads/main"

# One 2048-bit keypair for the whole module - generating them is the slowest
# thing in the file by an order of magnitude.
GITHUB_PRIVATE_PEM, GITHUB_PUBLIC_PEM = keys.generate_keypair()
IMPOSTOR_PRIVATE_PEM, IMPOSTOR_PUBLIC_PEM = keys.generate_keypair()
GITHUB_KID = "github-key-1"


def jwks_for(public_pem: str, kid: str = GITHUB_KID) -> dict:
    """A JWKS document serving one RSA public key, as GitHub's endpoint would."""
    entry = jwk.construct(public_pem, algorithm="RS256").to_dict()
    entry = {k: (v.decode() if isinstance(v, bytes) else v) for k, v in entry.items()}
    entry["kid"] = kid
    entry["use"] = "sig"
    return {"keys": [entry]}


GITHUB_JWKS = jwks_for(GITHUB_PUBLIC_PEM)


def github_token(
    *,
    private_pem: str = GITHUB_PRIVATE_PEM,
    kid: str = GITHUB_KID,
    issuer: str = fc.GITHUB_ISSUER,
    audience=AUDIENCE,
    repository: str = REPOSITORY,
    repository_id: str = REPOSITORY_ID,
    job_workflow_ref: str = WORKFLOW_REF,
    issued_ago_seconds: int = 10,
    lifetime_seconds: int = 600,
    **overrides,
) -> str:
    """Mint a token shaped like one GitHub Actions issues."""
    now = datetime.datetime.now(datetime.timezone.utc)
    iat = int(now.timestamp()) - issued_ago_seconds
    payload = {
        "iss": issuer,
        "aud": audience,
        "sub": f"repo:{repository}:ref:refs/heads/main",
        "iat": iat,
        "nbf": iat,
        "exp": iat + lifetime_seconds,
        "repository": repository,
        "repository_id": repository_id,
        "repository_owner": repository.split("/")[0],
        "job_workflow_ref": job_workflow_ref,
        "workflow": "scan",
        "ref": "refs/heads/main",
    }
    payload.update(overrides)
    return jwt.encode(payload, private_pem, algorithm="RS256", headers={"kid": kid})


def hand_rolled_token(header: dict, payload: dict, signature: bytes = b"") -> str:
    """Assemble a JWT by hand.

    python-jose refuses to *produce* the tokens the two algorithm-confusion
    tests need - it will not sign with `none`, and it will not take an RSA
    public key as an HMAC secret. An attacker is under no such restriction, so
    the tokens are built here directly.
    """

    def segment(value) -> str:
        raw = value if isinstance(value, bytes) else json.dumps(value).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    return f"{segment(header)}.{segment(payload)}.{segment(signature)}"


@pytest.fixture(autouse=True)
def federation_environment(monkeypatch):
    """Serve GitHub's JWKS from memory and take config back to its defaults."""
    fc._reset_jwks_cache()
    monkeypatch.setattr(fc, "get_config", lambda key, default=None: default)
    monkeypatch.setattr(fc, "_fetch_jwks", lambda url: GITHUB_JWKS)
    yield
    fc._reset_jwks_cache()


# Firestore doubles --------------------------------------------------------


class FakeDoc:
    """A binding document, with the parent chain find_credential walks."""

    def __init__(self, doc_id: str, client_id: str, data: dict):
        self.id = doc_id
        self._data = data
        self.updates: dict = {}
        self.reference = SimpleNamespace(
            parent=SimpleNamespace(parent=SimpleNamespace(id=client_id)),
            update=self.updates.update,
        )

    def to_dict(self):
        return self._data


class FakeQuery:
    def __init__(self, docs):
        self._docs = docs

    def stream(self):
        return iter(self._docs)


class FakeCollectionGroup:
    """Records the filter it was queried with, and answers from a fixed set."""

    def __init__(self, docs):
        self._docs = docs
        self.filters = []

    def where(self, filter=None):  # noqa: A002 - matches the Firestore signature
        self.filters.append((filter.field_path, filter.op_string, filter.value))
        matched = [
            doc for doc in self._docs if doc.to_dict().get(filter.field_path) == filter.value
        ]
        return FakeQuery(matched)


class FakeFirestore:
    def __init__(self, docs):
        self.group = FakeCollectionGroup(docs)
        self.collection_group_names = []

    def collection_group(self, name):
        self.collection_group_names.append(name)
        return self.group


def binding(
    *,
    client_id: str = "scan-uploader",
    doc_id: str = "cred-1",
    repository_id: str = REPOSITORY_ID,
    job_workflow_ref=None,
    audience=None,
    expires_at=None,
    provider: str = fc.PROVIDER_GITHUB,
    **extra,
) -> FakeDoc:
    data = {
        "type": fc.CREDENTIAL_TYPE,
        "provider": provider,
        "federation_key": fc.federation_key(provider, repository_id),
        "repository_id": repository_id,
        "repository": REPOSITORY,
        "job_workflow_ref": job_workflow_ref,
        "audience": audience,
        "expires_at": expires_at,
        "scopes": [],
        "permissions": [],
        "last_used_at": None,
    }
    data.update(extra)
    return FakeDoc(doc_id, client_id, data)


def use_bindings(monkeypatch, *docs) -> FakeFirestore:
    db = FakeFirestore(list(docs))
    monkeypatch.setattr(fc, "_get_firestore_client", lambda: db)
    return db


# Token verification -------------------------------------------------------


def test_verify_accepts_a_well_formed_github_token():
    claims = fc.verify_github_token(github_token())

    assert claims["repository_id"] == REPOSITORY_ID
    assert claims["job_workflow_ref"] == WORKFLOW_REF


def test_verify_rejects_a_token_signed_by_someone_else():
    """A valid-looking token signed with a key GitHub does not publish."""
    token = github_token(private_pem=IMPOSTOR_PRIVATE_PEM)

    with pytest.raises(fc.FederatedCredentialError) as exc:
        fc.verify_github_token(token)

    assert exc.value.reason == "invalid_signature"


def test_verify_rejects_an_expired_token():
    token = github_token(issued_ago_seconds=3600, lifetime_seconds=600)

    with pytest.raises(fc.FederatedCredentialError) as exc:
        fc.verify_github_token(token)

    assert exc.value.reason == "expired_token"


def test_verify_rejects_a_token_minted_for_another_audience():
    """The GCP replay case: a token GitHub issued for a different relying party."""
    token = github_token(audience="https://iam.googleapis.com/projects/1/locations/global")

    with pytest.raises(fc.FederatedCredentialError) as exc:
        fc.verify_github_token(token)

    assert exc.value.reason == "audience_mismatch"


def test_verify_accepts_an_audience_list_containing_ours():
    claims = fc.verify_github_token(github_token(audience=["https://elsewhere", AUDIENCE]))

    assert AUDIENCE in claims["aud"]


def test_verify_rejects_a_token_from_another_issuer():
    token = github_token(issuer="https://token.actions.githubusercontent.example")

    with pytest.raises(fc.FederatedCredentialError) as exc:
        fc.verify_github_token(token)

    assert exc.value.reason == "invalid_signature"


def test_verify_subject_token_rejects_an_unknown_issuer():
    """Dispatch is by issuer; an unrecognised one never reaches a verifier."""
    token = github_token(issuer="https://accounts.google.com")

    with pytest.raises(fc.FederatedCredentialError) as exc:
        fc.verify_subject_token(token)

    assert exc.value.reason == "unknown_issuer"


def test_verify_rejects_an_unsigned_token():
    """alg=none, the classic. The verifier pins RS256 rather than reading the
    header, so a caller cannot talk it out of checking the signature."""
    token = hand_rolled_token(
        {"alg": "none", "typ": "JWT"},
        {"iss": fc.GITHUB_ISSUER, "aud": AUDIENCE, "repository_id": REPOSITORY_ID},
    )

    with pytest.raises(fc.FederatedCredentialError):
        fc.verify_subject_token(token)


def test_verify_rejects_a_token_hmac_signed_with_the_public_key():
    """The other half of the algorithm-confusion pair: GitHub's signing key is
    public, so an HS256 token keyed on it must not verify."""
    now = int(datetime.datetime.now(datetime.timezone.utc).timestamp())
    header = {"alg": "HS256", "typ": "JWT", "kid": GITHUB_KID}
    payload = {
        "iss": fc.GITHUB_ISSUER,
        "aud": AUDIENCE,
        "sub": "repo:attacker/repo:ref:refs/heads/main",
        "iat": now,
        "exp": now + 600,
        "repository_id": REPOSITORY_ID,
    }
    unsigned = hand_rolled_token(header, payload).rsplit(".", 1)[0]
    signature = hmac.new(GITHUB_PUBLIC_PEM.encode(), unsigned.encode(), hashlib.sha256).digest()

    with pytest.raises(fc.FederatedCredentialError):
        fc.verify_subject_token(hand_rolled_token(header, payload, signature))


def test_verify_rejects_a_token_with_no_repository_id():
    """Without the immutable id there is nothing safe to match on."""
    token = github_token(repository_id="")

    with pytest.raises(fc.FederatedCredentialError) as exc:
        fc.verify_github_token(token)

    assert exc.value.reason == "missing_repository_id"


def test_verify_rejects_garbage():
    with pytest.raises(fc.FederatedCredentialError) as exc:
        fc.verify_subject_token("not-a-jwt")

    assert exc.value.reason == "malformed_token"


def test_verify_honours_a_configured_audience(monkeypatch):
    monkeypatch.setattr(
        fc,
        "get_config",
        lambda key, default=None: (
            "https://upload.opteryx.app,https://authenticate.opteryx.app"
            if key == "GITHUB_OIDC_AUDIENCE"
            else default
        ),
    )

    claims = fc.verify_github_token(github_token(audience="https://upload.opteryx.app"))

    assert claims["aud"] == "https://upload.opteryx.app"


# JWKS caching and rotation ------------------------------------------------


def test_jwks_is_fetched_once_and_cached(monkeypatch):
    fetches = []
    monkeypatch.setattr(fc, "_fetch_jwks", lambda url: fetches.append(url) or GITHUB_JWKS)

    fc.verify_github_token(github_token())
    fc.verify_github_token(github_token())

    assert len(fetches) == 1


def test_jwks_is_refetched_when_github_rotates_to_an_unseen_kid(monkeypatch):
    """A key minted after our last fetch must not lock every workflow out."""
    rotated_private, rotated_public = IMPOSTOR_PRIVATE_PEM, IMPOSTOR_PUBLIC_PEM
    served = [GITHUB_JWKS]
    monkeypatch.setattr(fc, "_fetch_jwks", lambda url: served[-1])
    monkeypatch.setattr(fc, "JWKS_REFRESH_MIN_INTERVAL_SECONDS", 0)

    fc.verify_github_token(github_token())  # warms the cache with the old key

    served.append(jwks_for(rotated_public, kid="github-key-2"))
    claims = fc.verify_github_token(github_token(private_pem=rotated_private, kid="github-key-2"))

    assert claims["repository_id"] == REPOSITORY_ID


def test_jwks_refetch_for_an_unknown_kid_is_rate_limited(monkeypatch):
    """Junk kids must not turn this service into a fetch amplifier."""
    fetches = []
    monkeypatch.setattr(fc, "_fetch_jwks", lambda url: fetches.append(url) or GITHUB_JWKS)

    fc.verify_github_token(github_token())
    for _ in range(5):
        with pytest.raises(fc.FederatedCredentialError):
            fc.verify_github_token(
                github_token(kid="no-such-key", private_pem=IMPOSTOR_PRIVATE_PEM)
            )

    assert len(fetches) == 1


def test_stale_keys_are_served_when_the_jwks_endpoint_is_down(monkeypatch):
    """A blip at GitHub must not stop CI authenticating; stale keys can only
    fail to verify a signature, never accept a forged one."""
    calls = []

    def flaky(url):
        calls.append(url)
        if len(calls) == 1:
            return GITHUB_JWKS
        raise fc.FederatedCredentialError("jwks_unreachable")

    monkeypatch.setattr(fc, "_fetch_jwks", flaky)
    monkeypatch.setattr(fc, "JWKS_CACHE_TTL_SECONDS", 0)

    fc.verify_github_token(github_token())
    claims = fc.verify_github_token(github_token())

    assert len(calls) > 1
    assert claims["repository_id"] == REPOSITORY_ID


def test_first_fetch_failure_is_fatal(monkeypatch):
    def down(url):
        raise fc.FederatedCredentialError("jwks_unreachable")

    monkeypatch.setattr(fc, "_fetch_jwks", down)

    with pytest.raises(fc.FederatedCredentialError) as exc:
        fc.verify_github_token(github_token())

    assert exc.value.reason == "jwks_unreachable"


# Binding registration -----------------------------------------------------


@pytest.mark.asyncio
async def test_register_stores_a_binding_with_no_secret(monkeypatch):
    written = {}

    class Ref:
        def set(self, data):
            written.update(data)

    monkeypatch.setattr(fc, "auth_token_ref", lambda db, client_id, cred_id: Ref())
    monkeypatch.setattr(fc, "_get_firestore_client", lambda: object())

    cred_id, metadata = await fc.register_github_credential(
        "scan-uploader",
        REPOSITORY_ID,
        repository=REPOSITORY,
        job_workflow_ref=WORKFLOW_REF,
        permissions=[["security.*", "writer"]],
    )

    assert cred_id
    assert written["federation_key"] == f"github:repository_id:{REPOSITORY_ID}"
    assert written["repository_id"] == REPOSITORY_ID
    assert written["permissions"] == [["security.*", "writer"]]
    assert written["expires_at"] is None  # nothing to rotate, so nothing to expire
    # There is no secret in a credential-less credential, and no PAT path can
    # ever match this record.
    assert "secret_hash" not in written


@pytest.mark.asyncio
async def test_register_rejects_a_repository_name_in_place_of_an_id(monkeypatch):
    monkeypatch.setattr(fc, "_get_firestore_client", lambda: object())

    with pytest.raises(ValueError, match="numeric GitHub repository id"):
        await fc.register_github_credential("scan-uploader", REPOSITORY)


@pytest.mark.asyncio
async def test_register_caps_the_binding_lifetime(monkeypatch):
    monkeypatch.setattr(fc, "_get_firestore_client", lambda: object())

    with pytest.raises(ValueError, match="cannot exceed"):
        await fc.register_github_credential("scan-uploader", REPOSITORY_ID, expires_in_days=400)


# Binding resolution -------------------------------------------------------


@pytest.mark.asyncio
async def test_find_resolves_a_registered_repository(monkeypatch):
    db = use_bindings(monkeypatch, binding())

    resolved = await fc.find_credential(fc.verify_github_token(github_token()))

    assert resolved is not None
    client_id, cred_id, _ = resolved
    assert (client_id, cred_id) == ("scan-uploader", "cred-1")
    # Matched on the immutable id, never the name.
    assert db.group.filters == [("federation_key", "==", f"github:repository_id:{REPOSITORY_ID}")]
    assert db.collection_group_names == ["auth_tokens"]


@pytest.mark.asyncio
async def test_find_returns_none_for_an_unregistered_repository(monkeypatch):
    use_bindings(monkeypatch, binding(repository_id="999999999"))

    assert await fc.find_credential(fc.verify_github_token(github_token())) is None


@pytest.mark.asyncio
async def test_find_ignores_a_binding_for_a_renamed_repositorys_old_name(monkeypatch):
    """Same name, different id: whoever claimed the freed name gets nothing."""
    use_bindings(monkeypatch, binding(repository_id="111111111"))

    claims = fc.verify_github_token(github_token(repository_id="222222222"))

    assert await fc.find_credential(claims) is None


@pytest.mark.asyncio
async def test_find_honours_a_workflow_pinned_binding(monkeypatch):
    use_bindings(monkeypatch, binding(job_workflow_ref=WORKFLOW_REF))

    resolved = await fc.find_credential(fc.verify_github_token(github_token()))

    assert resolved is not None


@pytest.mark.asyncio
async def test_find_rejects_another_workflow_in_a_pinned_repository(monkeypatch):
    """The repo is registered, but only for one workflow file on one ref."""
    use_bindings(monkeypatch, binding(job_workflow_ref=WORKFLOW_REF))

    claims = fc.verify_github_token(
        github_token(
            job_workflow_ref=f"{REPOSITORY}/.github/workflows/attacker.yaml@refs/heads/feature"
        )
    )

    assert await fc.find_credential(claims) is None


@pytest.mark.asyncio
async def test_find_prefers_the_workflow_pinned_binding(monkeypatch):
    """A repo-wide and a workflow-pinned binding both match; the narrower one
    is the record an operator deliberately wrote, so its grants win."""
    use_bindings(
        monkeypatch,
        binding(doc_id="wide", client_id="wide-client"),
        binding(doc_id="pinned", client_id="pinned-client", job_workflow_ref=WORKFLOW_REF),
    )

    client_id, cred_id, _ = await fc.find_credential(fc.verify_github_token(github_token()))

    assert (client_id, cred_id) == ("pinned-client", "pinned")


@pytest.mark.asyncio
async def test_find_rejects_an_expired_binding(monkeypatch):
    yesterday = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
    use_bindings(monkeypatch, binding(expires_at=yesterday))

    assert await fc.find_credential(fc.verify_github_token(github_token())) is None


@pytest.mark.asyncio
async def test_find_rejects_a_binding_pinned_to_another_audience(monkeypatch):
    use_bindings(monkeypatch, binding(audience="https://upload.opteryx.app"))

    assert await fc.find_credential(fc.verify_github_token(github_token())) is None


@pytest.mark.asyncio
async def test_find_stamps_last_used(monkeypatch):
    doc = binding()
    use_bindings(monkeypatch, doc)

    await fc.find_credential(fc.verify_github_token(github_token()))

    assert isinstance(doc.updates.get("last_used_at"), datetime.datetime)


@pytest.mark.asyncio
async def test_a_pat_cannot_be_presented_as_a_binding(monkeypatch):
    """A PAT record shares the collection but has no federation_key, so the
    federated query cannot reach it."""
    pat = FakeDoc("pat-1", "scan-uploader", {"type": "ci", "secret_hash": "argon2..."})
    use_bindings(monkeypatch, pat)

    assert await fc.find_credential(fc.verify_github_token(github_token())) is None
