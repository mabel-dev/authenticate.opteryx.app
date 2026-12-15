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
pytest.importorskip("jwt")

import jwt  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from jwt.algorithms import RSAAlgorithm  # noqa: E402

from app import federated_credentials as fc  # noqa: E402
from app import keys  # noqa: E402

AUDIENCE = fc.DEFAULT_AUDIENCE
REPOSITORY = "mabel-dev/opteryx-core"
REPOSITORY_ID = "123456789"
OWNER_ID = "41762319"
WORKFLOW_REF = f"{REPOSITORY}/.github/workflows/scan.yaml@refs/heads/main"

# One 2048-bit keypair for the whole module - generating them is the slowest
# thing in the file by an order of magnitude.
GITHUB_PRIVATE_PEM, GITHUB_PUBLIC_PEM = keys.generate_keypair()
IMPOSTOR_PRIVATE_PEM, IMPOSTOR_PUBLIC_PEM = keys.generate_keypair()
GITHUB_KID = "github-key-1"


def jwks_for(public_pem: str, kid: str = GITHUB_KID) -> dict:
    """A JWKS document serving one RSA public key, as GitHub's endpoint would."""
    public_key = serialization.load_pem_public_key(public_pem.encode())
    entry = RSAAlgorithm.to_jwk(public_key, as_dict=True)
    entry["alg"] = "RS256"
    entry["kid"] = kid
    entry["use"] = "sig"
    return {"keys": [entry]}


GITHUB_JWKS = jwks_for(GITHUB_PUBLIC_PEM)


def verify_token_for_github(token, audiences=None):
    """Shorthand: every GitHub test verifies against the GitHub provider."""
    return fc.verify_token(token, fc.GITHUB, audiences)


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
        "repository_owner_id": OWNER_ID,
        "job_workflow_ref": job_workflow_ref,
        "workflow": "scan",
        "ref": "refs/heads/main",
    }
    payload.update(overrides)
    return jwt.encode(payload, private_pem, algorithm="RS256", headers={"kid": kid})


def hand_rolled_token(header: dict, payload: dict, signature: bytes = b"") -> str:
    """Assemble a JWT by hand.

    PyJWT refuses to *produce* the tokens the HMAC algorithm-confusion test
    needs - it will not take an RSA public key as an HMAC secret - and the
    `none` token is built the same way so both cases share one helper. An attacker is under no such restriction, so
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
    subject: str = REPOSITORY_ID,
    label: str = REPOSITORY,
    constraints=None,
    audience=None,
    expires_at=None,
    provider: str = fc.PROVIDER_GITHUB,
    **extra,
) -> FakeDoc:
    data = {
        "type": f"{provider}-oidc",
        "provider": provider,
        "federation_key": fc.federation_key(provider, subject),
        "subject": subject,
        "label": label,
        "constraints": constraints or {},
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
    monkeypatch.setattr(fc, "_get_accounts_firestore_client", lambda: db)
    return db


# Token verification -------------------------------------------------------


def test_verify_accepts_a_well_formed_github_token():
    claims = verify_token_for_github(github_token())

    assert claims["repository_id"] == REPOSITORY_ID
    assert claims["job_workflow_ref"] == WORKFLOW_REF


def test_verify_rejects_a_token_signed_by_someone_else():
    """A valid-looking token signed with a key GitHub does not publish."""
    token = github_token(private_pem=IMPOSTOR_PRIVATE_PEM)

    with pytest.raises(fc.FederatedCredentialError) as exc:
        verify_token_for_github(token)

    assert exc.value.reason == "invalid_signature"


def test_verify_rejects_an_expired_token():
    token = github_token(issued_ago_seconds=3600, lifetime_seconds=600)

    with pytest.raises(fc.FederatedCredentialError) as exc:
        verify_token_for_github(token)

    assert exc.value.reason == "expired_token"


def test_verify_rejects_a_token_minted_for_another_audience():
    """The GCP replay case: a token GitHub issued for a different relying party."""
    token = github_token(audience="https://iam.googleapis.com/projects/1/locations/global")

    with pytest.raises(fc.FederatedCredentialError) as exc:
        verify_token_for_github(token)

    assert exc.value.reason == "audience_mismatch"


def test_verify_accepts_an_audience_list_containing_ours():
    claims = verify_token_for_github(github_token(audience=["https://elsewhere", AUDIENCE]))

    assert AUDIENCE in claims["aud"]


def test_verify_rejects_a_token_from_another_issuer():
    token = github_token(issuer="https://token.actions.githubusercontent.example")

    with pytest.raises(fc.FederatedCredentialError) as exc:
        verify_token_for_github(token)

    assert exc.value.reason == "invalid_signature"


def test_verify_subject_token_rejects_an_unknown_issuer():
    """Dispatch is by issuer; an unrecognised one never reaches a verifier."""
    token = github_token(issuer="https://token.actions.gitlab.example")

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


def test_verify_rejects_a_token_with_no_subject_claim():
    """Without the immutable id there is nothing safe to match on."""
    token = github_token(repository_id="")

    with pytest.raises(fc.FederatedCredentialError) as exc:
        verify_token_for_github(token)

    assert exc.value.reason == "missing_subject"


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

    claims = verify_token_for_github(github_token(audience="https://upload.opteryx.app"))

    assert claims["aud"] == "https://upload.opteryx.app"


# JWKS caching and rotation ------------------------------------------------


def test_jwks_is_fetched_once_and_cached(monkeypatch):
    fetches = []
    monkeypatch.setattr(fc, "_fetch_jwks", lambda url: fetches.append(url) or GITHUB_JWKS)

    verify_token_for_github(github_token())
    verify_token_for_github(github_token())

    assert len(fetches) == 1


def test_jwks_is_refetched_when_github_rotates_to_an_unseen_kid(monkeypatch):
    """A key minted after our last fetch must not lock every workflow out."""
    rotated_private, rotated_public = IMPOSTOR_PRIVATE_PEM, IMPOSTOR_PUBLIC_PEM
    served = [GITHUB_JWKS]
    monkeypatch.setattr(fc, "_fetch_jwks", lambda url: served[-1])
    monkeypatch.setattr(fc, "JWKS_REFRESH_MIN_INTERVAL_SECONDS", 0)

    verify_token_for_github(github_token())  # warms the cache with the old key

    served.append(jwks_for(rotated_public, kid="github-key-2"))
    claims = verify_token_for_github(github_token(private_pem=rotated_private, kid="github-key-2"))

    assert claims["repository_id"] == REPOSITORY_ID


def test_jwks_refetch_for_an_unknown_kid_is_rate_limited(monkeypatch):
    """Junk kids must not turn this service into a fetch amplifier."""
    fetches = []
    monkeypatch.setattr(fc, "_fetch_jwks", lambda url: fetches.append(url) or GITHUB_JWKS)

    verify_token_for_github(github_token())
    for _ in range(5):
        with pytest.raises(fc.FederatedCredentialError):
            verify_token_for_github(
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

    verify_token_for_github(github_token())
    claims = verify_token_for_github(github_token())

    assert len(calls) > 1
    assert claims["repository_id"] == REPOSITORY_ID


def test_first_fetch_failure_is_fatal(monkeypatch):
    def down(url):
        raise fc.FederatedCredentialError("jwks_unreachable")

    monkeypatch.setattr(fc, "_fetch_jwks", down)

    with pytest.raises(fc.FederatedCredentialError) as exc:
        verify_token_for_github(github_token())

    assert exc.value.reason == "jwks_unreachable"


# Binding registration -----------------------------------------------------


def test_register_stores_a_binding_with_no_secret(monkeypatch):
    written = {}

    class Ref:
        def set(self, data):
            written.update(data)

    monkeypatch.setattr(fc, "auth_token_ref", lambda db, client_id, cred_id: Ref())
    monkeypatch.setattr(fc, "_get_accounts_firestore_client", lambda: object())

    cred_id, metadata = fc.register_credential(
        "scan-uploader",
        fc.PROVIDER_GITHUB,
        REPOSITORY_ID,
        label=REPOSITORY,
        constraints={"job_workflow_ref": WORKFLOW_REF},
        permissions=[["security.*", "writer"]],
    )

    assert cred_id
    assert written["federation_key"] == f"github:{REPOSITORY_ID}"
    assert written["subject"] == REPOSITORY_ID
    assert written["permissions"] == [["security.*", "writer"]]
    assert written["expires_at"] is None  # nothing to rotate, so nothing to expire
    # There is no secret in a credential-less credential, and no PAT path can
    # ever match this record.
    assert "secret_hash" not in written


def test_register_rejects_a_repository_name_in_place_of_an_id(monkeypatch):
    monkeypatch.setattr(fc, "_get_accounts_firestore_client", lambda: object())

    with pytest.raises(ValueError, match="numeric GitHub repository id"):
        fc.register_credential("scan-uploader", fc.PROVIDER_GITHUB, REPOSITORY)


def test_register_caps_the_binding_lifetime(monkeypatch):
    monkeypatch.setattr(fc, "_get_accounts_firestore_client", lambda: object())

    with pytest.raises(ValueError, match="cannot exceed"):
        fc.register_credential(
            "scan-uploader", fc.PROVIDER_GITHUB, REPOSITORY_ID, expires_in_days=400
        )


# Binding resolution -------------------------------------------------------


def test_find_resolves_a_registered_repository(monkeypatch):
    db = use_bindings(monkeypatch, binding())

    resolved = fc.find_credential(verify_token_for_github(github_token()))

    assert resolved is not None
    client_id, cred_id, _ = resolved
    assert (client_id, cred_id) == ("scan-uploader", "cred-1")
    # Matched on the immutable ids, never the names: the repository's, and
    # the owner's (so an org binding on another client would be seen).
    assert db.group.filters == [
        ("federation_key", "==", f"github:{REPOSITORY_ID}"),
        ("federation_key", "==", f"github-org:{OWNER_ID}"),
    ]
    assert set(db.collection_group_names) == {"auth_tokens"}


def test_find_returns_none_for_an_unregistered_repository(monkeypatch):
    use_bindings(monkeypatch, binding(subject="999999999"))

    assert fc.find_credential(verify_token_for_github(github_token())) is None


def test_find_ignores_a_binding_for_a_renamed_repositorys_old_name(monkeypatch):
    """Same name, different id: whoever claimed the freed name gets nothing."""
    use_bindings(monkeypatch, binding(subject="111111111"))

    claims = verify_token_for_github(github_token(repository_id="222222222"))

    assert fc.find_credential(claims) is None


def test_find_honours_a_workflow_pinned_binding(monkeypatch):
    use_bindings(monkeypatch, binding(constraints={"job_workflow_ref": WORKFLOW_REF}))

    resolved = fc.find_credential(verify_token_for_github(github_token()))

    assert resolved is not None


def test_find_rejects_another_workflow_in_a_pinned_repository(monkeypatch):
    """The repo is registered, but only for one workflow file on one ref."""
    use_bindings(monkeypatch, binding(constraints={"job_workflow_ref": WORKFLOW_REF}))

    claims = verify_token_for_github(
        github_token(
            job_workflow_ref=f"{REPOSITORY}/.github/workflows/attacker.yaml@refs/heads/feature"
        )
    )

    assert fc.find_credential(claims) is None


def test_find_prefers_the_workflow_pinned_binding(monkeypatch):
    """A repo-wide and a workflow-pinned binding on one client both match; the
    narrower one is the record its owner deliberately wrote, so it wins."""
    use_bindings(
        monkeypatch,
        binding(doc_id="wide"),
        binding(doc_id="pinned", constraints={"job_workflow_ref": WORKFLOW_REF}),
    )

    client_id, cred_id, _ = fc.find_credential(verify_token_for_github(github_token()))

    assert (client_id, cred_id) == ("scan-uploader", "pinned")


# Bindings on more than one client -------------------------------------------
#
# Repository and org ids are public, so anyone can register a binding for a
# workload they do not own. Such a binding must never take that workload's
# token: when bindings on two clients match and the caller has not named one,
# the exchange is refused instead of picking the narrower or more specific.


def test_bindings_on_two_clients_are_refused(monkeypatch):
    use_bindings(
        monkeypatch,
        binding(doc_id="owner", client_id="owner-client"),
        binding(
            doc_id="squatter",
            client_id="squatter-client",
            constraints={"job_workflow_ref": WORKFLOW_REF},
        ),
    )

    with pytest.raises(fc.FederatedCredentialError) as excinfo:
        fc.find_credential(verify_token_for_github(github_token()))

    assert excinfo.value.reason == "ambiguous_binding"


def test_naming_the_client_picks_its_binding(monkeypatch):
    use_bindings(
        monkeypatch,
        binding(doc_id="owner", client_id="owner-client"),
        binding(
            doc_id="squatter",
            client_id="squatter-client",
            constraints={"job_workflow_ref": WORKFLOW_REF},
        ),
    )
    claims = verify_token_for_github(github_token())

    assert fc.find_credential(claims, client_id="owner-client")[:2] == ("owner-client", "owner")
    # Client ids are matched without regard to case, as at sign-in.
    assert fc.find_credential(claims, client_id="Owner-Client")[0] == "owner-client"


def test_naming_a_client_with_no_matching_binding_finds_nothing(monkeypatch):
    use_bindings(monkeypatch, binding(client_id="owner-client"))

    claims = verify_token_for_github(github_token())

    assert fc.find_credential(claims, client_id="someone-else") is None


def test_a_squatted_org_binding_cannot_take_a_repositorys_token(monkeypatch):
    """A stranger binds the owner's org to their own client; the owner's
    repository binding no longer silently wins or loses: the caller must say."""
    use_bindings(monkeypatch, binding(client_id="owner-client"), org_binding(client_id="squatter"))
    claims = verify_token_for_github(github_token())

    with pytest.raises(fc.FederatedCredentialError):
        fc.find_credential(claims)
    assert fc.find_credential(claims, client_id="owner-client")[0] == "owner-client"


def test_find_rejects_an_expired_binding(monkeypatch):
    yesterday = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
    use_bindings(monkeypatch, binding(expires_at=yesterday))

    assert fc.find_credential(verify_token_for_github(github_token())) is None


def test_find_rejects_a_binding_pinned_to_another_audience(monkeypatch):
    use_bindings(monkeypatch, binding(audience="https://upload.opteryx.app"))

    assert fc.find_credential(verify_token_for_github(github_token())) is None


def test_find_stamps_last_used(monkeypatch):
    doc = binding()
    use_bindings(monkeypatch, doc)

    fc.find_credential(verify_token_for_github(github_token()))

    assert isinstance(doc.updates.get("last_used_at"), datetime.datetime)


def test_a_pat_cannot_be_presented_as_a_binding(monkeypatch):
    """A PAT record shares the collection but has no federation_key, so the
    federated query cannot reach it."""
    pat = FakeDoc("pat-1", "scan-uploader", {"type": "ci", "secret_hash": "argon2..."})
    use_bindings(monkeypatch, pat)

    assert fc.find_credential(verify_token_for_github(github_token())) is None


# Org-wide GitHub bindings --------------------------------------------------
#
# One binding for every repository an organization owns. The questions: it
# matches on the owner's id and never its login, a repository binding still
# wins, and the pins that keep it to one branch hold.


def org_binding(**kwargs) -> FakeDoc:
    kwargs.setdefault("doc_id", "org-cred")
    kwargs.setdefault("client_id", "org-uploader")
    return binding(provider=fc.PROVIDER_GITHUB_ORG, subject=OWNER_ID, label="mabel-dev", **kwargs)


def test_org_binding_covers_any_repository_the_org_owns(monkeypatch):
    db = use_bindings(monkeypatch, org_binding())

    for repository_id in ("123456789", "555555555"):
        claims = verify_token_for_github(github_token(repository_id=repository_id))
        client_id, cred_id, _ = fc.find_credential(claims)
        assert (client_id, cred_id) == ("org-uploader", "org-cred")

    # Looked up by repository first, then by owner id, never by a name.
    assert ("federation_key", "==", f"github-org:{OWNER_ID}") in db.group.filters
    assert all("mabel-dev" not in str(value) for _, _, value in db.group.filters)


def test_org_binding_ignores_another_owner(monkeypatch):
    use_bindings(monkeypatch, org_binding())

    claims = verify_token_for_github(
        github_token(repository="someone/else", repository_owner_id="99999999")
    )

    assert fc.find_credential(claims) is None


def test_org_binding_ignores_a_renamed_orgs_old_login(monkeypatch):
    """Whoever takes the freed login has a new id, and gets nothing."""
    use_bindings(monkeypatch, org_binding())

    claims = verify_token_for_github(
        github_token(repository="mabel-dev/new", repository_owner_id="88888888")
    )

    assert fc.find_credential(claims) is None


def test_repository_binding_beats_the_org_binding(monkeypatch):
    """On one client: the repository binding is the narrower record."""
    use_bindings(monkeypatch, org_binding(client_id="scan-uploader"), binding())

    client_id, cred_id, _ = fc.find_credential(verify_token_for_github(github_token()))

    assert (client_id, cred_id) == ("scan-uploader", "cred-1")


def test_org_binding_is_used_when_the_repository_binding_does_not_match(monkeypatch):
    """A repository binding that refuses this run does not make the match
    ambiguous: only bindings that accept the token count."""
    use_bindings(
        monkeypatch,
        org_binding(),
        binding(constraints={"ref": "refs/heads/release"}),
    )

    client_id, _, _ = fc.find_credential(verify_token_for_github(github_token()))

    assert client_id == "org-uploader"


def test_org_binding_pinned_to_main_refuses_other_branches(monkeypatch):
    use_bindings(monkeypatch, org_binding(constraints={"ref": "refs/heads/main"}))

    assert fc.find_credential(verify_token_for_github(github_token())) is not None
    feature = verify_token_for_github(github_token(ref="refs/heads/feature"))
    assert fc.find_credential(feature) is None


def test_org_binding_without_the_owner_claim_matches_nothing(monkeypatch):
    use_bindings(monkeypatch, org_binding())

    claims = verify_token_for_github(github_token(repository_owner_id=""))

    assert fc.find_credential(claims) is None


def test_register_an_org_binding(monkeypatch):
    written = {}

    class Ref:
        def set(self, data):
            written.update(data)

    monkeypatch.setattr(fc, "auth_token_ref", lambda db, client_id, cred_id: Ref())
    monkeypatch.setattr(fc, "_get_accounts_firestore_client", lambda: object())

    fc.register_credential(
        "org-uploader",
        fc.PROVIDER_GITHUB_ORG,
        OWNER_ID,
        label="mabel-dev",
        constraints={"ref": "refs/heads/main"},
    )

    assert written["federation_key"] == f"github-org:{OWNER_ID}"
    assert written["type"] == "github-org-oidc"
    assert written["constraints"] == {"ref": "refs/heads/main"}


def test_register_rejects_an_org_login_in_place_of_its_id(monkeypatch):
    monkeypatch.setattr(fc, "_get_accounts_firestore_client", lambda: object())

    with pytest.raises(ValueError, match="numeric GitHub organization or user id"):
        fc.register_credential("org-uploader", fc.PROVIDER_GITHUB_ORG, "mabel-dev")


def test_github_tokens_verify_once_whichever_binding_they_use():
    assert [p.name for p in fc._BY_ISSUER[fc.GITHUB_ISSUER]] == [
        fc.PROVIDER_GITHUB,
        fc.PROVIDER_GITHUB_ORG,
    ]
    claims = fc.verify_subject_token(github_token())
    assert claims["repository_owner_id"] == OWNER_ID


# Google -------------------------------------------------------------------
#
# A GCP service account, as presented by anything that can reach the metadata
# server. The security question that is particular to this provider: a human's
# Google ID token carries the same issuer and the same shape of `sub`, so the
# tests below spend most of their attention on keeping people out.

SERVICE_ACCOUNT_ID = "114835721098765432109"
SERVICE_ACCOUNT_EMAIL = "scanner@my-project.iam.gserviceaccount.com"

GOOGLE_PRIVATE_PEM, GOOGLE_PUBLIC_PEM = keys.generate_keypair()
GOOGLE_KID = "google-key-1"
GOOGLE_JWKS = jwks_for(GOOGLE_PUBLIC_PEM, kid=GOOGLE_KID)


def google_token(
    *,
    private_pem: str = GOOGLE_PRIVATE_PEM,
    kid: str = GOOGLE_KID,
    issuer: str = "https://accounts.google.com",
    audience=AUDIENCE,
    subject: str = SERVICE_ACCOUNT_ID,
    email=SERVICE_ACCOUNT_EMAIL,
    issued_ago_seconds: int = 10,
    lifetime_seconds: int = 3600,
    **overrides,
) -> str:
    """Mint a token shaped like one GCP's metadata server issues."""
    now = datetime.datetime.now(datetime.timezone.utc)
    iat = int(now.timestamp()) - issued_ago_seconds
    payload = {
        "iss": issuer,
        "aud": audience,
        "azp": subject,
        "sub": subject,
        "iat": iat,
        "exp": iat + lifetime_seconds,
    }
    if email is not None:
        payload["email"] = email
        payload["email_verified"] = True
    payload.update(overrides)
    return jwt.encode(payload, private_pem, algorithm="RS256", headers={"kid": kid})


@pytest.fixture
def google_environment(monkeypatch):
    """Serve both providers' JWKS from memory, by URL."""
    fc._reset_jwks_cache()
    monkeypatch.setattr(fc, "get_config", lambda key, default=None: default)
    monkeypatch.setattr(
        fc,
        "_fetch_jwks",
        lambda url: GOOGLE_JWKS if "googleapis" in url else GITHUB_JWKS,
    )
    yield
    fc._reset_jwks_cache()


def verify_google(token, audiences=None):
    return fc.verify_token(token, fc.GOOGLE, audiences)


def test_google_verify_accepts_a_service_account_token(google_environment):
    claims = verify_google(google_token())

    assert claims["sub"] == SERVICE_ACCOUNT_ID
    assert claims["email"] == SERVICE_ACCOUNT_EMAIL


def test_google_verify_accepts_the_bare_issuer_spelling(google_environment):
    """Google publishes both, and tokens carry either."""
    assert verify_google(google_token(issuer="accounts.google.com"))["sub"] == SERVICE_ACCOUNT_ID


def test_google_verify_rejects_a_human(google_environment):
    """The one that matters. A person's Google ID token has the same issuer
    and the same shape of `sub`; without this the only thing between "sign in
    with Google" and "be a service account" is one audience config entry."""
    token = google_token(email="justin@example.com")

    with pytest.raises(fc.FederatedCredentialError) as exc:
        verify_google(token)

    assert exc.value.reason == "not_a_service_account"


def test_google_verify_rejects_a_token_with_no_email(google_environment):
    """Cannot be shown to be a service account, so it is not treated as one."""
    with pytest.raises(fc.FederatedCredentialError) as exc:
        verify_google(google_token(email=None))

    assert exc.value.reason == "not_a_service_account"


def test_google_verify_rejects_another_audience(google_environment):
    with pytest.raises(fc.FederatedCredentialError) as exc:
        verify_google(google_token(audience="https://storage.googleapis.com"))

    assert exc.value.reason == "audience_mismatch"


def test_google_verify_rejects_a_forged_signature(google_environment):
    with pytest.raises(fc.FederatedCredentialError) as exc:
        verify_google(google_token(private_pem=IMPOSTOR_PRIVATE_PEM))

    assert exc.value.reason == "invalid_signature"


def test_google_verify_rejects_an_expired_token(google_environment):
    with pytest.raises(fc.FederatedCredentialError) as exc:
        verify_google(google_token(issued_ago_seconds=7200, lifetime_seconds=3600))

    assert exc.value.reason == "expired_token"


def test_google_is_dispatched_by_issuer(google_environment):
    """No provider argument: `verify_subject_token` reads `iss`."""
    assert fc.verify_subject_token(google_token())["sub"] == SERVICE_ACCOUNT_ID


def test_each_provider_gets_its_own_jwks(google_environment):
    """Two issuers, two key sets, one cache - keyed by URL, so GitHub's keys
    can never be used to verify a Google token."""
    assert fc.verify_subject_token(google_token())["sub"] == SERVICE_ACCOUNT_ID
    assert fc.verify_subject_token(github_token())["repository_id"] == REPOSITORY_ID

    # A Google token signed with GitHub's key does not verify.
    with pytest.raises(fc.FederatedCredentialError):
        fc.verify_subject_token(google_token(private_pem=GITHUB_PRIVATE_PEM, kid=GITHUB_KID))


def google_binding(**kwargs):
    kwargs.setdefault("provider", fc.PROVIDER_GOOGLE)
    kwargs.setdefault("subject", SERVICE_ACCOUNT_ID)
    kwargs.setdefault("label", SERVICE_ACCOUNT_EMAIL)
    return binding(**kwargs)


def test_google_find_resolves_a_registered_service_account(google_environment, monkeypatch):
    db = use_bindings(monkeypatch, google_binding(client_id="loader"))

    resolved = fc.find_credential(fc.verify_subject_token(google_token()))

    assert resolved is not None
    assert resolved[0] == "loader"
    assert db.group.filters == [("federation_key", "==", f"google:{SERVICE_ACCOUNT_ID}")]


def test_google_matches_the_unique_id_not_the_email(google_environment, monkeypatch):
    """Delete a service account and recreate it with the same name and the
    email comes back; the unique id does not."""
    use_bindings(monkeypatch, google_binding(subject="999999999999999999999"))

    claims = fc.verify_subject_token(google_token(subject=SERVICE_ACCOUNT_ID))

    assert fc.find_credential(claims) is None


def test_a_google_subject_cannot_match_a_github_binding(google_environment, monkeypatch):
    """Both providers mint numeric ids, so the key is namespaced by provider -
    otherwise a repository id and a service account id that happened to share
    digits would be the same binding."""
    shared = "123456789"
    use_bindings(monkeypatch, binding(subject=shared, provider=fc.PROVIDER_GITHUB))

    claims = fc.verify_subject_token(google_token(subject=shared))

    assert fc.find_credential(claims) is None


def test_google_binding_can_pin_the_email(google_environment, monkeypatch):
    use_bindings(
        monkeypatch, google_binding(constraints={"email": "someone-else@x.iam.gserviceaccount.com"})
    )

    assert fc.find_credential(fc.verify_subject_token(google_token())) is None


def test_registering_pins_a_provider_does_not_issue(monkeypatch):
    """A pin on a claim that never arrives looks exactly like a binding that
    silently does not work, so it is refused at registration."""
    monkeypatch.setattr(fc, "_get_accounts_firestore_client", lambda: object())

    with pytest.raises(ValueError, match="cannot pin"):
        fc.register_credential(
            "loader",
            fc.PROVIDER_GOOGLE,
            SERVICE_ACCOUNT_ID,
            constraints={"job_workflow_ref": "nope"},
        )


def test_registering_rejects_an_unknown_provider(monkeypatch):
    monkeypatch.setattr(fc, "_get_accounts_firestore_client", lambda: object())

    with pytest.raises(ValueError, match="unknown provider"):
        fc.register_credential("loader", "gitlab", "123")


def test_registering_rejects_an_email_in_place_of_an_id(monkeypatch):
    monkeypatch.setattr(fc, "_get_accounts_firestore_client", lambda: object())

    with pytest.raises(ValueError, match="numeric unique id"):
        fc.register_credential("loader", fc.PROVIDER_GOOGLE, SERVICE_ACCOUNT_EMAIL)
