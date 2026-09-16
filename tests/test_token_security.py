"""Hermetic cover for the properties that make a token trustworthy.

The live suite in `validate_auth.py` proves signature-forgery rejection against
the deployed service end to end. These tests prove the same properties against
the code, with no network and no GCP, so a regression is caught on the pull
request rather than after a deploy.

The security-relevant assertions here are deliberately about *rejection*: a
token that should not be honoured, and the exact status and reason the service
gives back. A silent failure in any of these is an authentication bypass, not
an outage, which is why they are pinned individually rather than folded into
one happy-path test.
"""

from __future__ import annotations

import datetime

import pytest
from app.core import get_authenticated_subject
from conftest import patch_core_symbol
from fastapi import HTTPException
from jose import jwt


def _claims(**overrides) -> dict:
    now = datetime.datetime.now(datetime.timezone.utc)
    claims = {
        "sub": "client1",
        "iss": "https://authenticate.opteryx.app",
        "aud": "opteryx",
        "iat": int(now.timestamp()),
        "exp": int((now + datetime.timedelta(minutes=5)).timestamp()),
    }
    claims.update(overrides)
    return claims


def _b64(raw: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _forge(header: dict, claims: dict, signature: bytes = b"") -> str:
    """Hand-assemble a JWT.

    `jose.jwt.encode` refuses to build an `alg: none` token, and refuses to use
    an RSA public key as an HMAC secret. That refusal is a property of our
    signing library, not of the verifier under test -- and an attacker is not
    using our library. These tokens are therefore assembled byte by byte, the
    way a forger would.
    """
    import json

    signing_input = f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(claims).encode())}"
    return f"{signing_input}.{_b64(signature)}"


def _bearer(token: str) -> str:
    return f"Bearer {token}"


# --------------------------------------------------------------------------
# Signature and algorithm
# --------------------------------------------------------------------------


def test_a_well_formed_token_is_accepted(signing_keypair, signing_kid):
    """The baseline: without this passing, every rejection below is vacuous."""
    priv, _ = signing_keypair
    token = jwt.encode(_claims(), priv, algorithm="RS256", headers={"kid": signing_kid})

    assert get_authenticated_subject(_bearer(token)) == "client1"


def test_alg_none_is_rejected(signing_kid):
    """An unsigned token must never be honoured.

    `alg: none` is the oldest JWT attack there is: strip the signature, set the
    algorithm to "none", and a naive verifier accepts arbitrary claims.

    Two things independently stop it today: `jwt.decode` is pinned to
    `algorithms=["RS256"]`, and python-jose will not derive a "none" algorithm
    from RSA key material even if the pin is widened. This test asserts the
    outcome rather than either mechanism, so it keeps its meaning if the
    signing library is swapped or the pin is refactored -- which is the point,
    since only one of those two defences lives in this repo.
    """
    token = _forge({"alg": "none", "typ": "JWT", "kid": signing_kid}, _claims())

    with pytest.raises(HTTPException) as exc_info:
        get_authenticated_subject(_bearer(token))
    assert exc_info.value.status_code == 401
    assert exc_info.value.headers["X-Auth-Reason"] == "invalid_token"


def test_hmac_signed_with_the_public_key_is_rejected(signing_keypair, signing_kid):
    """Algorithm confusion: HS256 signed with our own RSA public key.

    The public key is published at /jwks, so anyone can fetch it. A verifier
    that trusts the token's own `alg` header would use that public key as an
    HMAC secret and accept the forgery.

    As with `alg: none`, two mechanisms stop it: the `algorithms=["RS256"]`
    pin, and python-jose refusing to use asymmetric key material as an HMAC
    secret. The assertion is on the outcome, which is what must hold however
    the verification is implemented.
    """
    import hashlib
    import hmac
    import json

    _, pub = signing_keypair
    header = {"alg": "HS256", "typ": "JWT", "kid": signing_kid}
    claims = _claims()
    signing_input = (
        f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(claims).encode())}"
    ).encode()
    signature = hmac.new(pub.encode(), signing_input, hashlib.sha256).digest()
    token = f"{signing_input.decode()}.{_b64(signature)}"

    with pytest.raises(HTTPException) as exc_info:
        get_authenticated_subject(_bearer(token))
    assert exc_info.value.status_code == 401


def test_a_token_signed_by_another_key_is_rejected(signing_kid):
    """A well-formed RS256 token from a key we do not publish."""
    from app import keys

    impostor_priv, _ = keys.generate_keypair()
    token = jwt.encode(
        _claims(), impostor_priv, algorithm="RS256", headers={"kid": signing_kid}
    )

    with pytest.raises(HTTPException) as exc_info:
        get_authenticated_subject(_bearer(token))
    assert exc_info.value.status_code == 401


def test_a_tampered_payload_is_rejected(signing_keypair, signing_kid):
    """Swapping the claims segment of an otherwise valid token."""
    priv, _ = signing_keypair
    import base64
    import json

    token = jwt.encode(_claims(), priv, algorithm="RS256", headers={"kid": signing_kid})
    header_b64, _payload_b64, signature_b64 = token.split(".")

    forged = json.dumps(_claims(sub="admin")).encode()
    forged_b64 = base64.urlsafe_b64encode(forged).rstrip(b"=").decode()

    with pytest.raises(HTTPException) as exc_info:
        get_authenticated_subject(_bearer(f"{header_b64}.{forged_b64}.{signature_b64}"))
    assert exc_info.value.status_code == 401


# --------------------------------------------------------------------------
# Expiry and audience
# --------------------------------------------------------------------------


def test_an_expired_token_is_rejected_and_says_so(signing_keypair, signing_kid):
    """Expiry is enforced, and reported distinctly.

    `X-Auth-Reason: token_expired` is what lets a client tell "refresh me" from
    "your credentials are wrong"; the body stays the same opaque message for
    both.
    """
    priv, _ = signing_keypair
    now = datetime.datetime.now(datetime.timezone.utc)
    token = jwt.encode(
        _claims(
            iat=int((now - datetime.timedelta(hours=2)).timestamp()),
            exp=int((now - datetime.timedelta(hours=1)).timestamp()),
        ),
        priv,
        algorithm="RS256",
        headers={"kid": signing_kid},
    )

    with pytest.raises(HTTPException) as exc_info:
        get_authenticated_subject(_bearer(token))
    assert exc_info.value.status_code == 401
    assert exc_info.value.detail == "authentication failed"
    assert exc_info.value.headers["X-Auth-Reason"] == "token_expired"


def test_a_token_for_another_audience_is_rejected(signing_keypair, signing_kid):
    """A token minted for a different service must not open this one."""
    priv, _ = signing_keypair
    token = jwt.encode(
        _claims(aud="some-other-service"),
        priv,
        algorithm="RS256",
        headers={"kid": signing_kid},
    )

    with pytest.raises(HTTPException) as exc_info:
        get_authenticated_subject(_bearer(token))
    assert exc_info.value.status_code == 401


# --------------------------------------------------------------------------
# Header handling
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "authorization",
    [
        None,
        "",
        "token-without-a-scheme",
        "Basic dXNlcjpwYXNz",
        "Bearer ",
        "Bearer not-a-jwt",
    ],
)
def test_malformed_authorization_headers_are_rejected(authorization):
    with pytest.raises(HTTPException) as exc_info:
        get_authenticated_subject(authorization)
    assert exc_info.value.status_code == 401


def test_the_bearer_scheme_is_matched_case_insensitively(signing_keypair, signing_kid):
    """RFC 7235 makes the scheme case-insensitive, and the code lowercases it."""
    priv, _ = signing_keypair
    token = jwt.encode(_claims(), priv, algorithm="RS256", headers={"kid": signing_kid})

    assert get_authenticated_subject(f"bEaReR {token}") == "client1"


@pytest.mark.parametrize("kid", ["", "abcdefgh", "2025-12-03", "../../secret", "202512031"])
def test_a_malformed_kid_is_rejected_before_any_key_lookup(signing_keypair, kid):
    """`kid` is attacker-controlled and is used to select a key.

    It is validated against an 8-digit pattern first, so a traversal-shaped or
    otherwise unexpected value never reaches the secret store.
    """
    priv, _ = signing_keypair
    token = jwt.encode(_claims(), priv, algorithm="RS256", headers={"kid": kid})

    with pytest.raises(HTTPException) as exc_info:
        get_authenticated_subject(_bearer(token))
    assert exc_info.value.status_code == 401


def test_a_token_with_no_kid_is_rejected(signing_keypair):
    priv, _ = signing_keypair
    token = jwt.encode(_claims(), priv, algorithm="RS256")

    with pytest.raises(HTTPException) as exc_info:
        get_authenticated_subject(_bearer(token))
    assert exc_info.value.status_code == 401


# --------------------------------------------------------------------------
# The claims the service actually emits
# --------------------------------------------------------------------------


@pytest.fixture
def minting(monkeypatch):
    """Everything `create_access_token` needs, with no GCP behind it."""
    record = {
        "client_id": "client1",
        "status": "active",
        "scopes": ["read", "write"],
        "entitlements": ["data_admin"],
        "worker": "worker-42",
    }
    patch_core_symbol(monkeypatch, "_get_client_record", lambda cid: record)
    monkeypatch.setattr("app.core._get_firestore_catalogs_client", lambda: None)
    monkeypatch.setattr("app.core._lookup_billing_membership", lambda identity: None)
    monkeypatch.setattr("app.core.fetch_policies_for_principal", lambda **kw: [])
    return record


def test_create_access_token_emits_exactly_the_expected_claims(
    minting, signing_keypair, signing_kid
):
    """Pin the claim set.

    Downstream services read these names. An accidental rename or a dropped
    claim is not a crash here -- it is a permission check elsewhere quietly
    reading `None`, which is exactly the kind of failure that needs a test.
    """
    from app.core import create_access_token

    _, pub = signing_keypair
    token, kid = create_access_token("client1", "https://authenticate.opteryx.app")

    assert kid == signing_kid
    assert jwt.get_unverified_header(token)["alg"] == "RS256"
    assert jwt.get_unverified_header(token)["kid"] == signing_kid

    claims = jwt.decode(token, pub, algorithms=["RS256"], audience="opteryx")

    assert set(claims) == {
        "sub",
        "iss",
        "aud",
        "iat",
        "exp",
        "scope",
        "billing_account",
        "billing_eligible_at",
        "billing_role",
        "worker",
        "entitlement",
        "policies",
    }
    assert claims["sub"] == "client1"
    assert claims["iss"] == "https://authenticate.opteryx.app"
    assert claims["aud"] == "opteryx"
    assert claims["worker"] == "worker-42"
    assert claims["policies"] == []


def test_scopes_are_emitted_as_a_comma_separated_string(minting, signing_keypair):
    """`scope` is a joined string, not a list -- consumers split on comma."""
    from app.core import create_access_token

    _, pub = signing_keypair
    token, _ = create_access_token("client1", "https://authenticate.opteryx.app")
    claims = jwt.decode(token, pub, algorithms=["RS256"], audience="opteryx")

    assert claims["scope"] == "read,write"
    assert claims["entitlement"] == "data_admin"


def test_a_client_with_no_scopes_gets_an_empty_scope_claim(
    monkeypatch, minting, signing_keypair
):
    """Absent scopes must be "" -- never the string "None", never missing."""
    from app.core import create_access_token

    patch_core_symbol(
        monkeypatch, "_get_client_record", lambda cid: {"client_id": "client1", "status": "active"}
    )
    _, pub = signing_keypair
    token, _ = create_access_token("client1", "https://authenticate.opteryx.app")
    claims = jwt.decode(token, pub, algorithms=["RS256"], audience="opteryx")

    assert claims["scope"] == ""
    assert claims["entitlement"] == ""
    assert claims["worker"] == ""


def test_scope_does_not_carry_the_billing_account(minting, signing_keypair):
    """Billing identity has its own claim and must never ride in `scope`.

    Conflating the two previously billed every self-service user to whatever
    string happened to be in `scope`; the separation is load-bearing.
    """
    from app.core import create_access_token

    _, pub = signing_keypair
    token, _ = create_access_token("client1", "https://authenticate.opteryx.app")
    claims = jwt.decode(token, pub, algorithms=["RS256"], audience="opteryx")

    assert claims["billing_account"] is None
    assert "opteryx" not in claims["scope"]


def test_the_minted_token_verifies_through_the_service_s_own_check(minting, signing_keypair):
    """Round trip: what we mint is what `get_authenticated_subject` accepts."""
    from app.core import create_access_token

    token, _ = create_access_token("client1", "https://authenticate.opteryx.app")

    assert get_authenticated_subject(_bearer(token)) == "client1"


def test_token_lifetime_matches_the_configured_expiry(minting, signing_keypair):
    from app.core import ACCESS_TOKEN_EXPIRATION_SECONDS
    from app.core import create_access_token

    _, pub = signing_keypair
    token, _ = create_access_token("client1", "https://authenticate.opteryx.app")
    claims = jwt.decode(token, pub, algorithms=["RS256"], audience="opteryx")

    assert claims["exp"] - claims["iat"] == ACCESS_TOKEN_EXPIRATION_SECONDS


def test_a_suspended_client_cannot_mint_a_token(monkeypatch, minting):
    """A non-active status is 403, not 401.

    The distinction matters to the caller: 401 means "your credentials did not
    check out", 403 means "they did, and you still may not". A suspended
    account retrying with fresh credentials is wasted effort.
    """
    from app.core import create_access_token

    patch_core_symbol(
        monkeypatch,
        "_get_client_record",
        lambda cid: {"client_id": "client1", "status": "suspended"},
    )

    with pytest.raises(HTTPException) as exc_info:
        create_access_token("client1", "https://authenticate.opteryx.app")
    assert exc_info.value.status_code == 403
    assert "suspended" in exc_info.value.detail


def test_an_unknown_client_cannot_mint_a_token(monkeypatch, minting):
    from app.core import create_access_token

    patch_core_symbol(monkeypatch, "_get_client_record", lambda cid: None)

    with pytest.raises(HTTPException) as exc_info:
        create_access_token("nobody", "https://authenticate.opteryx.app")
    assert exc_info.value.status_code == 401
