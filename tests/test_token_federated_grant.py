"""
Tests for the /token endpoint with the RFC 8693 token-exchange grant, i.e. a
GitHub Actions workflow trading its OIDC token for an Opteryx access token.

The end the tests care about: a workflow in a registered repository gets back
exactly the token the client_credentials grant would have issued, and every
other workflow on GitHub gets an indistinguishable 401.
"""

import datetime

import jwt
import pytest
from fastapi.testclient import TestClient

pytest.importorskip("fastapi")
pytest.importorskip("argon2")

from app.main import service  # noqa: E402
from app.routes.token import GRANT_TYPE_TOKEN_EXCHANGE  # noqa: E402

# The token-minting and Firestore doubles live with the verifier's own tests.
from test_federated_credentials import AUDIENCE  # noqa: E402
from test_federated_credentials import GITHUB_JWKS  # noqa: E402
from test_federated_credentials import IMPOSTOR_PRIVATE_PEM  # noqa: E402
from test_federated_credentials import REPOSITORY  # noqa: E402
from test_federated_credentials import REPOSITORY_ID  # noqa: E402
from test_federated_credentials import WORKFLOW_REF  # noqa: E402
from test_federated_credentials import binding  # noqa: E402
from test_federated_credentials import GOOGLE_JWKS  # noqa: E402
from test_federated_credentials import SERVICE_ACCOUNT_EMAIL  # noqa: E402
from test_federated_credentials import SERVICE_ACCOUNT_ID  # noqa: E402
from test_federated_credentials import github_token  # noqa: E402
from test_federated_credentials import google_token  # noqa: E402
from test_federated_credentials import use_bindings  # noqa: E402

CLIENT_ID = "scan-uploader"
POLICIES = [["security.scans", "writer"]]


@pytest.fixture
def signing_key(monkeypatch):
    """Sign with a throwaway key instead of reaching for Secret Manager."""
    from app import keys

    private_pem, public_pem = keys.generate_keypair()
    kid = datetime.date.today().strftime("%Y%m%d")

    monkeypatch.setattr(keys, "ensure_key_for_date", lambda date: kid)
    monkeypatch.setattr(keys, "get_private_pem_for_date", lambda kid: private_pem)

    return private_pem, public_pem, kid


@pytest.fixture(autouse=True)
def offline(monkeypatch, signing_key):
    """Keep the whole exchange off the network: GitHub's JWKS, the policy store
    and the client record all come from memory."""
    from app import core
    from app import federated_credentials as fc
    from app.routes import token as token_routes

    fc._reset_jwks_cache()
    monkeypatch.setattr(fc, "get_config", lambda key, default=None: default)
    monkeypatch.setattr(fc, "_fetch_jwks", lambda url: GITHUB_JWKS)

    monkeypatch.setattr(core, "_get_firestore_catalogs_client", lambda: object())
    monkeypatch.setattr(core, "_get_client_record", lambda client_id: {"scopes": ["upload"]})
    monkeypatch.setattr(core, "_lookup_billing_membership", lambda identity: None)
    monkeypatch.setattr(
        token_routes, "_fetch_policies_from_store", lambda db, principal: list(POLICIES)
    )

    yield
    fc._reset_jwks_cache()


def exchange(subject_token: str, **extra):
    data = {"grant_type": GRANT_TYPE_TOKEN_EXCHANGE, "subject_token": subject_token}
    data.update(extra)
    return TestClient(service).post("/token", data=data)


def test_registered_repository_gets_an_access_token(monkeypatch, signing_key):
    """The whole point: a workflow authenticates with no stored secret."""
    _, public_pem, _ = signing_key
    use_bindings(monkeypatch, binding(client_id=CLIENT_ID))

    response = exchange(github_token())

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["expires_in"] == 300

    claims = jwt.decode(
        body["access_token"], public_pem, algorithms=["RS256"], options={"verify_aud": False}
    )
    # Same subject and same policies claim as the PAT grant issues - the point
    # of reusing the machine client rather than inventing a principal type.
    assert claims["sub"] == CLIENT_ID
    assert claims["policies"] == POLICIES
    assert claims["scope"] == "upload"


def test_workflow_pinned_binding_admits_the_pinned_workflow(monkeypatch):
    use_bindings(
        monkeypatch, binding(client_id=CLIENT_ID, constraints={"job_workflow_ref": WORKFLOW_REF})
    )

    assert exchange(github_token()).status_code == 200


def test_workflow_pinned_binding_rejects_another_workflow(monkeypatch):
    use_bindings(
        monkeypatch, binding(client_id=CLIENT_ID, constraints={"job_workflow_ref": WORKFLOW_REF})
    )

    response = exchange(
        github_token(
            job_workflow_ref=f"{REPOSITORY}/.github/workflows/attacker.yaml@refs/heads/wip"
        )
    )

    assert response.status_code == 401


def test_bindings_on_two_clients_are_refused_unless_the_caller_names_one(monkeypatch):
    use_bindings(
        monkeypatch,
        binding(doc_id="owner", client_id=CLIENT_ID),
        binding(
            doc_id="squatter", client_id="squatter", constraints={"job_workflow_ref": WORKFLOW_REF}
        ),
    )

    refused = exchange(github_token())
    assert refused.status_code == 401
    assert refused.json()["detail"] == "authentication failed"

    named = exchange(github_token(), client_id=CLIENT_ID)
    assert named.status_code == 200, named.text


def test_naming_a_client_the_workload_is_not_bound_to_is_refused(monkeypatch):
    use_bindings(monkeypatch, binding(client_id=CLIENT_ID))

    assert exchange(github_token(), client_id="someone-else").status_code == 401


def test_unregistered_repository_is_rejected(monkeypatch):
    """A correctly signed token from any other repository on GitHub."""
    use_bindings(monkeypatch, binding(client_id=CLIENT_ID))

    response = exchange(github_token(repository="attacker/repo", repository_id="999999999"))

    assert response.status_code == 401
    assert response.json()["detail"] == "authentication failed"


def test_token_for_another_audience_is_rejected(monkeypatch):
    """A token GitHub minted for GCP must not be spendable here."""
    use_bindings(monkeypatch, binding(client_id=CLIENT_ID))

    response = exchange(github_token(audience="https://iam.googleapis.com/projects/1"))

    assert response.status_code == 401


def test_expired_token_is_rejected(monkeypatch):
    use_bindings(monkeypatch, binding(client_id=CLIENT_ID))

    response = exchange(github_token(issued_ago_seconds=7200, lifetime_seconds=600))

    assert response.status_code == 401


def test_forged_signature_is_rejected(monkeypatch):
    """Right claims, right repository, wrong key."""
    use_bindings(monkeypatch, binding(client_id=CLIENT_ID))

    response = exchange(github_token(private_pem=IMPOSTOR_PRIVATE_PEM))

    assert response.status_code == 401


def test_every_rejection_looks_the_same(monkeypatch):
    """A prober must not be able to tell "repository not registered" from
    "signature invalid" by diffing responses."""
    use_bindings(monkeypatch, binding(client_id=CLIENT_ID))

    unregistered = exchange(github_token(repository_id="999999999"))
    forged = exchange(github_token(private_pem=IMPOSTOR_PRIVATE_PEM))

    assert unregistered.status_code == forged.status_code == 401
    assert unregistered.json() == forged.json()
    assert unregistered.headers.get("WWW-Authenticate") == forged.headers.get("WWW-Authenticate")


def test_missing_subject_token_is_a_bad_request():
    assert (
        TestClient(service)
        .post("/token", data={"grant_type": GRANT_TYPE_TOKEN_EXCHANGE})
        .status_code
        == 400
    )


def test_unsupported_subject_token_type_is_a_bad_request(monkeypatch):
    use_bindings(monkeypatch, binding(client_id=CLIENT_ID))

    response = exchange(github_token(), subject_token_type="urn:ietf:params:oauth:token-type:saml2")

    assert response.status_code == 400


def test_subject_token_type_defaults_to_jwt(monkeypatch):
    """GitHub's token is a JWT; a client that omits the type still works."""
    use_bindings(monkeypatch, binding(client_id=CLIENT_ID))

    assert exchange(github_token()).status_code == 200


def test_expired_binding_is_rejected(monkeypatch):
    yesterday = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
    use_bindings(monkeypatch, binding(client_id=CLIENT_ID, expires_at=yesterday))

    assert exchange(github_token()).status_code == 401


def test_a_github_token_is_never_accepted_as_a_bearer_token(monkeypatch):
    """The subject token buys an Opteryx token; it is not one itself."""
    use_bindings(monkeypatch, binding(client_id=CLIENT_ID))

    response = TestClient(service).get(
        f"/clients/{CLIENT_ID}/credentials",
        headers={"Authorization": f"Bearer {github_token()}"},
    )

    assert response.status_code == 401


def test_repository_id_is_matched_not_the_name(monkeypatch):
    """A repository renamed into the registered name, but with its own id."""
    use_bindings(monkeypatch, binding(client_id=CLIENT_ID, subject="111111111"))

    response = exchange(github_token(repository=REPOSITORY, repository_id=REPOSITORY_ID))

    assert response.status_code == 401


def test_unsupported_grant_type_still_rejected():
    response = TestClient(service).post("/token", data={"grant_type": "implicit"})

    assert response.status_code == 400
    assert response.json()["detail"] == "unsupported grant_type"


def test_audience_config_is_honoured_end_to_end(monkeypatch):
    from app import federated_credentials as fc

    monkeypatch.setattr(
        fc,
        "get_config",
        lambda key, default=None: (
            "https://upload.opteryx.app" if key == "GITHUB_OIDC_AUDIENCE" else default
        ),
    )
    use_bindings(monkeypatch, binding(client_id=CLIENT_ID))

    assert exchange(github_token(audience="https://upload.opteryx.app")).status_code == 200
    assert exchange(github_token(audience=AUDIENCE)).status_code == 401


# Google -------------------------------------------------------------------


def test_a_registered_gcp_service_account_gets_an_access_token(monkeypatch, signing_key):
    """The same exchange, a different platform: nothing about the response or
    the token it carries distinguishes the two."""
    from app import federated_credentials as fc

    _, public_pem, _ = signing_key
    monkeypatch.setattr(
        fc, "_fetch_jwks", lambda url: GOOGLE_JWKS if "googleapis" in url else GITHUB_JWKS
    )
    use_bindings(
        monkeypatch,
        binding(
            client_id=CLIENT_ID,
            provider=fc.PROVIDER_GOOGLE,
            subject=SERVICE_ACCOUNT_ID,
            label=SERVICE_ACCOUNT_EMAIL,
        ),
    )

    response = exchange(google_token())

    assert response.status_code == 200, response.text
    claims = jwt.decode(
        response.json()["access_token"],
        public_pem,
        algorithms=["RS256"],
        options={"verify_aud": False},
    )
    assert claims["sub"] == CLIENT_ID
    assert claims["policies"] == POLICIES


def test_a_human_google_token_is_rejected(monkeypatch):
    """A person signing in with Google must not be able to spend that token
    here, even if their `sub` were somehow registered."""
    from app import federated_credentials as fc

    monkeypatch.setattr(
        fc, "_fetch_jwks", lambda url: GOOGLE_JWKS if "googleapis" in url else GITHUB_JWKS
    )
    use_bindings(
        monkeypatch,
        binding(client_id=CLIENT_ID, provider=fc.PROVIDER_GOOGLE, subject=SERVICE_ACCOUNT_ID),
    )

    response = exchange(google_token(email="justin@example.com"))

    assert response.status_code == 401


def test_an_unregistered_service_account_is_rejected(monkeypatch):
    from app import federated_credentials as fc

    monkeypatch.setattr(
        fc, "_fetch_jwks", lambda url: GOOGLE_JWKS if "googleapis" in url else GITHUB_JWKS
    )
    use_bindings(
        monkeypatch,
        binding(client_id=CLIENT_ID, provider=fc.PROVIDER_GOOGLE, subject=SERVICE_ACCOUNT_ID),
    )

    response = exchange(google_token(subject="999999999999999999999"))

    assert response.status_code == 401
