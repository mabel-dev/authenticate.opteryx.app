from typing import Any
from typing import Dict
from typing import Optional

from fastapi import APIRouter
from fastapi import Form
from fastapi import HTTPException
from fastapi import Request
from fastapi.responses import ORJSONResponse

router = APIRouter()


def _not_implemented(detail: str) -> None:
    """Consistent 501 response for unimplemented OAuth2/OIDC flows."""
    raise HTTPException(status_code=501, detail=detail)


@router.get("/oauth/authorize")
def authorize(
    response_type: str,
    client_id: str,
    redirect_uri: str,
    scope: Optional[str] = None,
    state: Optional[str] = None,
    code_challenge: Optional[str] = None,
    code_challenge_method: Optional[str] = None,
    nonce: Optional[str] = None,
):
    _ = (
        response_type,
        client_id,
        redirect_uri,
        scope,
        state,
        code_challenge,
        code_challenge_method,
        nonce,
    )
    _not_implemented("authorization endpoint not yet implemented")


@router.post("/oauth/token")
def oauth_token(
    grant_type: str = Form(...),
    code: Optional[str] = Form(None),
    redirect_uri: Optional[str] = Form(None),
    client_id: Optional[str] = Form(None),
    client_secret: Optional[str] = Form(None),
    refresh_token: Optional[str] = Form(None),
    code_verifier: Optional[str] = Form(None),
    scope: Optional[str] = Form(None),
):
    _ = (
        grant_type,
        code,
        redirect_uri,
        client_id,
        client_secret,
        refresh_token,
        code_verifier,
        scope,
    )
    # Existing client_credentials is handled at POST /token; this stub will be expanded for
    # authorization_code and refresh_token grants.
    _not_implemented(
        "oauth2 token endpoint not yet implemented for authorization_code/refresh_token"
    )


@router.post("/oauth/introspect")
def introspect(token: str = Form(...), token_type_hint: Optional[str] = Form(None)):
    _ = (token, token_type_hint)
    _not_implemented("token introspection not yet implemented")


@router.post("/oauth/revoke")
def revoke(token: str = Form(...), token_type_hint: Optional[str] = Form(None)):
    _ = (token, token_type_hint)
    _not_implemented("token revocation not yet implemented")


@router.get("/oauth/userinfo")
def userinfo():
    _not_implemented("userinfo endpoint not yet implemented")


def _well_known_metadata(base: str) -> Dict[str, Any]:
    """Return discovery metadata that points to the future OAuth2/OIDC endpoints."""
    return {
        "issuer": base.rstrip("/"),
        "authorization_endpoint": f"{base}oauth/authorize",
        "token_endpoint": f"{base}oauth/token",
        "userinfo_endpoint": f"{base}oauth/userinfo",
        "jwks_uri": f"{base}jwks",
        "revocation_endpoint": f"{base}oauth/revoke",
        "introspection_endpoint": f"{base}oauth/introspect",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
        "code_challenge_methods_supported": ["S256", "plain"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "scopes_supported": ["openid", "profile", "email"],
        "claims_supported": ["sub", "aud", "iss", "exp", "iat", "nonce"],
    }


@router.get("/.well-known/oauth-authorization-server", response_class=ORJSONResponse)
def oauth_discovery(request: Request):
    base = str(request.base_url)
    return _well_known_metadata(base)


@router.get("/.well-known/openid-configuration", response_class=ORJSONResponse)
def oidc_discovery(request: Request):
    base = str(request.base_url)
    return _well_known_metadata(base)
