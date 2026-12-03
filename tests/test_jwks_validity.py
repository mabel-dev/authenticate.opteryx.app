import base64
import importlib
from datetime import datetime
from datetime import timedelta
from datetime import timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import jwt

# Skip this test if core crypto dependencies aren't available in the test environment.
pytest.importorskip("cryptography")
pytest.importorskip("jwt")

try:
    keys_mod = importlib.import_module("app.keys")
except Exception:
    pytest.skip("skipping JWKS validity tests; app package/imports not available")


def _base64url_uint(i: int) -> str:
    b = i.to_bytes((i.bit_length() + 7) // 8, "big") or b"\x00"
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _jwk_from_pub(pub_pem: str, kid: str = "testkid") -> dict:
    pub_obj = serialization.load_pem_public_key(pub_pem.encode())
    if not isinstance(pub_obj, rsa.RSAPublicKey):
        raise RuntimeError("expected RSA public key")
    numbers = pub_obj.public_numbers()
    return {
        "kty": "RSA",
        "kid": kid,
        "use": "sig",
        "alg": "RS256",
        "n": _base64url_uint(numbers.n),
        "e": _base64url_uint(numbers.e),
    }


def test_jwk_from_pub_verify():
    priv, pub = keys_mod.generate_keypair()
    jwk = _jwk_from_pub(pub, kid="testkid")
    now = datetime.now(timezone.utc)
    payload = {
        "sub": "x",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=15)).timestamp()),
    }
    token = jwt.encode(payload, priv, algorithm="RS256", headers={"kid": "testkid"})
    # verify with PEM
    decoded_pem = jwt.decode(token, pub, algorithms=["RS256"], options={"verify_aud": False})
    assert decoded_pem.get("sub") == "x"
    # verify with the JWK dictionary, as a JWKS consumer would hold it
    decoded_jwk = jwt.decode(token, jwt.PyJWK(jwk).key, algorithms=["RS256"], options={"verify_aud": False})
    assert decoded_jwk.get("sub") == "x"
