import base64
import datetime
import logging
import time
from functools import lru_cache
from functools import wraps
from typing import Optional
from typing import Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from . import secret_store

logger = logging.getLogger(__name__)


class _Missing(Exception):
    """Raised inside `_cache_found` so lru_cache does not store a miss."""


def _cache_found(fn):
    """lru_cache that remembers found values only, never a None.

    A miss cached for a kid stuck for the life of the instance: a lookup made
    before the day's key existed, or during a Secret Manager blip, left that
    instance unable to verify (or sign with) the day's key until it restarted.
    """

    # Room for every live refresh token's kid (28 days), so checking an old one
    # does not push out the keys /jwks serves.
    @lru_cache(maxsize=32)
    def cached(kid):
        value = fn(kid)
        if value is None:
            raise _Missing
        return value

    @wraps(fn)
    def wrapper(kid):
        try:
            return cached(kid)
        except _Missing:
            return None

    wrapper.cache_clear = cached.cache_clear
    return wrapper


def _base64url_uint(i: int) -> str:
    # Encode integer as base64url without padding
    b = i.to_bytes((i.bit_length() + 7) // 8, "big") or b"\x00"
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _kid_for_date(dt: datetime.date) -> str:
    return dt.strftime("%Y%m%d")


def generate_keypair() -> Tuple[str, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
    pub = (
        key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode()
    )
    return priv, pub


def _invalidate_key_caches() -> None:
    load_key_for_date.cache_clear()
    get_private_pem_for_date.cache_clear()
    public_jwk_for_date.cache_clear()
    public_pem_for_date.cache_clear()


def _ensure_kid(kid: str) -> None:
    """Make sure `kid`'s keypair exists, minting it if this caller wins the lock.

    `secret_store.store_key` lets only one caller write a kid's key; the
    others wait for it. Either way the key is then read back through
    `load_key_for_date`, so every caller signs with the same (oldest) version.
    """
    if load_key_for_date(kid):
        return
    priv, pub = generate_keypair()
    secret_store.store_key(kid, priv, pub)
    _invalidate_key_caches()
    load_key_for_date(kid)


# Pre-minting tomorrow's key: kid -> monotonic time of the last failed
# attempt, or None once it is known to exist. Checked at most once per process
# per day; a failure is retried after _PREMINT_RETRY_SECONDS.
_premint_state: dict = {}
_PREMINT_RETRY_SECONDS = 300.0


def _premint_next(dt: datetime.date) -> None:
    """Ensure the key for the day after `dt` exists, so it is never minted at midnight.

    Both outages (2026-12-16, 2026-12-19) began at 00:00:06 UTC, when every
    instance found no key for the new day at once. With tomorrow's key minted
    during today, midnight is a cache miss and a read, not a write. The
    pre-minted key is neither published by /jwks nor used for signing before
    its day: signers ask for the kid of `now.date()`.
    """
    kid = _kid_for_date(dt + datetime.timedelta(days=1))
    if kid in _premint_state:
        failed_at = _premint_state[kid]
        if failed_at is None or time.monotonic() - failed_at < _PREMINT_RETRY_SECONDS:
            return
    try:
        _ensure_kid(kid)
        ok = bool(load_key_for_date(kid))
    except Exception:
        logger.exception("pre-minting signing key %s failed", kid)
        ok = False
    _premint_state[kid] = None if ok else time.monotonic()


def ensure_key_for_date(dt: Optional[datetime.date] = None) -> str:
    """Ensure a keypair exists for the given date. Returns the kid.

    Uses the lru_cache'd load_key_for_date lookup rather than hitting
    secret_store directly, so this only makes Secret Manager RPCs once
    per kid (i.e. once per day per process) instead of on every request.
    Once today's key exists it also makes sure tomorrow's does (once per
    process per day); a failure there never fails today's request.
    """
    if dt is None:
        dt = datetime.date.today()
    kid = _kid_for_date(dt)
    _ensure_kid(kid)
    if load_key_for_date(kid):
        _premint_next(dt)
    return kid


@_cache_found
def load_key_for_date(kid: str) -> Optional[Tuple[str, str]]:
    return secret_store.load_key(kid)


@_cache_found
def get_private_pem_for_date(kid: str) -> Optional[str]:
    kv = load_key_for_date(kid)
    return kv[0] if kv else None


@_cache_found
def public_jwk_for_date(kid: str) -> Optional[dict]:
    kv = load_key_for_date(kid)
    if not kv:
        return None
    pub_pem = kv[1]
    pub = serialization.load_pem_public_key(pub_pem.encode())
    if not isinstance(pub, rsa.RSAPublicKey):
        return None
    numbers = pub.public_numbers()
    n = numbers.n
    e = numbers.e
    return {
        "kty": "RSA",
        "kid": kid,
        "use": "sig",
        "alg": "RS256",
        "n": _base64url_uint(n),
        "e": _base64url_uint(e),
    }


@_cache_found
def public_pem_for_date(kid: str) -> Optional[str]:
    """Return PEM-encoded public key for the given kid."""
    kv = load_key_for_date(kid)
    return kv[1] if kv else None


def published_kids() -> list:
    """The kids whose public keys /jwks serves: the last three days', oldest first.

    Every token another service verifies lives 5 minutes, so today's and
    yesterday's keys cover them all. Refresh tokens live longer, but only this
    service verifies those, and it looks their kid up directly.

    Worked out from the date, not by listing Secret Manager: that read every
    secret in the project and took 20 seconds, where verifiers wait for 2.
    """
    today = datetime.datetime.now(datetime.timezone.utc).date()
    return [_kid_for_date(today - datetime.timedelta(days=age)) for age in (2, 1, 0)]


if __name__ == "__main__":
    ensure_key_for_date()


def verification_key(key):
    """Return `key` in a form PyJWT will verify with.

    `public_jwk_for_date` hands back a JWK dict, which `jwt.decode` does not
    accept as a key; PEM strings and key objects pass through untouched.
    """
    if isinstance(key, dict):
        import jwt

        return jwt.PyJWK(key, algorithm="RS256").key
    return key
