from fastapi import APIRouter

from .admin import router as admin_router
from .auth import router as auth_router
from .credentials import router as credentials_router
from .health import router as health_router
from .keys import router as keys_router
from .oauth import router as oauth_router
from .root import router as root_router
from .service_accounts import router as service_accounts_router
from .sudo import router as sudo_router
from .token import router as token_router
from .user import router as user_router

router = APIRouter()
router.include_router(root_router)
router.include_router(health_router)
router.include_router(keys_router)
router.include_router(auth_router)
router.include_router(oauth_router)  # OAuth2/OIDC endpoints for PKCE flow
router.include_router(token_router)
router.include_router(credentials_router)
router.include_router(service_accounts_router)
router.include_router(admin_router)
router.include_router(user_router)
router.include_router(sudo_router)
