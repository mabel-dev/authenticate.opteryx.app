"""User models and schemas for FastAPI Users backed by Firestore.

The models mirror FastAPI Users base schemas but add Opteryx-specific fields:
- memberships: list of membership identifiers
- entitlements: list of entitlements/feature flags
- status/status_reason: lifecycle state enforcement (suspended/abuse/etc.)
- providers: linked social identities
"""

from __future__ import annotations

import uuid
from typing import List
from typing import Optional

from pydantic import BaseModel
from pydantic import Field


class User(BaseModel):
    id: uuid.UUID
    email: str
    is_active: bool = True
    hashed_password: Optional[str] = None
    memberships: List[str] = Field(default_factory=list)
    entitlements: List[str] = Field(default_factory=list)
    status: str = "active"
    status_reason: Optional[str] = None
    providers: List[dict] = Field(default_factory=list)
    last_authenticated_at: Optional[str] = None


class UserCreate(BaseModel):
    email: str
    password: Optional[str] = None
    username: Optional[str] = None
    memberships: List[str] = Field(default_factory=list)
    entitlements: List[str] = Field(default_factory=list)
    status: str = "active"
    status_reason: Optional[str] = None
    providers: List[dict] = Field(default_factory=list)
    last_authenticated_at: Optional[str] = None


class UserUpdate(BaseModel):
    email: Optional[str] = None
    password: Optional[str] = None
    username: Optional[str] = None
    memberships: Optional[List[str]] = None
    entitlements: Optional[List[str]] = None
    status: Optional[str] = None
    status_reason: Optional[str] = None
    providers: Optional[List[dict]] = None
    last_authenticated_at: Optional[str] = None


class UserRead(BaseModel):
    id: uuid.UUID
    email: str
    is_active: bool
    username: Optional[str] = None
    memberships: List[str] = Field(default_factory=list)
    entitlements: List[str] = Field(default_factory=list)
    status: str
    status_reason: Optional[str]
    providers: List[dict] = Field(default_factory=list)
    last_authenticated_at: Optional[str] = None
