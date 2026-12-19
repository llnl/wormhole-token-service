from uuid import UUID

from pydantic import BaseModel, Field

from .models import AdminRole


class Token(BaseModel):
    name: str = Field(max_length=256)
    id: str | None = None
    iat: float | None = None
    nbf: float | None = None
    exp: float | None = None
    paths: list[str] | None = []
    scopes: list[str] | None = []
    rotatable: bool | None = False


class CreateTokenRequest(BaseModel):
    token: Token
    parent_id: str | None = ""
    external_id: str | None = Field(default="", max_length=36)


class CreateTokenResponse(BaseModel):
    token: str


class User(BaseModel):
    uid: str = Field(max_length=32)
    duid: str | None = Field(max_length=128)


class Group(BaseModel):
    name: str = Field(max_length=32)
    members: list | None = []


class Scope(BaseModel):
    name: str
    description: str | None


class JWKSet(BaseModel):
    keys: list[dict] | None = []


class AdminToken(BaseModel):
    name: str = Field(max_length=128)
    role: AdminRole


class JWTResponse(BaseModel):
    jwt: str


class TokenRotationRequest(BaseModel):
    ids: list[UUID]


class TokenConfigResponse(BaseModel):
    session_name: str = Field(description="Name of the MFA session token")
    max_lifetime_days: int = Field(
        description="Maximum token lifetime in days, also the default when none is given"
    )


# Grouped as in settings.toml. Add new values as typed fields so they appear in
# the OpenAPI spec, and only expose values safe for any authenticated user.
class ConfigResponse(BaseModel):
    """Service settings exposed to clients."""

    token: TokenConfigResponse
