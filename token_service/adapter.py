import pendulum

from .models import AdminToken, Group, Scope, Token, User
from .pydantic_models import (
    AdminToken as PydanticAdminToken,
)
from .pydantic_models import (
    Group as PydanticGroup,
)
from .pydantic_models import (
    Scope as PydanticScope,
)
from .pydantic_models import (
    Token as PydanticToken,
)
from .pydantic_models import (
    User as PydanticUser,
)


def drop_empty(data: dict) -> dict:
    return {k: v for k, v in data.items() if v}


def to_datetime(timestamp: float, label: str) -> pendulum.DateTime:
    try:
        return pendulum.from_timestamp(timestamp)
    except (ValueError, OverflowError, OSError):
        raise ValueError(f"{label} is not a valid date") from None


def to_token(p_token: PydanticToken, max_lifetime_days: int) -> Token:
    now = pendulum.now()
    latest_exp = now.add(days=max_lifetime_days)
    exp = to_datetime(p_token.exp, "Expiration") if p_token.exp else latest_exp
    nbf = to_datetime(p_token.nbf, "Not-before time") if p_token.nbf else None

    if exp <= now:
        raise ValueError("Expiration must be in the future")
    if exp > latest_exp:
        raise ValueError(
            f"Expiration exceeds the maximum lifetime ({max_lifetime_days} days)"
        )
    if nbf and nbf >= exp:
        raise ValueError("Not-before time must be earlier than the expiration")

    data = {
        "name": p_token.name,
        "nbf": nbf,
        "exp": exp,
        "paths": p_token.paths,
        "rotatable": p_token.rotatable,
    }
    data = drop_empty(data)

    return Token(**data)


def from_token(token: Token) -> PydanticToken:
    return PydanticToken(
        name=token.name,
        id=token.id,
        iat=token.iat.timestamp(),
        nbf=token.nbf.timestamp(),
        exp=token.exp.timestamp(),
        paths=token.paths,
        scopes=token.scopes,
        rotatable=token.rotatable,
    )


def to_user(p_user: PydanticUser) -> User:
    data = {"uid": p_user.uid, "duid": p_user.duid}

    return User(**data)


def from_user(user: User) -> PydanticUser:
    return PydanticUser(uid=user.uid, duid=user.duid)


def to_group(p_group: PydanticGroup) -> Group:
    data = {"name": p_group.name}

    return Group(**data)


def from_group(group: Group) -> PydanticGroup:
    members = [user.uid for user in group.users]
    return PydanticGroup(name=group.name, members=members)


def to_scope(p_scope: PydanticScope) -> Scope:
    data = {
        "name": p_scope.name,
        "description": p_scope.description,
    }

    data = drop_empty(data)

    return Scope(**data)


def from_scope(scope: Scope) -> PydanticScope:
    return PydanticScope(name=scope.name, description=scope.description)


def to_admin_token(p_admin_token: PydanticAdminToken) -> AdminToken:
    data = {"name": p_admin_token.name, "role": p_admin_token.role}
    return AdminToken(**data)


def from_admin_token(admin_token: AdminToken) -> PydanticAdminToken:
    return PydanticAdminToken(name=admin_token.name, role=admin_token.role)
