"""`POST /krb/token`: Kerberos-authenticated token creation.

Shares `create_token_for_user` with `POST /token`, so the two cannot drift apart.
"""

from typing import Annotated

from fastapi import APIRouter, Depends, Form, status

from ..dependencies import KerberosAuthenticator
from ..models import User
from ..pydantic_models import Token as PydanticToken
from ..service.uow import BaseUOW
from .shared import create_token_for_user


def make_krb_router(
    UOW: BaseUOW, krb_auth: KerberosAuthenticator, token_config: dict
) -> APIRouter:
    router = APIRouter(
        prefix="/krb/token",
        tags=["tokens"],
    )
    max_lifetime_days = token_config["max_lifetime_days"]

    @router.post("", status_code=status.HTTP_201_CREATED)
    async def create(
        user: Annotated[User, Depends(krb_auth)],
        token_data: Annotated[PydanticToken, Form()],
    ) -> str:
        return await create_token_for_user(UOW, user, token_data, max_lifetime_days)

    return router
