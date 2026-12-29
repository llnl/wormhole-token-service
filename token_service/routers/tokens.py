from typing import Annotated

from fastapi import (
    APIRouter,
    Depends,
    Form,
    Header,
    HTTPException,
    Query,
    Request,
    status,
)

from token_service import adapter

from ..dependencies import BaseUserAuthDependency, TokenAuthenticator, TokenCredentials
from ..models import User
from ..pydantic_models import JWTResponse, TokenRotationRequest
from ..pydantic_models import Token as PydanticToken
from ..service.uow import BaseUOW
from ..services import (
    InvalidToken,
    NotFound,
    ServiceException,
    TokenSuperseded,
    attest,
    list_user_tokens,
    remove_token_by_name,
    remove_token_by_value,
    rotate_token,
)
from .shared import create_token_for_user


def make_router(
    UOW: BaseUOW,
    auth: BaseUserAuthDependency,
    session_auth: BaseUserAuthDependency,
    token_auth: TokenAuthenticator,
    token_config: dict,
):
    router = APIRouter(
        prefix="/token",
        tags=["tokens"],
    )

    # Extract token settings
    max_lifetime_days = token_config["max_lifetime_days"]
    period_days = token_config["attestation"]["period_days"]
    grace_days = token_config["attestation"]["grace_days"]

    @router.get("/jwt", status_code=status.HTTP_200_OK)
    async def jwt(
        creds: Annotated[TokenCredentials, Depends(token_auth)],
    ) -> JWTResponse:
        return JWTResponse(jwt=creds.jwt)

    @router.get("", status_code=status.HTTP_200_OK)
    async def list_tokens(
        user: Annotated[User, Depends(auth)],
    ) -> list[PydanticToken]:
        try:
            return [adapter.from_token(t) for t in list_user_tokens(UOW, user.uid)]
        except NotFound as e:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=e.msg)

    # TODO List all tokens for admins

    @router.post("", status_code=status.HTTP_201_CREATED)
    async def create(
        user: Annotated[User, Depends(session_auth)],
        token_data: Annotated[PydanticToken, Form()],
        request: Request,
    ) -> str:
        return await create_token_for_user(
            UOW, user, token_data, token_config, request, auth_method="session"
        )

    @router.put("/rotate", status_code=status.HTTP_200_OK)
    async def rotate(
        _: Annotated[TokenCredentials, Depends(token_auth)],
        x_token: Annotated[str, Header()],
        request: Request,
        exp_days: int | None = Query(
            None,
            ge=1,
            description="Requested token lifetime in days (max: configured max_lifetime)",
        ),
    ) -> str:
        try:
            # TODO create uow context before calling rotate_token
            return rotate_token(
                UOW,
                x_token,
                max_lifetime_days,
                grace_days,
                adapter.to_http_request(request),
                exp_days=exp_days,
            )
        except ValueError as e:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
        except InvalidToken as e:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=e.msg
            )
        except TokenSuperseded as e:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=e.msg)
        except ServiceException as e:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=e.msg
            )

    @router.patch("/attestation", status_code=status.HTTP_204_NO_CONTENT)
    async def attestation(
        user: Annotated[User, Depends(session_auth)],
        req: TokenRotationRequest,
        request: Request,
    ):
        try:
            attest(
                UOW,
                user.uid,
                [str(tid) for tid in req.ids],
                period_days,
                adapter.to_http_request(request),
                auth_method="session",
            )
        except NotFound as e:
            # log user tried rotating a token it does not own
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=e.msg)
        except InvalidToken as e:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=e.msg
            )
        except ServiceException as e:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=e.msg
            )

    @router.delete("/{token_value}", status_code=status.HTTP_204_NO_CONTENT)
    async def delete_by_value(
        user: Annotated[User, Depends(session_auth)],
        token_value: str,
    ):
        try:
            remove_token_by_value(UOW, token_value, user.uid)
        except NotFound:
            # Add logging to log e.msg
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Token not found"
            )  # Don't expose that the user does not have access to token
        except ValueError as e:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=e.msg)

    @router.delete("", status_code=status.HTTP_204_NO_CONTENT)
    async def delete_by_name(
        user: Annotated[User, Depends(session_auth)],
        name: str = Query(..., description="Name of the token to delete"),
    ):
        try:
            remove_token_by_name(UOW, name, user.uid)
        except NotFound:
            # Add logging to log e.msg
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Token not found"
            )  # Don't expose that the user does not have access to token

    return router
