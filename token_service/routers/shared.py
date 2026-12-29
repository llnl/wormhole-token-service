import logging

from fastapi import HTTPException, Request
from starlette import status

from .. import adapter
from ..models import User
from ..pydantic_models import Token as PydanticToken
from ..service.uow import BaseUOW
from ..services import AlreadyExists, NotFound, ServiceException, create_token

logger = logging.getLogger(__name__)


async def create_token_for_user(
    UOW: BaseUOW,
    user: User,
    token_data: PydanticToken,
    token_config: dict,
    request: Request,
    auth_method: str,
) -> str:
    """Create a token for `user`, mapping service errors onto HTTP ones."""

    max_lifetime_days = token_config["max_lifetime_days"]
    token = adapter.to_token(token_data, max_lifetime_days)
    token.user_uid = user.uid
    scopes = [_ for _ in token_data.scopes or [] if _]
    try:
        return create_token(
            UOW,
            token,
            scopes,
            max_lifetime_days,
            token_config["attestation"]["period_days"],
            adapter.to_http_request(request),
            auth_method=auth_method,
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except AlreadyExists as e:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=e.msg)
    except NotFound as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=e.msg)
    except ServiceException as e:
        logger.exception("failed creating token")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=e.msg
        )
