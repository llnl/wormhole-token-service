from fastapi import APIRouter, status

from ..models import JWKS
from ..pydantic_models import JWKSet


def make_router(jwks: JWKS):
    router = APIRouter(
        prefix="/.well-known",
        tags=["well-known"],
    )

    @router.get("/jwks.json", status_code=status.HTTP_200_OK)
    async def _jwks() -> JWKSet:
        # Workaround to prevent integer kids
        for key in jwks.keys["keys"]:
            key["kid"] = str(key["kid"])

        return jwks.keys

    return router
