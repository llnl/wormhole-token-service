import json

import uvicorn
from attrs import define, field
from fastapi import APIRouter
from fastapi.openapi.utils import get_openapi
from fastapi_offline import FastAPIOffline
from joserfc.jwk import KeySet

from token_service import __version__

from .dependencies import (
    AdminTokenAuthenticator,
    AuthenticatorFactory,
    SessionJWTAuthenticator,
    TokenAuthenticator,
    UserJWTAuthenticator,
)
from .internal.groups import make_router as make_admin_group_router
from .internal.tokens import make_router as make_admin_token_router
from .internal.users import make_router as make_admin_user_router
from .models import JWTConfig
from .routers.config import make_router as make_config_router
from .routers.mfa import make_router as make_mfa_router
from .routers.tokens import make_router as make_token_router
from .routers.well_known import make_router as make_well_known_router
from .service.uow import make_sql_uow
from .store.orm import make_engine


@define
class Endpoint:
    current_version: str
    router: APIRouter
    public: bool = field(default=True)
    prefix: str = field(default="/api")
    versions: list = field(factory=lambda: ["stable", "latest"])


def bind_endpoint(app, endpoint, prefix, tags):
    app.include_router(
        endpoint.router, include_in_schema=endpoint.public, prefix=prefix, tags=tags
    )


def bind_endpoints(app, endpoints):
    for ep in endpoints:
        # Only apply versioning to routes with defined versions
        if ep.versions:
            for version in ep.versions:
                if version == "stable":
                    prefix = f"{ep.prefix}/{ep.current_version}"
                    tags = [ep.current_version]
                else:
                    prefix = f"{ep.prefix}/{version}"
                    tags = [version]

                bind_endpoint(app, ep, prefix, tags)
        else:
            bind_endpoint(app, ep, "", [])


def make_app(config: dict) -> FastAPIOffline:
    # set up uow
    engine = make_engine(config.get("DB"))
    UOW = make_sql_uow(engine)

    # init deps
    auth_config = config.get("AUTH", {})
    token_config = config.get("TOKEN")

    jwt_config = JWTConfig(auth_config["jwt"])
    token_auth = TokenAuthenticator(UOW, jwt_config)

    # Main authenticator - configurable via auth_config["auth_name"]
    # If it's user_jwt, pass jwks to avoid self-referential HTTP deadlock
    authenticator_factory = AuthenticatorFactory()
    auth_name = auth_config.get("auth_name", "authlib_oidc")
    if auth_name == "user_jwt":
        # Use in-memory JWKS for self-issued tokens (avoids HTTP deadlock)
        jwks = KeySet.import_key_set(jwt_config.jwks.keys)
        auth = UserJWTAuthenticator(config=auth_config["user_jwt"], UOW=UOW, jwks=jwks)
        session_auth = SessionJWTAuthenticator(
            config=auth_config["user_jwt"], UOW=UOW, jwks=jwks
        )
    else:
        # Use factory for other auth types
        auth = authenticator_factory.make_authenticator(UOW, auth_config)
        # These only ever authenticate an interactive login
        session_auth = auth

    # JWT authenticator for /mfa/jwt endpoint (always validates oauth2-proxy JWTs)
    oauth_jwt_config = auth_config["oauth_jwt"]
    oauth_jwt_auth = UserJWTAuthenticator(config=oauth_jwt_config, UOW=UOW)

    admin_token_auth = AdminTokenAuthenticator(UOW)

    root_path = config.get("ROOT_PATH", "")
    app = FastAPIOffline(root_path=root_path)

    # import routers
    api_version = config["API_VERSION"]
    endpoints = [
        Endpoint(
            api_version,
            make_admin_user_router(UOW, session_auth, admin_token_auth),
            False,
        ),
        Endpoint(api_version, make_admin_group_router(UOW, admin_token_auth), False),
        Endpoint(
            api_version,
            make_admin_token_router(UOW, session_auth, admin_token_auth, token_config),
            False,
        ),
        Endpoint(
            api_version,
            make_token_router(UOW, auth, session_auth, token_auth, token_config),
        ),
        Endpoint(
            api_version, make_well_known_router(jwt_config.jwks), prefix="", versions=[]
        ),
        Endpoint(
            api_version, make_mfa_router(UOW, oauth_jwt_auth, jwt_config, token_config)
        ),
        Endpoint(api_version, make_config_router(auth, config)),
    ]

    # Mounted only when configured
    krb_config = auth_config.get("kerberos", {})
    if krb_config.get("enabled") is True:
        from .dependencies import KerberosAuthenticator
        from .routers.krb import make_krb_router

        endpoints.append(
            Endpoint(
                api_version,
                make_krb_router(
                    UOW, KerberosAuthenticator(UOW, krb_config), token_config
                ),
            )
        )

    bind_endpoints(app, endpoints)

    # Add middleware if needed
    auth.setup(app)

    return app


def make_server(config: dict) -> uvicorn.Server:
    app = make_app(config)
    # TODO: abstract data type for config
    server_config = config.get("SERVER", {})

    uvicorn_config = uvicorn.Config(app, **server_config)
    return uvicorn.Server(uvicorn_config)


def custom_spec_generator(app) -> str:
    if app.openapi_schema:
        return app.openapi_schema

    openapi_schema = get_openapi(
        title="Token Service",
        version=__version__,
        summary="OpenAPI Spec for Token Service",
        description="Defines token auth, oidc auth and jwks validation endpoints",
        routes=app.routes,
    )

    return openapi_schema


def generate_openapi_spec(config: dict) -> str:
    app = make_app(config)
    schema = custom_spec_generator(app)

    with open("openapi.json", "w") as fh:
        fh.write(json.dumps(schema, indent=2))
