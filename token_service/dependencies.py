"""FastAPI Dependencies."""

import base64
import logging
from functools import wraps
from types import MethodType
from typing import Annotated
from urllib.parse import unquote

import requests
from attrs import define, field
from authlib.integrations.starlette_client import OAuth, StarletteOAuth2App
from fastapi import (
    APIRouter,
    FastAPI,
    Header,
    HTTPException,
    Request,
    Response,
    status,
)
from fastapi.responses import RedirectResponse
from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import KeySet
from starlette.middleware.sessions import SessionMiddleware

from .auth.kerberos import (
    KerberosAcceptor,
    KerberosAuthError,
    KerberosConfig,
    KerberosUnavailableError,
)
from .models import AdminRole, AuthType, JWTConfig, User
from .service.uow import BaseUOW
from .services import (
    NotFound,
    authenticate_admin_token,
    authenticated,
    create_jwt_from_token,
    get_user,
)
from .utils import local_username, timed_lru_cache

logger = logging.getLogger(__name__)


@define(frozen=True)
class TokenCredentials:
    """Authenticated token credentials with JWT and token ID."""

    jwt: str
    token_id: str


@define
class TokenAuthenticator:
    """Performs token authentication."""

    UOW: BaseUOW
    jwt_config: JWTConfig

    def __hash__(self):
        return hash(self.__class__.__name__)

    async def __call__(self, x_token: Annotated[str, Header()]) -> TokenCredentials:
        """Performs token authentication and returns jwt and token ID."""
        with self.UOW() as uow:
            if not authenticated(uow, x_token):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid Token",
                )
            try:
                # Extract token_id from x_token (format: "token_id.plain_value")
                token_id = x_token.split(".")[0]

                jwt_value = create_jwt_from_token(
                    uow,
                    token_id,
                    self.jwt_config,
                )
            except KeyError:
                raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR)

            return TokenCredentials(jwt=jwt_value, token_id=token_id)


@define
class AdminTokenAuthenticator:
    """Performs Admin Token Authentication."""

    UOW: BaseUOW

    def __hash__(self):
        return hash(self.__class__.__name__)

    async def __call__(self, x_token: Annotated[str, Header()]) -> str:
        """Performs admin token authentication."""
        with self.UOW() as uow:
            admin_token = authenticate_admin_token(uow, x_token)
            if not admin_token:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid Token",
                )
            return admin_token


@define
class AuthenticatorFactoryException(Exception):
    """AuthenticatorFactory base exception."""

    msg: str


@define
class AuthenticatorNotFound(AuthenticatorFactoryException):
    """Authenticator not found exception."""


@define
class BaseUserAuthDependency:
    UOW: BaseUOW
    config: dict

    def __call__(*args, **kwargs) -> User:
        raise NotImplementedError()

    def setup(self, app: FastAPI) -> None:
        """Apply additional setup required for the authenticator to work.

        This hook allows for configuring middleware, routing or exception handlers
        that cannot otherwise be performed on initializing the class.
        """


@define
class AuthenticatorFactory:
    """Factory for creating Authenticators."""

    authenticators: dict = field()

    @authenticators.default
    def _authenticators(self):
        return {
            "base_auth": BaseUserAuthDependency,
            "authlib_oidc": AuthLibOIDCAuthenticator,
            "local_dev": LocalDevAuthenticator,
            "user_jwt": UserJWTAuthenticator,  # Matches AUTH.user_jwt config section
        }

    def make_authenticator(self, uow, config):
        """Initialize authenticator by name."""
        authenticator = config["auth_name"]
        return self.authenticators[authenticator](UOW=uow, config=config[authenticator])


@define
class AuthLibOIDCAuthenticator(BaseUserAuthDependency):
    UOW: BaseUOW
    config: dict
    oauth_client: StarletteOAuth2App = field()
    url: str = field()
    redirect_uri: str = field()

    def __hash__(self):
        return hash(self.__class__.__name__)

    @oauth_client.default
    def _oauth_client(self):
        oauth = OAuth()
        oauth.register(
            name=self.config["strategy_name"],
            client_id=self.config["client_id"],
            client_secret=self.config["client_secret"],
            server_metadata_url=self.config["discovery_url"],
            client_kwargs=self.config.get(
                "client_kwargs",
                {"scope": "openid email profile"},
            ),
        )
        return oauth.create_client(self.config["strategy_name"])

    @url.default
    def _url(self):
        return self.config["url"]

    @redirect_uri.default
    def _redirect_uri(self):
        return f"{self.url}{self.config['redirect_uri']}"

    async def __call__(self, request: Request) -> User:
        session_user = request.session.get("user")
        x_target = request.headers.get("X-Target", "")
        next_url = ""
        if x_target:
            next_url = x_target
        else:
            path = request.scope["route"].path
            next_url = f"{self.url}{path}"

        if not session_user:
            raise HTTPException(
                status_code=status.HTTP_307_TEMPORARY_REDIRECT,
                headers={"Location": f"{self.url}/auth/login?next={next_url}"},
            )
        with self.UOW() as uow:
            try:
                return get_user(uow, session_user["sub"])
            except NotFound as e:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail=e,
                )

    def make_router(self) -> APIRouter:
        router = APIRouter(
            prefix="/auth",
            tags=["auth"],
        )

        @router.get("/login")
        async def login(request: Request):
            next_url = request.query_params.get("next", "/")
            # Store "next" in the session so it's available after the callback
            request.session["next"] = unquote(next_url)
            return await self.oauth_client.authorize_redirect(
                request, self.redirect_uri
            )

        @router.get("/callback", status_code=status.HTTP_200_OK)
        async def auth_callback(request: Request):
            token = await self.oauth_client.authorize_access_token(request)
            user_info = token["userinfo"]
            request.session["user"] = dict(user_info)
            next_url = request.session.pop("next", "/")
            return RedirectResponse(url=next_url)

        return router

    def setup(self, app: FastAPI) -> None:
        # only OIDC needs session-based state
        session_config = self.config.get("session_config", {})
        if session_config:
            app.add_middleware(SessionMiddleware, **session_config)

        auth_router = self.make_router()
        if auth_router:
            app.include_router(auth_router)


@define
class LocalDevAuthenticator(BaseUserAuthDependency):
    """Authenticates every request as the local machine user.

    FOR LOCAL DEVELOPMENT ONLY. This performs no authentication whatsoever.
    It presents no credential requirement and hands back a user record. It
    exists because the shipped default (`base_auth`) cannot authenticate at
    all, which leaves every user-auth endpoint unreachable on a dev box.

    The user must already exist; seed it with:
        wormhole_token_service seed-dev-user
    """

    UOW: BaseUOW
    config: dict
    uid: str = field()

    def __hash__(self):
        return hash(self.__class__.__name__)

    @uid.default
    def _uid(self):
        return self.config.get("uid") or local_username()

    async def __call__(self) -> User:
        """Return the configured local user, ignoring all request state.

        Deliberately takes no parameters: FastAPI builds its request contract
        from this signature, so an empty one means no header, cookie or query
        parameter is required of the caller.
        """

        with self.UOW() as uow:
            try:
                return get_user(uow, self.uid)
            except NotFound:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail=(
                        f"Local dev user {self.uid!r} is not seeded. "
                        f"Run: wormhole_token_service seed-dev-user"
                    ),
                )

    def setup(self, app: FastAPI) -> None:
        logger.warning(
            f"AUTH IS DISABLED: every request authenticates as {self.uid!r} via "
            "LocalDevAuthenticator. Never enable auth_name='local_dev' "
            "outside local development."
        )


def require_admin(user_auth: BaseUserAuthDependency) -> User:
    @wraps(user_auth)
    async def wrapper(*args, **kwargs) -> User:
        user = await user_auth(*args, **kwargs)
        if not user.is_admin:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN)
        return user

    return wrapper


def require_admin_impersonation_role(admin_token_auth: AdminTokenAuthenticator):
    @wraps(admin_token_auth)
    async def wrapper(*args, **kwargs):
        admin_token = await admin_token_auth(*args, **kwargs)
        if admin_token.role not in (AdminRole.IMPERSONATION, AdminRole.ANY):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN)

    return wrapper


def require_admin_identity_role(admin_token_auth: AdminTokenAuthenticator):
    @wraps(admin_token_auth)
    async def wrapper(*args, **kwargs):
        admin_token = await admin_token_auth(*args, **kwargs)
        if admin_token.role not in (AdminRole.IDENTITY, AdminRole.ANY):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN)

    return wrapper


@define(slots=False)
class BaseJWTAuthenticator:
    """Base class for JWT authentication.

    Handles core JWT validation logic including JWKS fetching, caching,
    signature verification, and claims validation. Subclasses override
    __call__() to transform validated claims into domain objects.
    """

    config: dict
    jwks_url: str = field(kw_only=True)
    jwks_cache_ttl: int = field(kw_only=True)
    leeway: int = field(kw_only=True)
    claims_registry: jwt.JWTClaimsRegistry = field(kw_only=True)

    def __hash__(self):
        return hash(self.__class__.__name__)

    @jwks_url.default
    def _jwks_url(self):
        return self.config["jwks_url"]

    @jwks_cache_ttl.default
    def _jwks_cache_ttl(self):
        """Cache lifetime in seconds."""
        return self.config.get("jwks_cache_ttl", 300)

    @leeway.default
    def _leeway(self):
        return self.config.get("leeway", 43_200)

    @claims_registry.default
    def _claims_registry(self):
        """Build claims registry with optional aud/iss validation.

        Checks config for 'issuer' and 'audience' to enable validation.
        This allows different authenticator instances to have different
        validation requirements (e.g., strict for oauth2-proxy, relaxed for users).
        """
        options = {"sub": {"essential": True}, "leeway": self.leeway}

        # Optional issuer validation
        if iss := self.config.get("issuer"):
            options["iss"] = {"essential": True, "value": iss}

        # Optional audience validation (can be string or list)
        if aud := self.config.get("audience"):
            options["aud"] = {
                "essential": True,
                "values": aud if isinstance(aud, list) else [aud],
            }

        return jwt.JWTClaimsRegistry(**options)

    def __attrs_post_init__(self):
        """Attrs post init.

        Wrap the existing get_jwks method in a timed cache
        """
        # Use the subclass name for the cache key
        wrapped = MethodType(
            timed_lru_cache(self.jwks_cache_ttl)(self.__class__.get_jwks), self
        )
        object.__setattr__(self, "get_jwks", wrapped)

    def get_jwks(self) -> KeySet:
        """Fetch JWKS from remote URL.

        This method is wrapped with a timed LRU cache in __attrs_post_init__.

        Raises:
            HTTPException: 503 if JWKS fetch times out or fails
        """
        # TODO make timeout configurable
        try:
            resp = requests.get(f"{self.jwks_url}", timeout=5)
            resp.raise_for_status()
        except (requests.exceptions.Timeout, requests.exceptions.ConnectionError) as e:
            logger.error(
                f"Timeout or connection error fetching JWKS from {self.jwks_url}: {e}"
            )
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Unable to fetch JWKS for token validation",
            )
        except requests.exceptions.HTTPError as e:
            logger.error(f"HTTP error fetching jwks.json from {self.jwks_url}: {e}")
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="JWKS service unavailable",
            )

        return KeySet.import_key_set(resp.json())

    def _validate_jwt(self, token_string: str) -> dict:
        """Validate JWT and return claims dict.

        Args:
            token_string: Raw JWT string

        Returns:
            Validated claims dictionary

        Raises:
            HTTPException: 401 if JWT is invalid, expired, bad signature, or claims fail
        """
        try:
            token = jwt.decode(token_string, self.get_jwks())
            self.claims_registry.validate(token.claims)
            return token.claims
        except JoseError as e:
            logger.info(f"JWT validation failed: {e}")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired token",
            )


@define(slots=False)
class UserJWTAuthenticator(BaseJWTAuthenticator, BaseUserAuthDependency):
    """JWT authenticator that returns User objects.

    Validates JWTs and transforms claims into User domain objects by
    looking up the user in the database via the 'sub' claim.

    Compatible with BaseUserAuthDependency for use in AuthenticatorFactory.

    Can use either remote JWKS (via get_jwks) or in-memory JWKS (via jwks parameter).
    In-memory JWKS avoids deadlock when validating self-issued tokens.

    The JWT is read from the request header named by `header` in the config.
    """

    UOW: BaseUOW
    jwks: KeySet = field(default=None, kw_only=True)
    header: str = field(kw_only=True)

    @header.default
    def _header(self):
        return self.config.get("header", "x-token")

    def __hash__(self):
        return hash(self.__class__.__name__)

    def get_jwks(self) -> KeySet:
        """Get JWKS - use in-memory jwks if provided, otherwise fetch remotely.

        When validating self-issued tokens, pass jwks to avoid deadlock
        in single-worker deployments (service can't respond to its own
        HTTP request while blocked waiting).
        """
        if self.jwks is not None:
            return self.jwks
        # Fall back to parent's remote fetch
        return super().get_jwks()

    async def __call__(self, request: Request) -> User:
        """Performs JWT authentication and returns User.

        Args:
            request: Request carrying the JWT in the configured header

        Returns:
            Authenticated User object

        Raises:
            HTTPException: If authentication fails
        """
        token = request.headers.get(self.header)
        if not token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Missing JWT in {self.header} header",
            )

        claims = self._validate_jwt(token)

        with self.UOW() as uow:
            try:
                return get_user(uow, claims["sub"])
            except NotFound:
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)

    def setup(self, app: FastAPI) -> None:
        """No setup needed for JWT auth (no middleware or routes required)."""


@define(slots=False)
class SessionJWTAuthenticator(UserJWTAuthenticator):
    """UserJWTAuthenticator that only accepts JWTs issued for a login session.

    Use for operations an access token must not perform, such as creating or
    attesting tokens. JWTs without an `auth_type` claim are refused.
    """

    def __hash__(self):
        return hash(self.__class__.__name__)

    def _validate_jwt(self, token_string: str) -> dict:
        claims = super()._validate_jwt(token_string)
        if claims.get("auth_type") != AuthType.SESSION:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="This operation requires a login session",
            )
        return claims


@define(slots=False)
class KerberosAuthenticator(BaseUserAuthDependency):
    """Turns an RFC 4559 `Negotiate` exchange into a `User`.

    This is deliberately **not** an `AuthenticatorFactory` entry. The factory
    picks exactly one authenticator for the whole app; Kerberos is an
    additional auth path mounted alongside it, not a replacement for it.
    """

    UOW: BaseUOW
    config: dict
    acceptor: KerberosAcceptor = field()

    def __hash__(self):
        return hash(self.__class__.__name__)

    @acceptor.default
    def _acceptor(self):
        return KerberosAcceptor(KerberosConfig.from_mapping(self.config))

    def __attrs_post_init__(self):
        # Export keytab/krb5_config as KRB5_KTNAME/KRB5_CONFIG for the krb5 library.
        self.acceptor.config.apply_to_environment()

    def _unauthorized_error(self, token: bytes | None = None) -> HTTPException:
        value = "Negotiate"
        if token:
            value = f"Negotiate {base64.b64encode(token).decode()}"
        return HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Kerberos authentication required",
            headers={"WWW-Authenticate": value},
        )

    async def __call__(
        self,
        response: Response,
        authorization: Annotated[str | None, Header()] = None,
    ) -> User:
        if not authorization:
            raise self._unauthorized_error()

        scheme, _, payload = authorization.partition(" ")
        if scheme.lower() != "negotiate" or not payload:
            raise self._unauthorized_error()

        try:
            client_token = base64.b64decode(payload, validate=True)
        except (ValueError, TypeError):
            raise self._unauthorized_error()

        try:
            result = self.acceptor.step(client_token)
        except KerberosAuthError:
            raise self._unauthorized_error()
        except KerberosUnavailableError:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Kerberos authentication unavailable",
            )

        if not result.complete:
            raise self._unauthorized_error(result.token)

        try:
            uid = self.acceptor.principal_to_uid(result.principal)
        except KerberosAuthError:
            raise self._unauthorized_error()

        if result.token:
            response.headers["WWW-Authenticate"] = (
                f"Negotiate {base64.b64encode(result.token).decode()}"
            )

        with self.UOW() as uow:
            try:
                return get_user(uow, uid)
            except NotFound:
                logger.warning(f"No seeded User for Kerberos uid {uid!r}")
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)
