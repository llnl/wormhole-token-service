import asyncio
import base64
import inspect
import json
from unittest import mock

import pytest
import requests
from fastapi import HTTPException, Response, status
from joserfc import jwt
from joserfc.jws import JWSRegistry

from tests.helpers.fake_deps import fake_handshake
from token_service.dependencies import (
    AuthenticatorFactory,
    LocalDevAuthenticator,
    UserJWTAuthenticator,
    require_admin,
)

# Treat unawaited coroutine warnings as errors for this file
pytestmark = pytest.mark.filterwarnings(
    "error:coroutine.*was never awaited:RuntimeWarning"
)


@pytest.fixture(scope="session")
def oauth_jwt_config(config):
    return config["AUTH"]["oauth_jwt"]


@pytest.fixture
def a_jwks_response(jwt_config):
    resp = requests.Response()
    resp.status_code = 200
    resp._content = json.dumps(jwt_config.jwks.keys).encode()
    return resp


@pytest.mark.asyncio
async def test_require_admin(a_persisted_admin_user):
    # Setup
    stub_user_auth = mock.AsyncMock(return_value=a_persisted_admin_user)
    wrapped = require_admin(stub_user_auth)

    # Execute
    user = await wrapped()

    # Verify
    assert user is a_persisted_admin_user
    assert stub_user_auth.await_count == 1
    assert inspect.iscoroutinefunction(wrapped)


@pytest.mark.asyncio
async def test_require_admin_fails_when_not_admin(a_persisted_user):
    # Setup
    stub_user_auth = mock.AsyncMock(return_value=a_persisted_user)
    wrapped = require_admin(stub_user_auth)

    # Execute and Verify
    with pytest.raises(HTTPException):
        await wrapped()
    assert stub_user_auth.await_count == 1
    assert inspect.iscoroutinefunction(wrapped)


@pytest.mark.asyncio
async def test_local_dev_authenticator_returns_configured_user(UOW, a_persisted_user):
    # Setup
    auth = LocalDevAuthenticator(UOW, {"uid": a_persisted_user.uid})

    # Execute
    user = await auth()

    # Verify
    assert user.uid == a_persisted_user.uid


@pytest.mark.asyncio
async def test_local_dev_authenticator_defaults_to_local_username(UOW):
    # Setup
    with mock.patch(
        "token_service.dependencies.local_username", return_value="machine_user"
    ):
        auth = LocalDevAuthenticator(UOW, {})

    # Verify
    assert auth.uid == "machine_user"


@pytest.mark.asyncio
async def test_local_dev_authenticator_401s_when_user_not_seeded(UOW):
    # Setup
    auth = LocalDevAuthenticator(UOW, {"uid": "never_seeded"})

    # Execute and Verify
    with pytest.raises(HTTPException) as excinfo:
        await auth()
    assert "seed-dev-user" in str(excinfo.value.detail)


@pytest.mark.asyncio
async def test_local_dev_authenticator_takes_no_request_parameters(UOW):
    """FastAPI derives the request contract from __call__'s signature.

    An empty signature is what makes the endpoint require no credential; if a
    parameter ever creeps in, callers start getting 422s.
    """

    auth = LocalDevAuthenticator(UOW, {"uid": "whoever"})
    params = inspect.signature(auth.__call__).parameters

    assert not params


def test_local_dev_authenticator_is_hashable(UOW):
    """FastAPI hashes dependency callables; @define would otherwise break it."""

    assert hash(LocalDevAuthenticator(UOW, {"uid": "whoever"}))


def test_local_dev_is_registered_with_the_factory(config):
    """Registration plus a matching config table.

    make_authenticator does config[auth_name], so a registered authenticator
    with no settings.toml section of the same name is a startup KeyError.

    NOTE: asserts on the registry rather than calling make_authenticator,
    because tests/e2e/conftest.py patches that method for the whole session.
    """

    assert AuthenticatorFactory().authenticators["local_dev"] is LocalDevAuthenticator
    assert "local_dev" in config["AUTH"]


@pytest.mark.asyncio
async def test_user_jwt_authenticator(
    UOW, a_persisted_user, oauth_jwt_config, jwt_config, a_jwks_response, a_jwt
):
    """Test UserJWTAuthenticator returns User object for valid JWT."""
    # Setup/Execute
    with mock.patch("token_service.dependencies.requests") as mock_requests:
        mock_requests.get.return_value = a_jwks_response
        jwt_auth = UserJWTAuthenticator(config=oauth_jwt_config, UOW=UOW)
        user = await jwt_auth(a_jwt)

    # Verify
    assert user
    assert user.uid == a_persisted_user.uid


@pytest.mark.asyncio
async def test_user_jwt_authenticator_caches_jwks_call(
    UOW, a_persisted_user, oauth_jwt_config, jwt_config, a_jwks_response, a_jwt
):
    """Test UserJWTAuthenticator caches JWKS fetches."""
    # Setup/Execute
    with mock.patch("token_service.dependencies.requests") as mock_requests:
        mock_requests.get.return_value = a_jwks_response
        jwt_auth = UserJWTAuthenticator(config=oauth_jwt_config, UOW=UOW)
        await jwt_auth(a_jwt)
        assert mock_requests.get.call_count == 1

        await jwt_auth(a_jwt)
        # Call count should still be 1 because of the cache
        assert mock_requests.get.call_count == 1


@pytest.mark.asyncio
async def test_user_jwt_authenticator_jwks_cache_expires_after_duration(
    UOW, a_persisted_user, oauth_jwt_config, jwt_config, a_jwks_response, a_jwt
):
    """Test UserJWTAuthenticator cache expiration."""
    # Setup/Execute
    with mock.patch("token_service.dependencies.requests") as mock_requests:
        ttl = 0.2
        mock_requests.get.return_value = a_jwks_response
        config = {**oauth_jwt_config, "jwks_cache_ttl": ttl}
        jwt_auth = UserJWTAuthenticator(config=config, UOW=UOW)
        await jwt_auth(a_jwt)
        assert mock_requests.get.call_count == 1

        await asyncio.sleep(ttl)
        await jwt_auth(a_jwt)
        assert mock_requests.get.call_count == 2


@pytest.mark.asyncio
async def test_user_jwt_authenticator_raises_401_when_user_not_found(
    UOW, oauth_jwt_config, jwt_config, a_jwks_response, a_jwt
):
    """Test UserJWTAuthenticator raises 401 when user doesn't exist in DB."""
    # Setup
    with mock.patch("token_service.dependencies.requests") as mock_requests:
        mock_requests.get.return_value = a_jwks_response
        jwt_auth = UserJWTAuthenticator(config=oauth_jwt_config, UOW=UOW)

        with mock.patch("token_service.dependencies.get_user") as mock_get_user:
            from token_service.services import NotFound

            mock_get_user.side_effect = NotFound("User not found")

            # Execute and Verify
            with pytest.raises(HTTPException) as excinfo:
                await jwt_auth(a_jwt)
            assert excinfo.value.status_code == status.HTTP_401_UNAUTHORIZED


@pytest.mark.asyncio
async def test_user_jwt_authenticator_raises_401_on_invalid_jwt(
    UOW, oauth_jwt_config, jwt_config, a_jwks_response
):
    """Test UserJWTAuthenticator raises 401 for invalid JWT."""
    # Setup
    with mock.patch("token_service.dependencies.requests") as mock_requests:
        mock_requests.get.return_value = a_jwks_response
        jwt_auth = UserJWTAuthenticator(config=oauth_jwt_config, UOW=UOW)

        # Execute and Verify
        with pytest.raises(HTTPException) as excinfo:
            await jwt_auth("invalid.jwt.token")
        assert excinfo.value.status_code == status.HTTP_401_UNAUTHORIZED


@pytest.mark.asyncio
async def test_user_jwt_authenticator_raises_401_on_expired_token(
    UOW, a_persisted_user, oauth_jwt_config, jwt_config, a_jwks_response
):
    """Test UserJWTAuthenticator raises 401 for expired JWT."""
    # Setup
    with mock.patch("token_service.dependencies.requests") as mock_requests:
        mock_requests.get.return_value = a_jwks_response
        jwt_auth = UserJWTAuthenticator(config=oauth_jwt_config, UOW=UOW)

        # Mock jwt.decode to raise ExpiredTokenError
        with mock.patch("token_service.dependencies.jwt.decode") as mock_decode:
            from joserfc.errors import ExpiredTokenError

            mock_decode.side_effect = ExpiredTokenError("Token expired")

            # Execute and Verify
            with pytest.raises(HTTPException) as excinfo:
                await jwt_auth("some.expired.jwt")
            assert excinfo.value.status_code == status.HTTP_401_UNAUTHORIZED


@pytest.mark.asyncio
async def test_user_jwt_authenticator_raises_401_on_bad_signature(
    UOW, a_persisted_user, oauth_jwt_config, jwt_config, a_jwks_response
):
    """Test UserJWTAuthenticator raises 401 for JWT with bad signature."""
    # Setup
    with mock.patch("token_service.dependencies.requests") as mock_requests:
        mock_requests.get.return_value = a_jwks_response
        jwt_auth = UserJWTAuthenticator(config=oauth_jwt_config, UOW=UOW)

        # Mock jwt.decode to raise BadSignatureError
        with mock.patch("token_service.dependencies.jwt.decode") as mock_decode:
            from joserfc.errors import BadSignatureError

            mock_decode.side_effect = BadSignatureError("Invalid signature")

            # Execute and Verify
            with pytest.raises(HTTPException) as excinfo:
                await jwt_auth("some.bad.signature.jwt")
            assert excinfo.value.status_code == status.HTTP_401_UNAUTHORIZED


def make_jwt_with_extra_header(jwt_config, a_persisted_user, **extra_header):
    """Sign a JWT whose header carries provider-specific parameters.

    joserfc checks headers on encode too, so this relaxes that to mint the
    token the way a provider would; the decode side under test stays strict.
    """
    header = {"alg": jwt_config.alg, "kid": jwt_config.active_kid, **extra_header}
    return jwt.encode(
        header,
        {"sub": a_persisted_user.uid},
        jwt_config.signing_secret,
        registry=JWSRegistry(strict_check_header=False),
    )


@pytest.mark.asyncio
async def test_user_jwt_authenticator_accepts_configured_extra_header(
    UOW, a_persisted_user, oauth_jwt_config, jwt_config, a_jwks_response
):
    """Test UserJWTAuthenticator accepts header parameters in extra_headers."""
    # Setup - PingFederate access tokens carry a `pi.atm` header parameter
    config = {**oauth_jwt_config, "extra_headers": ["pi.atm"]}
    a_jwt = make_jwt_with_extra_header(
        jwt_config, a_persisted_user, **{"pi.atm": "abc"}
    )

    with mock.patch("token_service.dependencies.requests") as mock_requests:
        mock_requests.get.return_value = a_jwks_response
        jwt_auth = UserJWTAuthenticator(config=config, UOW=UOW)

        # Execute
        user = await jwt_auth(a_jwt)

    # Verify
    assert user.uid == a_persisted_user.uid


@pytest.mark.asyncio
async def test_user_jwt_authenticator_raises_401_on_unknown_header(
    UOW, a_persisted_user, oauth_jwt_config, jwt_config, a_jwks_response
):
    """Test UserJWTAuthenticator rejects header parameters not in extra_headers."""
    # Setup
    config = {**oauth_jwt_config, "extra_headers": ["pi.atm"]}
    a_jwt = make_jwt_with_extra_header(jwt_config, a_persisted_user, unknown="abc")

    with mock.patch("token_service.dependencies.requests") as mock_requests:
        mock_requests.get.return_value = a_jwks_response
        jwt_auth = UserJWTAuthenticator(config=config, UOW=UOW)

        # Execute and Verify
        with pytest.raises(HTTPException) as excinfo:
            await jwt_auth(a_jwt)
        assert excinfo.value.status_code == status.HTTP_401_UNAUTHORIZED


def test_user_jwt_authenticator_created_from_config(config, UOW):
    """Test UserJWTAuthenticator can be created from config settings."""
    # Setup - pull config directly (factory may be patched in e2e)
    jwt_config = config["AUTH"]["user_jwt"]

    # Execute - instantiate directly from config
    authenticator = UserJWTAuthenticator(config=jwt_config, UOW=UOW)

    # Verify
    assert authenticator.UOW is UOW
    assert authenticator.config == jwt_config
    assert authenticator.jwks_url == jwt_config["jwks_url"]
    assert authenticator.jwks_cache_ttl == jwt_config["jwks_cache_ttl"]
    assert authenticator.leeway == jwt_config["leeway"]


def test_user_jwt_authenticator_is_registered_in_factory():
    """Test UserJWTAuthenticator is registered in the factory."""
    factory = AuthenticatorFactory()
    assert "user_jwt" in factory.authenticators
    assert factory.authenticators["user_jwt"] is UserJWTAuthenticator


def test_user_jwt_is_registered_with_the_factory(config):
    """Registration plus a matching config table.

    make_authenticator does config[auth_name], so a registered authenticator
    with no settings.toml section of the same name is a startup KeyError.
    """
    assert "user_jwt" in config["AUTH"]


@pytest.mark.asyncio
async def test_user_jwt_authenticator_validates_issuer(
    UOW, a_persisted_user, oauth_jwt_config, a_jwks_response
):
    """Test UserJWTAuthenticator validates issuer claim when configured."""
    # Setup
    config_with_issuer = {**oauth_jwt_config, "issuer": "https://expected-issuer.com"}

    with mock.patch("token_service.dependencies.requests") as mock_requests:
        mock_requests.get.return_value = a_jwks_response
        jwt_auth = UserJWTAuthenticator(config=config_with_issuer, UOW=UOW)

        # Mock JWT with wrong issuer
        with mock.patch("token_service.dependencies.jwt.decode") as mock_decode:
            mock_token = mock.MagicMock()
            mock_token.claims = {
                "sub": a_persisted_user.uid,
                "iss": "https://wrong-issuer.com",  # Wrong issuer
            }
            mock_decode.return_value = mock_token

            # Execute and Verify
            with pytest.raises(HTTPException) as excinfo:
                await jwt_auth("some.jwt.token")
            assert excinfo.value.status_code == status.HTTP_401_UNAUTHORIZED


@pytest.mark.asyncio
async def test_user_jwt_authenticator_accepts_valid_issuer(
    UOW, a_persisted_user, oauth_jwt_config, a_jwks_response
):
    """Test UserJWTAuthenticator accepts JWT with correct issuer."""
    # Setup
    config_with_issuer = {**oauth_jwt_config, "issuer": "https://expected-issuer.com"}

    with mock.patch("token_service.dependencies.requests") as mock_requests:
        mock_requests.get.return_value = a_jwks_response
        jwt_auth = UserJWTAuthenticator(config=config_with_issuer, UOW=UOW)

        # Mock JWT with correct issuer
        with mock.patch("token_service.dependencies.jwt.decode") as mock_decode:
            mock_token = mock.MagicMock()
            mock_token.claims = {
                "sub": a_persisted_user.uid,
                "iss": "https://expected-issuer.com",  # Correct issuer
            }
            mock_decode.return_value = mock_token

            with mock.patch.object(jwt_auth.claims_registry, "validate"):
                # Execute
                user = await jwt_auth("some.jwt.token")
                assert user.uid == a_persisted_user.uid


@pytest.mark.asyncio
async def test_user_jwt_authenticator_validates_audience(
    UOW, a_persisted_user, oauth_jwt_config, a_jwks_response
):
    """Test UserJWTAuthenticator validates audience claim when configured."""
    # Setup
    config_with_aud = {**oauth_jwt_config, "audience": "wormhole-api"}

    with mock.patch("token_service.dependencies.requests") as mock_requests:
        mock_requests.get.return_value = a_jwks_response
        jwt_auth = UserJWTAuthenticator(config=config_with_aud, UOW=UOW)

        # Mock JWT with wrong audience
        with mock.patch("token_service.dependencies.jwt.decode") as mock_decode:
            mock_token = mock.MagicMock()
            mock_token.claims = {
                "sub": a_persisted_user.uid,
                "aud": "wrong-audience",  # Wrong audience
            }
            mock_decode.return_value = mock_token

            # Execute and Verify
            with pytest.raises(HTTPException) as excinfo:
                await jwt_auth("some.jwt.token")
            assert excinfo.value.status_code == status.HTTP_401_UNAUTHORIZED


@pytest.mark.asyncio
async def test_user_jwt_authenticator_accepts_valid_audience(
    UOW, a_persisted_user, oauth_jwt_config, a_jwks_response
):
    """Test UserJWTAuthenticator accepts JWT with correct audience."""
    # Setup - add audience to config
    config_with_aud = {**oauth_jwt_config, "audience": "wormhole-api"}

    with mock.patch("token_service.dependencies.requests") as mock_requests:
        mock_requests.get.return_value = a_jwks_response
        jwt_auth = UserJWTAuthenticator(config=config_with_aud, UOW=UOW)

        # Mock JWT with correct audience
        with mock.patch("token_service.dependencies.jwt.decode") as mock_decode:
            mock_token = mock.MagicMock()
            mock_token.claims = {
                "sub": a_persisted_user.uid,
                "aud": "wormhole-api",  # Correct audience
            }
            mock_decode.return_value = mock_token

            with mock.patch.object(jwt_auth.claims_registry, "validate"):
                # Execute
                user = await jwt_auth("some.jwt.token")
                assert user.uid == a_persisted_user.uid


@pytest.mark.asyncio
async def test_user_jwt_authenticator_accepts_multiple_audiences(
    UOW, a_persisted_user, oauth_jwt_config, a_jwks_response
):
    """Test UserJWTAuthenticator accepts JWT when audience matches one of multiple."""
    # Setup - add multiple audiences to config
    config_with_aud = {**oauth_jwt_config, "audience": ["api", "web", "mobile"]}

    with mock.patch("token_service.dependencies.requests") as mock_requests:
        mock_requests.get.return_value = a_jwks_response
        jwt_auth = UserJWTAuthenticator(config=config_with_aud, UOW=UOW)

        # Mock JWT with one of the valid audiences
        with mock.patch("token_service.dependencies.jwt.decode") as mock_decode:
            mock_token = mock.MagicMock()
            mock_token.claims = {
                "sub": a_persisted_user.uid,
                "aud": "web",  # Matches one of the audiences
            }
            mock_decode.return_value = mock_token

            with mock.patch.object(jwt_auth.claims_registry, "validate"):
                # Execute
                user = await jwt_auth("some.jwt.token")
                assert user.uid == a_persisted_user.uid


@pytest.mark.asyncio
async def test_user_jwt_authenticator_works_without_issuer_or_audience(
    UOW, a_persisted_user, oauth_jwt_config, a_jwks_response, a_jwt
):
    """Test UserJWTAuthenticator works when issuer/audience not configured."""
    # Setup
    with mock.patch("token_service.dependencies.requests") as mock_requests:
        mock_requests.get.return_value = a_jwks_response
        jwt_auth = UserJWTAuthenticator(config=oauth_jwt_config, UOW=UOW)

        # Execute with real JWT (no iss/aud required)
        user = await jwt_auth(a_jwt)

        # Verify
        assert user.uid == a_persisted_user.uid


@pytest.mark.asyncio
async def test_user_jwt_authenticator_uses_jwks_when_provided(
    UOW, a_persisted_user, oauth_jwt_config, jwt_config, a_jwt
):
    """Test UserJWTAuthenticator uses in-memory JWKS instead of fetching remotely."""
    # Setup
    from joserfc.jwk import KeySet

    jwks = KeySet.import_key_set(jwt_config.jwks.keys)
    jwt_auth = UserJWTAuthenticator(config=oauth_jwt_config, UOW=UOW, jwks=jwks)

    # Execute
    with mock.patch("token_service.dependencies.requests") as mock_requests:
        user = await jwt_auth(a_jwt)

    # Verify
    mock_requests.get.assert_not_called()
    assert user.uid == a_persisted_user.uid


def make_kerberos_authenticator(UOW, **config):
    from token_service.dependencies import KerberosAuthenticator

    defaults = {"enabled": True, "allowed_realms": ["EXAMPLE.GOV"]}
    return KerberosAuthenticator(UOW, {**defaults, **config})


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "header",
    [
        pytest.param(None, id="absent"),
        pytest.param("Bearer sometoken", id="wrong_scheme"),
        pytest.param("Negotiate", id="no_payload"),
        pytest.param("Negotiate !!!not-base64!!!", id="undecodable"),
    ],
)
async def test_unusable_headers_challenge_without_touching_gssapi(UOW, header):
    """A malformed header is rejected before any credential is built.

    Asserting `creds` is never reached also proves a missing keytab cannot turn
    a bad request into a server error.
    """
    auth = make_kerberos_authenticator(UOW)
    response = Response()

    with mock.patch.object(
        type(auth.acceptor), "creds", new_callable=mock.PropertyMock
    ) as creds:
        with pytest.raises(HTTPException) as exc:
            await auth(response, header)

        creds.assert_not_called()

    assert exc.value.status_code == status.HTTP_401_UNAUTHORIZED
    assert exc.value.headers["WWW-Authenticate"].startswith("Negotiate")


@pytest.mark.asyncio
async def test_gsserror_becomes_a_401_not_a_500(UOW):
    """A rejected token must not let GSSError escape as a 500."""

    auth = make_kerberos_authenticator(UOW)
    response = Response()
    ctx = mock.MagicMock()

    with fake_handshake(ctx) as gssapi:
        ctx.step.side_effect = gssapi.exceptions.GSSError("rejected")
        with pytest.raises(HTTPException) as exc:
            await auth(response, "Negotiate Z2FyYmFnZQ==")

    assert exc.value.status_code == status.HTTP_401_UNAUTHORIZED
    assert exc.value.headers["WWW-Authenticate"].startswith("Negotiate")


@pytest.mark.asyncio
async def test_unusable_keytab_is_a_503(UOW):
    """A server-side keytab load error."""

    from token_service.auth.kerberos import KerberosUnavailableError

    auth = make_kerberos_authenticator(UOW)
    response = Response()

    with mock.patch.object(
        type(auth.acceptor), "creds", new_callable=mock.PropertyMock
    ) as creds:
        creds.side_effect = KerberosUnavailableError("no keytab")
        with pytest.raises(HTTPException) as exc:
            await auth(response, "Negotiate Z2FyYmFnZQ==")

    assert exc.value.status_code == status.HTTP_503_SERVICE_UNAVAILABLE


@pytest.mark.asyncio
async def test_incomplete_context_returns_the_continuation_token(UOW):
    """Multi-leg negotiation gets a 401 carrying the next token, not a 403."""

    auth = make_kerberos_authenticator(UOW)
    response = Response()
    ctx = mock.MagicMock()
    ctx.step.return_value = b"continue-me"
    ctx.complete = False

    with fake_handshake(ctx), pytest.raises(HTTPException) as exc:
        await auth(response, "Negotiate Z2FyYmFnZQ==")

    assert exc.value.status_code == status.HTTP_401_UNAUTHORIZED
    expected = base64.b64encode(b"continue-me").decode()
    assert exc.value.headers["WWW-Authenticate"] == f"Negotiate {expected}"


@pytest.mark.asyncio
async def test_completed_handshake_returns_the_seeded_user(UOW, a_persisted_user):
    """The happy path maps the principal onto an existing User row."""

    auth = make_kerberos_authenticator(UOW)
    response = Response()
    ctx = mock.MagicMock()
    ctx.step.return_value = b"server-token"
    ctx.complete = True
    ctx.initiator_name = f"{a_persisted_user.uid}@EXAMPLE.GOV"

    with fake_handshake(ctx):
        user = await auth(response, "Negotiate Z2FyYmFnZQ==")

    assert user.uid == a_persisted_user.uid
    expected = base64.b64encode(b"server-token").decode()
    assert response.headers["WWW-Authenticate"] == f"Negotiate {expected}"


@pytest.mark.asyncio
async def test_unseeded_principal_is_401_not_auto_provisioned(UOW):
    """An unknown uid is a 401, matching every other authenticator."""

    auth = make_kerberos_authenticator(UOW)
    response = Response()
    ctx = mock.MagicMock()
    ctx.step.return_value = b""
    ctx.complete = True
    ctx.initiator_name = "nobody-here@EXAMPLE.GOV"

    with fake_handshake(ctx), pytest.raises(HTTPException) as exc:
        await auth(response, "Negotiate Z2FyYmFnZQ==")

    assert exc.value.status_code == status.HTTP_401_UNAUTHORIZED


def test_kerberos_authenticator_is_hashable(UOW):
    """FastAPI caches dependencies by hash, like the other authenticators."""

    assert hash(make_kerberos_authenticator(UOW)) == hash(
        make_kerberos_authenticator(UOW)
    )


def test_kerberos_is_not_a_factory_entry():
    """The factory picks one authenticator; Kerberos is an additional path."""

    from token_service.dependencies import AuthenticatorFactory

    assert "kerberos" not in AuthenticatorFactory().authenticators
