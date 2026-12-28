"""Which credentials may reach each user endpoint when auth_name is user_jwt."""

import copy
import uuid

import pytest
from fastapi.testclient import TestClient

from token_service import services
from token_service.server import make_app

TOKEN = "/api/v1/token"
ADMIN = "/api/v1/admin"
SESSION_ONLY = [
    ("POST", TOKEN, {"data": {"name": "new"}}),
    ("PATCH", f"{TOKEN}/attestation", {"json": {"ids": [str(uuid.uuid4())]}}),
    ("DELETE", f"{TOKEN}/some-value", {}),
    ("DELETE", TOKEN, {"params": {"name": "missing"}}),
    ("POST", f"{ADMIN}/token", {"json": {"name": "a", "role": "ANY"}}),
    ("GET", f"{ADMIN}/token", {}),
    ("DELETE", f"{ADMIN}/token/some-value", {}),
    ("PUT", f"{ADMIN}/users/test/admin", {}),
    ("DELETE", f"{ADMIN}/users/test/admin", {}),
]


@pytest.fixture
def client(config, UOW):
    config = copy.deepcopy(config)
    config["AUTH"]["auth_name"] = "user_jwt"
    # UOW resets the schema the app's own engine points at
    return TestClient(make_app(config), raise_server_exceptions=False)


@pytest.fixture
def token_id(UOW, a_persisted_user, make_token):
    with UOW() as uow:
        token = make_token(user_uid=a_persisted_user.uid)
        uow.token_repo.add(token)
        return token.id


@pytest.fixture
def token_headers(UOW, jwt_config, token_id):
    encoded = services.create_jwt_from_token(UOW, token_id, jwt_config)
    return {"x-auth-request-access-token": encoded}


@pytest.fixture
def session_headers(UOW, jwt_config, token_id, a_persisted_user):
    encoded = services.create_jwt_from_user(UOW, a_persisted_user, token_id, jwt_config)
    return {"x-auth-request-access-token": encoded}


@pytest.mark.parametrize("method,path,kwargs", SESSION_ONLY)
def test_token_jwt_is_refused(client, token_headers, method, path, kwargs):
    resp = client.request(method, path, headers=token_headers, **kwargs)
    assert resp.status_code == 403
    assert resp.json()["detail"] == "This operation requires a login session"


@pytest.mark.parametrize("path", [TOKEN, "/api/v1/config"])
def test_reads_accept_either(client, token_headers, session_headers, path):
    assert client.get(path, headers=token_headers).status_code == 200
    assert client.get(path, headers=session_headers).status_code == 200


def test_session_jwt_can_create(client, session_headers):
    resp = client.post(TOKEN, headers=session_headers, data={"name": "new"})
    assert resp.status_code == 201


def test_jwt_without_claim_is_refused(client, jwt_config, a_jwt):
    headers = {"x-auth-request-access-token": a_jwt}
    resp = client.post(TOKEN, headers=headers, data={"name": "new"})
    assert resp.status_code == 403
