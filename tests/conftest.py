import os
import tempfile

_tmp = tempfile.mkdtemp()
os.environ["DATABASE_URL"] = f"sqlite:///{_tmp}/test.db"     # must be set before the app is imported
os.environ["SECRET_KEY"] = "test-secret"

import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.main import app


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as c:
        yield c


def _token(client, user):
    r = client.post("/api/auth/login", data={"username": user, "password": settings.DEMO_PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture(scope="session")
def admin(client):
    return _token(client, "admin")


@pytest.fixture(scope="session")
def analyst(client):
    return _token(client, "kriti")


@pytest.fixture(scope="session")
def researcher(client):
    return _token(client, "vidit")
