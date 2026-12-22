"""FastAPI smoke: health, auth gate, login flow on synthetic inventory."""

from conftest import ADMIN_PASSWORD

HEADERS = {"X-Sentinel-Request": "dashboard"}


def test_health_and_root(client):
    assert client.get("/health").status_code == 200
    assert client.get("/health").json()["status"] == "ok"
    assert client.get("/").status_code == 200


def test_unauthenticated_inventory_rejected(client):
    assert client.get("/inventory").status_code == 401


def test_login_flow(client):
    response = client.post("/auth/login",
                           json={"username": "admin", "password": ADMIN_PASSWORD},
                           headers=HEADERS)
    assert response.status_code == 200
    assert client.get("/inventory").status_code == 200
    me = client.get("/auth/me")
    assert me.status_code == 200
    assert me.json()["username"] == "admin"
    assert client.get("/identity-directory").status_code == 200
    assert client.get("/findings").status_code == 200


def test_wrong_password_rejected(client):
    response = client.post("/auth/login",
                           json={"username": "admin", "password": "wrong-password-12345"},
                           headers=HEADERS)
    assert response.status_code == 401
