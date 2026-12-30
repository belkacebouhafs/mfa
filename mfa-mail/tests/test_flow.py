import re
import time

import pytest

import app as portal
from werkzeug.security import generate_password_hash


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(portal, "DB_PATH", tmp_path / "test.db")
    portal.init_db()
    import sqlite3
    with sqlite3.connect(portal.DB_PATH) as con:
        con.execute("INSERT INTO users (username, email, password_hash) VALUES (?,?,?)",
                    ("alice", "alice@test.lan", generate_password_hash("motdepasse-solide")))
    sent = []
    monkeypatch.setattr(portal, "send_code_by_mail",
                        lambda to, user, code: sent.append(code))
    c = portal.app.test_client()
    c.sent = sent
    return c


def token(client, path):
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def login(client, password="motdepasse-solide"):
    return client.post("/login", data={"username": "alice", "password": password,
                                       "csrf_token": token(client, "/login")})


def test_full_flow(client):
    assert client.get("/dashboard").status_code == 302          # protégé
    assert login(client).status_code == 302
    assert client.get("/dashboard").status_code == 302          # pas encore ouvert
    code = client.sent[-1]
    r = client.post("/verify", data={"code": code, "csrf_token": token(client, "/verify")})
    assert r.status_code == 302 and client.get("/dashboard").status_code == 200


def test_wrong_password_sends_nothing(client):
    assert login(client, "mauvais").status_code == 401
    assert client.sent == []


def test_wrong_code_then_lockout(client):
    login(client)
    for _ in range(portal.OTP_MAX_ATTEMPTS):
        client.post("/verify", data={"code": "000000", "csrf_token": token(client, "/verify")}
                    ) if client.get("/verify").status_code == 200 else None
    assert client.get("/verify").status_code == 302            # session de saisie détruite
    assert client.get("/dashboard").status_code == 302


def test_expired_code_rejected(client):
    import sqlite3
    login(client)
    code = client.sent[-1]
    t = token(client, "/verify")
    with sqlite3.connect(portal.DB_PATH) as con:
        con.execute("UPDATE otp_codes SET expires_at = 0")
    r = client.post("/verify", data={"code": code, "csrf_token": t})
    assert r.status_code == 400
    assert client.get("/dashboard").status_code == 302


def test_code_is_single_use(client):
    login(client)
    code = client.sent[-1]
    t = token(client, "/verify")
    assert client.post("/verify", data={"code": code, "csrf_token": t}).status_code == 302
    client.post("/logout", data={"csrf_token": token(client, "/dashboard")})
    login(client)                      # nouveau code généré
    r = client.post("/verify", data={"code": code, "csrf_token": token(client, "/verify")})
    assert r.status_code == 401        # l'ancien code ne fonctionne plus


def test_csrf_required(client):
    assert client.post("/login", data={"username": "alice", "password": "x"}).status_code == 400
