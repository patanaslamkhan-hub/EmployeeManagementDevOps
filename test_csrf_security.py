import re

import pytest
import app as app_module


@pytest.fixture
def csrf_client(tmp_path, monkeypatch):
    monkeypatch.setattr(
        app_module,
        "DATABASE",
        str(tmp_path / "csrf_security_test.db")
    )

    monkeypatch.setitem(
        app_module.app.config,
        "TESTING",
        True
    )

    monkeypatch.setitem(
        app_module.app.config,
        "WTF_CSRF_ENABLED",
        True
    )

    monkeypatch.setitem(
        app_module.app.config,
        "SESSION_COOKIE_SECURE",
        False
    )

    app_module.init_db()

    with app_module.app.test_client() as client:
        yield client


def extract_csrf_token(response):
    html = response.get_data(as_text=True)

    match = re.search(
        r'name="csrf_token"\s+value="([^"]+)"',
        html
    )

    assert match is not None, "CSRF token not found"

    return match.group(1)


def test_login_page_disables_caching(csrf_client):
    response = csrf_client.get("/login")

    assert response.status_code == 200
    assert "no-store" in response.headers["Cache-Control"]
    assert "no-cache" in response.headers["Cache-Control"]
    assert "private" in response.headers["Cache-Control"]
    assert response.headers["Pragma"] == "no-cache"
    assert response.headers["Expires"] == "0"


def test_login_page_generates_csrf_token(csrf_client):
    response = csrf_client.get("/login")

    token = extract_csrf_token(response)

    assert token

    with csrf_client.session_transaction() as session:
        assert "csrf_token" in session


def test_valid_csrf_reaches_authentication(csrf_client):
    response = csrf_client.get("/login")
    token = extract_csrf_token(response)

    response = csrf_client.post(
        "/login",
        data={
            "username": "invalid_user",
            "password": "invalid_password",
            "csrf_token": token
        }
    )

    assert response.status_code == 200
    assert b"Invalid username or password" in response.data


def test_missing_csrf_token_recovers(csrf_client):
    response = csrf_client.post(
        "/login",
        data={
            "username": app_module.admin_username,
            "password": app_module.admin_password
        },
        follow_redirects=False
    )

    assert response.status_code == 303
    assert "/login" in response.headers["Location"]
    assert "no-store" in response.headers["Cache-Control"]

    with csrf_client.session_transaction() as session:
        assert "admin_id" not in session


def test_missing_csrf_session_recovers(csrf_client):
    response = csrf_client.get("/login")
    token = extract_csrf_token(response)

    with csrf_client.session_transaction() as session:
        session.clear()

    response = csrf_client.post(
        "/login",
        data={
            "username": app_module.admin_username,
            "password": app_module.admin_password,
            "csrf_token": token
        },
        follow_redirects=True
    )

    assert response.status_code == 200
    assert b"Your login session has expired or is invalid" in response.data

    with csrf_client.session_transaction() as session:
        assert "admin_id" not in session
        assert "csrf_token" in session


def test_invalid_csrf_token_recovers(csrf_client):
    csrf_client.get("/login")

    response = csrf_client.post(
        "/login",
        data={
            "username": app_module.admin_username,
            "password": app_module.admin_password,
            "csrf_token": "invalid_csrf_token"
        },
        follow_redirects=False
    )

    assert response.status_code == 303

    with csrf_client.session_transaction() as session:
        assert "admin_id" not in session


def test_successful_login_with_valid_csrf(csrf_client):
    response = csrf_client.get("/login")
    token = extract_csrf_token(response)

    response = csrf_client.post(
        "/login",
        data={
            "username": app_module.admin_username,
            "password": app_module.admin_password,
            "csrf_token": token
        },
        follow_redirects=False
    )

    assert response.status_code == 302

    with csrf_client.session_transaction() as session:
        assert "admin_id" in session


def test_protected_post_rejects_missing_csrf(csrf_client):
    response = csrf_client.get("/login")
    token = extract_csrf_token(response)

    csrf_client.post(
        "/login",
        data={
            "username": app_module.admin_username,
            "password": app_module.admin_password,
            "csrf_token": token
        }
    )

    response = csrf_client.post("/logout")

    assert response.status_code == 400
    assert "no-store" in response.headers["Cache-Control"]

    with csrf_client.session_transaction() as session:
        assert "admin_id" in session


def test_login_after_csrf_recovery(csrf_client):
    response = csrf_client.post(
        "/login",
        data={
            "username": "invalid_user",
            "password": "invalid_password"
        },
        follow_redirects=True
    )

    assert response.status_code == 200

    fresh_token = extract_csrf_token(response)

    response = csrf_client.post(
        "/login",
        data={
            "username": app_module.admin_username,
            "password": app_module.admin_password,
            "csrf_token": fresh_token
        },
        follow_redirects=False
    )

    assert response.status_code == 302

    with csrf_client.session_transaction() as session:
        assert "admin_id" in session



def test_invalid_login_csrf_preserves_authenticated_session(csrf_client):
    login_page = csrf_client.get("/login")
    token = extract_csrf_token(login_page)

    with csrf_client.session_transaction() as sess:
        assert "admin_id" not in sess

    response = csrf_client.post(
        "/login",
        data={
            "username": app_module.admin_username,
            "password": app_module.admin_password,
            "csrf_token": token,
        },
    )

    assert response.status_code == 302

    with csrf_client.session_transaction() as sess:
        original_admin_id = sess["admin_id"]

    response = csrf_client.post("/login")

    assert response.status_code == 303

    with csrf_client.session_transaction() as sess:
        assert sess["admin_id"] == original_admin_id