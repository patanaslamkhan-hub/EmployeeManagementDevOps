import pytest
import app as app_module

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)


TEST_PASSWORD = "TestAccount@2026!"
NEW_PASSWORD = "UpdatedAccount@2026!"


@pytest.fixture
def setup_accounts(tmp_path, monkeypatch):

    monkeypatch.delenv("DATABASE_URL", raising=False)

    monkeypatch.setattr(
        app_module,
        "DATABASE",
        str(tmp_path / "test_users.db")
    )

    monkeypatch.setitem(
        app_module.app.config, "TESTING", True
    )

    monkeypatch.setitem(
        app_module.app.config, "WTF_CSRF_ENABLED", False
    )

    app_module.init_db()

    conn = app_module.get_db_connection()

    try:
        employees = conn.execute(
            "SELECT id FROM employees ORDER BY id"
        ).fetchall()

        employee_id = employees[0]["id"]

        accounts = [
            ("security_admin", "admin", None),
            ("security_hr", "hr", None),
            ("security_employee", "employee", employee_id)
        ]

        for username, role, linked_id in accounts:

            conn.execute(
                """
                INSERT INTO admins
                (
                    username,
                    password_hash,
                    role,
                    employee_id,
                    is_active,
                    session_version
                )
                VALUES (?, ?, ?, ?, 1, 1)
                """,
                (
                    username,
                    generate_password_hash(TEST_PASSWORD),
                    role,
                    linked_id
                )
            )

        conn.commit()

    finally:
        conn.close()

    return app_module.app


def get_account(username):

    conn = app_module.get_db_connection()

    try:
        return conn.execute(
            "SELECT * FROM admins WHERE username = ?",
            (username,)
        ).fetchone()

    finally:
        conn.close()


def login(client, username, password=TEST_PASSWORD):

    return client.post(
        "/login",
        data={
            "username": username,
            "password": password
        },
        follow_redirects=False
    )


@pytest.fixture
def admin_client(setup_accounts):

    client = setup_accounts.test_client()

    response = login(client, "security_admin")

    assert response.status_code == 302

    return client


@pytest.fixture
def hr_client(setup_accounts):

    client = setup_accounts.test_client()

    response = login(client, "security_hr")

    assert response.status_code == 302

    return client


@pytest.fixture
def employee_client(setup_accounts):

    client = setup_accounts.test_client()

    response = login(client, "security_employee")

    assert response.status_code == 302

    return client


def test_admin_user_management_page(admin_client):

    response = admin_client.get("/admin/users")

    assert response.status_code == 200
    assert b"User Account Management" in response.data


def test_guest_access_denied(setup_accounts):

    client = setup_accounts.test_client()

    response = client.get("/admin/users")

    assert response.status_code == 302
    assert "/login" in response.location


def test_hr_access_denied(hr_client):

    response = hr_client.get("/admin/users")

    assert response.status_code == 403


def test_employee_access_denied(employee_client):

    response = employee_client.get("/admin/users")

    assert response.status_code == 403


def test_create_hr_account(admin_client):

    response = admin_client.post(
        "/admin/users/create",
        data={
            "username": "new_hr",
            "password": TEST_PASSWORD,
            "role": "hr"
        }
    )

    assert response.status_code == 302

    account = get_account("new_hr")

    assert account is not None
    assert account["role"] == "hr"
    assert account["employee_id"] is None
    assert account["is_active"] == 1
    assert account["session_version"] == 1


def test_password_is_hashed(admin_client):

    admin_client.post(
        "/admin/users/create",
        data={
            "username": "hashed_user",
            "password": TEST_PASSWORD,
            "role": "hr"
        }
    )

    account = get_account("hashed_user")

    assert account is not None
    assert account["password_hash"] != TEST_PASSWORD

    assert check_password_hash(
        account["password_hash"],
        TEST_PASSWORD
    )


def test_create_employee_account(admin_client):

    conn = app_module.get_db_connection()

    try:
        conn.execute(
            """
            INSERT INTO employees (name, department)
            VALUES (?, ?)
            """,
            ("Security Test Employee", "IT")
        )

        conn.commit()

        employee = conn.execute(
            """
            SELECT id FROM employees
            WHERE name = ?
            """,
            ("Security Test Employee",)
        ).fetchone()

        employee_id = employee["id"]

    finally:
        conn.close()

    response = admin_client.post(
        "/admin/users/create",
        data={
            "username": "new_employee",
            "password": TEST_PASSWORD,
            "role": "employee",
            "employee_id": employee_id
        }
    )

    assert response.status_code == 302

    account = get_account("new_employee")

    assert account is not None
    assert account["role"] == "employee"
    assert account["employee_id"] == employee_id


def test_duplicate_username_rejected(admin_client):

    original = get_account("security_hr")

    admin_client.post(
        "/admin/users/create",
        data={
            "username": "security_hr",
            "password": NEW_PASSWORD,
            "role": "hr"
        }
    )

    current = get_account("security_hr")

    assert current["id"] == original["id"]

    assert (
        current["password_hash"]
        == original["password_hash"]
    )


@pytest.mark.parametrize(
    "username,password,role",
    [
        ("ab", TEST_PASSWORD, "hr"),
        ("invalid user", TEST_PASSWORD, "hr"),
        ("a" * 51, TEST_PASSWORD, "hr"),
        ("short_password", "123", "hr"),
        ("long_password", "a" * 129, "hr"),
        ("illegal_admin", TEST_PASSWORD, "admin"),
        ("invalid_role", TEST_PASSWORD, "manager"),
        ("missing_role", TEST_PASSWORD, "")
    ]
)
def test_invalid_account_creation(
    admin_client, username, password, role
):

    response = admin_client.post(
        "/admin/users/create",
        data={
            "username": username,
            "password": password,
            "role": role
        }
    )

    assert response.status_code == 302
    assert get_account(username) is None


@pytest.mark.parametrize(
    "employee_id",
    ["", "abc", "-1", "0", "999999999", "999999999999999999999"]
)
def test_invalid_employee_mapping(
    admin_client, employee_id
):

    admin_client.post(
        "/admin/users/create",
        data={
            "username": "invalid_employee",
            "password": TEST_PASSWORD,
            "role": "employee",
            "employee_id": employee_id
        }
    )

    assert get_account("invalid_employee") is None


def test_duplicate_employee_mapping(admin_client):

    employee = get_account("security_employee")

    admin_client.post(
        "/admin/users/create",
        data={
            "username": "duplicate_employee",
            "password": TEST_PASSWORD,
            "role": "employee",
            "employee_id": employee["employee_id"]
        }
    )

    assert get_account("duplicate_employee") is None


def test_hr_employee_mapping_ignored(admin_client):

    employee = get_account("security_employee")

    admin_client.post(
        "/admin/users/create",
        data={
            "username": "hr_mapping_test",
            "password": TEST_PASSWORD,
            "role": "hr",
            "employee_id": employee["employee_id"]
        }
    )

    account = get_account("hr_mapping_test")

    assert account is not None
    assert account["employee_id"] is None


@pytest.mark.parametrize(
    "role",
    ["guest", "hr", "employee"]
)
@pytest.mark.parametrize(
    "action",
    ["create", "reset-password", "status"]
)
def test_unauthorized_account_changes(
    setup_accounts, role, action
):

    client = setup_accounts.test_client()

    if role != "guest":
        login(client, f"security_{role}")

    account = get_account("security_hr")

    if action == "create":

        url = "/admin/users/create"

        data = {
            "username": "unauthorized_user",
            "password": TEST_PASSWORD,
            "role": "hr"
        }

    else:

        url = (
            f"/admin/users/{account['id']}/{action}"
        )

        data = {
            "password": NEW_PASSWORD,
            "confirm_password": NEW_PASSWORD,
            "status": "0"
        }

    response = client.post(url, data=data)

    if role == "guest":
        assert response.status_code == 302
        assert "/login" in response.location
    else:
        assert response.status_code == 403

    current = get_account("security_hr")

    assert current["is_active"] == account["is_active"]

    assert (
        current["password_hash"]
        == account["password_hash"]
    )

    assert (
        current["session_version"]
        == account["session_version"]
    )

    assert get_account("unauthorized_user") is None


def test_deactivate_account(admin_client):

    account = get_account("security_hr")

    response = admin_client.post(
        f"/admin/users/{account['id']}/status",
        data={"status": "0"}
    )

    assert response.status_code == 302

    updated = get_account("security_hr")

    assert updated["is_active"] == 0

    assert (
        updated["session_version"]
        == account["session_version"] + 1
    )


def test_deactivated_login_rejected(
    setup_accounts, admin_client
):

    account = get_account("security_hr")

    admin_client.post(
        f"/admin/users/{account['id']}/status",
        data={"status": "0"}
    )

    client = setup_accounts.test_client()

    response = login(client, "security_hr")

    assert response.status_code == 200

    with client.session_transaction() as session:
        assert "admin_id" not in session


def test_deactivation_revokes_session(
    admin_client, hr_client
):

    assert hr_client.get(
        "/hr/dashboard"
    ).status_code == 200

    account = get_account("security_hr")

    admin_client.post(
        f"/admin/users/{account['id']}/status",
        data={"status": "0"}
    )

    response = hr_client.get("/hr/dashboard")

    assert response.status_code == 302
    assert "/login" in response.location


def test_reactivate_account(
    setup_accounts, admin_client
):

    account = get_account("security_hr")

    url = f"/admin/users/{account['id']}/status"

    admin_client.post(url, data={"status": "0"})
    admin_client.post(url, data={"status": "1"})

    updated = get_account("security_hr")

    assert updated["is_active"] == 1

    assert (
        updated["session_version"]
        == account["session_version"] + 2
    )

    client = setup_accounts.test_client()

    response = login(client, "security_hr")

    assert response.status_code == 302
    assert "/hr/dashboard" in response.location


def test_reactivation_does_not_restore_old_session(
    admin_client, hr_client
):

    account = get_account("security_hr")

    url = f"/admin/users/{account['id']}/status"

    admin_client.post(url, data={"status": "0"})
    admin_client.post(url, data={"status": "1"})

    response = hr_client.get("/hr/dashboard")

    assert response.status_code == 302
    assert "/login" in response.location


def test_invalid_account_status(admin_client):

    account = get_account("security_hr")

    admin_client.post(
        f"/admin/users/{account['id']}/status",
        data={"status": "5"}
    )

    updated = get_account("security_hr")

    assert updated["is_active"] == account["is_active"]

    assert (
        updated["session_version"]
        == account["session_version"]
    )


def test_admin_account_cannot_be_deactivated(
    admin_client
):

    account = get_account("security_admin")

    admin_client.post(
        f"/admin/users/{account['id']}/status",
        data={"status": "0"}
    )

    updated = get_account("security_admin")

    assert updated["is_active"] == 1

    assert (
        updated["session_version"]
        == account["session_version"]
    )


def test_password_reset(admin_client):

    account = get_account("security_hr")

    response = admin_client.post(
        f"/admin/users/{account['id']}/reset-password",
        data={
            "password": NEW_PASSWORD,
            "confirm_password": NEW_PASSWORD
        }
    )

    assert response.status_code == 302

    updated = get_account("security_hr")

    assert check_password_hash(
        updated["password_hash"],
        NEW_PASSWORD
    )

    assert (
        updated["session_version"]
        == account["session_version"] + 1
    )


def test_password_reset_revokes_session(
    admin_client, hr_client
):

    account = get_account("security_hr")

    admin_client.post(
        f"/admin/users/{account['id']}/reset-password",
        data={
            "password": NEW_PASSWORD,
            "confirm_password": NEW_PASSWORD
        }
    )

    response = hr_client.get("/hr/dashboard")

    assert response.status_code == 302
    assert "/login" in response.location


def test_old_password_rejected_after_reset(
    setup_accounts, admin_client
):

    account = get_account("security_hr")

    admin_client.post(
        f"/admin/users/{account['id']}/reset-password",
        data={
            "password": NEW_PASSWORD,
            "confirm_password": NEW_PASSWORD
        }
    )

    client = setup_accounts.test_client()

    response = login(client, "security_hr")

    assert response.status_code == 200

    with client.session_transaction() as session:
        assert "admin_id" not in session

    response = login(
        client, "security_hr", NEW_PASSWORD
    )

    assert response.status_code == 302
    assert "/hr/dashboard" in response.location


@pytest.mark.parametrize(
    "password,confirmation",
    [
        ("123", "123"),
        (NEW_PASSWORD, "different_password"),
        ("", ""),
        ("a" * 129, "a" * 129)
    ]
)
def test_invalid_password_reset(
    admin_client, password, confirmation
):

    account = get_account("security_hr")

    admin_client.post(
        f"/admin/users/{account['id']}/reset-password",
        data={
            "password": password,
            "confirm_password": confirmation
        }
    )

    updated = get_account("security_hr")

    assert (
        updated["password_hash"]
        == account["password_hash"]
    )

    assert (
        updated["session_version"]
        == account["session_version"]
    )


def test_admin_password_reset_protected(admin_client):

    account = get_account("security_admin")

    admin_client.post(
        f"/admin/users/{account['id']}/reset-password",
        data={
            "password": NEW_PASSWORD,
            "confirm_password": NEW_PASSWORD
        }
    )

    updated = get_account("security_admin")

    assert (
        updated["password_hash"]
        == account["password_hash"]
    )

    assert (
        updated["session_version"]
        == account["session_version"]
    )


@pytest.mark.parametrize(
    "version",
    [None, 0, 999]
)
def test_invalid_session_version(hr_client, version):

    with hr_client.session_transaction() as session:

        if version is None:
            session.pop("session_version", None)
        else:
            session["session_version"] = version

    response = hr_client.get("/hr/dashboard")

    assert response.status_code == 302
    assert "/login" in response.location


def test_account_changes_require_post(admin_client):

    account = get_account("security_hr")

    urls = [
        "/admin/users/create",
        f"/admin/users/{account['id']}/reset-password",
        f"/admin/users/{account['id']}/status"
    ]

    for url in urls:
        assert admin_client.get(url).status_code == 405


@pytest.mark.parametrize(
    "action",
    ["create", "reset-password", "status"]
)
def test_csrf_protection(
    admin_client, monkeypatch, action
):

    monkeypatch.setitem(
        app_module.app.config,
        "WTF_CSRF_ENABLED",
        True
    )

    account = get_account("security_hr")

    if action == "create":
        url = "/admin/users/create"
    else:
        url = f"/admin/users/{account['id']}/{action}"

    response = admin_client.post(
        url,
        data={
            "username": "csrf_test",
            "password": NEW_PASSWORD,
            "confirm_password": NEW_PASSWORD,
            "role": "hr",
            "status": "0"
        }
    )

    assert response.status_code == 400

    updated = get_account("security_hr")

    assert updated["is_active"] == account["is_active"]

    assert (
        updated["password_hash"]
        == account["password_hash"]
    )

    assert (
        updated["session_version"]
        == account["session_version"]
    )

    assert get_account("csrf_test") is None
