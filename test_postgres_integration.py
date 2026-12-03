
import os

import pytest


pytestmark = pytest.mark.skipif(
    os.environ.get("RUN_POSTGRES_TESTS") != "1",
    reason="Requires isolated PostgreSQL CI database"
)


@pytest.fixture
def postgres_app(monkeypatch):

    database_url = os.environ.get(
        "POSTGRES_TEST_DATABASE_URL", ""
    )

    expected_url = (
        "postgresql://testuser:testpassword"
        "@127.0.0.1:5432/employee_test"
    )

    assert database_url == expected_url, (
        "Refusing to test against an unexpected database"
    )

    monkeypatch.setenv("DATABASE_URL", database_url)

    import app as app_module

    monkeypatch.setattr(
        app_module,
        "DATABASE",
        app_module.DEFAULT_DATABASE
    )

    monkeypatch.setitem(
        app_module.app.config, "TESTING", True
    )

    monkeypatch.setitem(
        app_module.app.config, "WTF_CSRF_ENABLED", False
    )

    assert app_module.use_postgres()

    app_module.init_db()

    return app_module


def test_postgres_connection(postgres_app):

    conn = postgres_app.get_db_connection()

    try:
        result = conn.execute(
            "SELECT current_database() AS database_name"
        ).fetchone()

        assert result["database_name"] == "employee_test"

    finally:
        conn.close()


def test_postgres_required_tables(postgres_app):

    conn = postgres_app.get_db_connection()

    try:
        rows = conn.execute("""
            SELECT table_name
            FROM information_schema.tables
            WHERE table_schema = 'public'
        """).fetchall()

        tables = {
            row["table_name"] for row in rows
        }

        required = {
            "employees",
            "admins",
            "attendance",
            "leave_requests",
            "employee_salaries",
            "payroll_records"
        }

        assert required.issubset(tables)

    finally:
        conn.close()


def test_postgres_rbac_columns(postgres_app):

    conn = postgres_app.get_db_connection()

    try:
        rows = conn.execute("""
            SELECT column_name
            FROM information_schema.columns
            WHERE table_schema = 'public'
            AND table_name = 'admins'
        """).fetchall()

        columns = {
            row["column_name"] for row in rows
        }

        required = {
            "id",
            "username",
            "password_hash",
            "role",
            "employee_id",
            "is_active",
            "session_version"
        }

        assert required.issubset(columns)

    finally:
        conn.close()


def test_postgres_initialization_repeatable(
    postgres_app
):

    postgres_app.init_db()
    postgres_app.init_db()

    assert postgres_app.use_postgres()


def test_postgres_admin_login(postgres_app):

    client = postgres_app.app.test_client()

    response = client.post(
        "/login",
        data={
            "username": os.environ["ADMIN_USERNAME"],
            "password": os.environ["ADMIN_PASSWORD"]
        }
    )

    assert response.status_code == 302

    assert client.get("/").status_code == 200

    assert client.get(
        "/admin/users"
    ).status_code == 200


def test_postgres_account_lifecycle(postgres_app):

    from uuid import uuid4
    from werkzeug.security import check_password_hash

    client = postgres_app.app.test_client()

    response = client.post(
        "/login",
        data={
            "username": os.environ["ADMIN_USERNAME"],
            "password": os.environ["ADMIN_PASSWORD"]
        }
    )

    assert response.status_code == 302

    username = "pg_hr_" + uuid4().hex[:12]

    password = "PostgresTest@2026!"
    new_password = "PostgresUpdated@2026!"

    try:

        response = client.post(
            "/admin/users/create",
            data={
                "username": username,
                "password": password,
                "role": "hr"
            }
        )

        assert response.status_code == 302

        conn = postgres_app.get_db_connection()

        try:
            account = conn.execute(
                "SELECT * FROM admins WHERE username = ?",
                (username,)
            ).fetchone()

        finally:
            conn.close()

        assert account is not None
        assert account["role"] == "hr"
        assert account["is_active"] == 1

        assert check_password_hash(
            account["password_hash"],
            password
        )

        account_id = account["id"]

        hr_client = postgres_app.app.test_client()

        response = hr_client.post(
            "/login",
            data={
                "username": username,
                "password": password
            }
        )

        assert response.status_code == 302

        assert hr_client.get(
            "/hr/dashboard"
        ).status_code == 200

        assert hr_client.get(
            "/admin/users"
        ).status_code == 403

        response = client.post(
            f"/admin/users/{account_id}/reset-password",
            data={
                "password": new_password,
                "confirm_password": new_password
            }
        )

        assert response.status_code == 302

        response = hr_client.get("/hr/dashboard")

        assert response.status_code == 302
        assert "/login" in response.location

        response = hr_client.post(
            "/login",
            data={
                "username": username,
                "password": new_password
            }
        )

        assert response.status_code == 302

        assert hr_client.get(
            "/hr/dashboard"
        ).status_code == 200

        response = client.post(
            f"/admin/users/{account_id}/status",
            data={"status": "0"}
        )

        assert response.status_code == 302

        response = hr_client.get("/hr/dashboard")

        assert response.status_code == 302
        assert "/login" in response.location

        response = hr_client.post(
            "/login",
            data={
                "username": username,
                "password": new_password
            }
        )

        assert response.status_code == 200

        response = client.post(
            f"/admin/users/{account_id}/status",
            data={"status": "1"}
        )

        assert response.status_code == 302

        response = hr_client.post(
            "/login",
            data={
                "username": username,
                "password": new_password
            }
        )

        assert response.status_code == 302

        assert hr_client.get(
            "/hr/dashboard"
        ).status_code == 200

    finally:

        conn = postgres_app.get_db_connection()

        try:
            conn.execute(
                "DELETE FROM admins WHERE username = ?",
                (username,)
            )

            conn.commit()

        finally:
            conn.close()

def test_postgres_legacy_admin_migration(postgres_app):

    from uuid import uuid4
    from werkzeug.security import generate_password_hash

    username = "legacy_" + uuid4().hex[:12]
    password_hash = generate_password_hash("LegacyTest@2026!")

    conn = postgres_app.get_db_connection()

    try:
        conn.execute("""
            CREATE SCHEMA legacy_migration_test
        """)

        conn.execute("""
            SET search_path TO legacy_migration_test
        """)

        conn.execute("""
            CREATE TABLE admins (
                id BIGSERIAL PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL
            )
        """)

        original = conn.execute("""
            INSERT INTO admins (username, password_hash)
            VALUES (?, ?)
            RETURNING id
        """, (username, password_hash)).fetchone()

        conn.commit()

        original_connection = postgres_app.get_db_connection

        def legacy_connection():
            connection = original_connection()
            connection.execute(
                "SET search_path TO legacy_migration_test"
            )
            return connection

        from unittest.mock import patch

        with patch.object(
            postgres_app,
            "get_db_connection",
            side_effect=legacy_connection
        ):
            postgres_app.init_db()
            postgres_app.init_db()

        account = conn.execute("""
            SELECT * FROM admins WHERE username = ?
        """, (username,)).fetchone()

        assert account["id"] == original["id"]
        assert account["username"] == username
        assert account["password_hash"] == password_hash
        assert account["role"] == "admin"
        assert account["employee_id"] is None
        assert account["is_active"] == 1
        assert account["session_version"] == 1

    finally:
        conn.rollback()

        try:
            conn.execute("SET search_path TO public")
            conn.execute("""
                DROP SCHEMA IF EXISTS
                legacy_migration_test CASCADE
            """)
            conn.commit()

        finally:
            conn.close()
