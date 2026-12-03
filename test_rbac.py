
import sqlite3

import pytest
import app as app_module


@pytest.fixture
def rbac_db(tmp_path, monkeypatch):
    database = tmp_path / "test_rbac.db"

    monkeypatch.setattr(
        app_module, "DATABASE", str(database)
    )

    app_module.init_db()

    conn = app_module.get_db_connection()

    try:
        yield conn
    finally:
        conn.close()


def test_rbac_columns_exist(rbac_db):
    columns = {
        row["name"]
        for row in rbac_db.execute(
            "PRAGMA table_info(admins)"
        ).fetchall()
    }

    assert "role" in columns
    assert "employee_id" in columns


def test_existing_admin_role(rbac_db):
    admin = rbac_db.execute(
        "SELECT role FROM admins WHERE username = ?",
        (app_module.admin_username,)
    ).fetchone()

    assert admin is not None
    assert admin["role"] == "admin"


def test_valid_roles(rbac_db):
    for role in ("admin", "hr", "employee"):
        rbac_db.execute(
            """
            INSERT INTO admins
            (username, password_hash, role)
            VALUES (?, ?, ?)
            """,
            (f"rbac_test_{role}", "test_hash", role)
        )

    rbac_db.commit()

    for role in ("admin", "hr", "employee"):
        account = rbac_db.execute(
            "SELECT role FROM admins WHERE username = ?",
            (f"rbac_test_{role}",)
        ).fetchone()

        assert account["role"] == role


def test_invalid_role_rejected(rbac_db):
    with pytest.raises(sqlite3.IntegrityError):
        rbac_db.execute(
            """
            INSERT INTO admins
            (username, password_hash, role)
            VALUES (?, ?, ?)
            """,
            ("invalid_role_user", "test_hash", "superuser")
        )

    rbac_db.rollback()


def test_duplicate_employee_mapping_rejected(rbac_db):
    employee = rbac_db.execute(
        "SELECT id FROM employees LIMIT 1"
    ).fetchone()

    assert employee is not None

    employee_id = employee["id"]

    rbac_db.execute(
        """
        INSERT INTO admins
        (username, password_hash, role, employee_id)
        VALUES (?, ?, ?, ?)
        """,
        ("employee_one", "test_hash", "employee", employee_id)
    )

    with pytest.raises(sqlite3.IntegrityError):
        rbac_db.execute(
            """
            INSERT INTO admins
            (username, password_hash, role, employee_id)
            VALUES (?, ?, ?, ?)
            """,
            ("employee_two", "test_hash", "employee", employee_id)
        )

    rbac_db.rollback()


def test_migration_repeatable(rbac_db):
    app_module.init_db()
    app_module.init_db()

    columns = {
        row["name"]
        for row in rbac_db.execute(
            "PRAGMA table_info(admins)"
        ).fetchall()
    }

    assert "role" in columns
    assert "employee_id" in columns



def test_legacy_admin_preserved(tmp_path, monkeypatch):
    database = tmp_path / "legacy_rbac.db"

    monkeypatch.setattr(
        app_module, "DATABASE", str(database)
    )

    conn = sqlite3.connect(str(database))

    try:
        conn.execute("""
            CREATE TABLE admins (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL
            )
        """)

        conn.execute(
            """
            INSERT INTO admins
            (username, password_hash)
            VALUES (?, ?)
            """,
            ("legacy_admin", "original_password_hash")
        )

        conn.commit()
    finally:
        conn.close()

    app_module.init_db()

    conn = app_module.get_db_connection()

    try:
        admin = conn.execute(
            "SELECT * FROM admins WHERE username = ?",
            ("legacy_admin",)
        ).fetchone()

        assert admin is not None
        assert admin["id"] == 1
        assert admin["username"] == "legacy_admin"
        assert admin["password_hash"] == "original_password_hash"
        assert admin["role"] == "admin"
        assert admin["employee_id"] is None

    finally:
        conn.close()




@pytest.mark.parametrize("role", ["hr", "employee"])
def test_non_admin_access_denied(rbac_db, monkeypatch, role):

    monkeypatch.setitem(
        app_module.app.config, "TESTING", True
    )

    cursor = rbac_db.execute(
        """
        INSERT INTO admins
        (username, password_hash, role)
        VALUES (?, ?, ?)
        """,
        (f"security_test_{role}", "test_hash", role)
    )

    account_id = cursor.lastrowid
    rbac_db.commit()

    with app_module.app.test_client() as client:
        with client.session_transaction() as session:
            session["admin_id"] = account_id
            session["session_version"] = 1

        response = client.get("/")

        assert response.status_code == 403


def test_deleted_account_access_denied(rbac_db, monkeypatch):
    monkeypatch.setitem(
        app_module.app.config, "TESTING", True
    )

    cursor = rbac_db.execute(
        """
        INSERT INTO admins
        (username, password_hash, role)
        VALUES (?, ?, ?)
        """,
        ("deleted_admin", "test_hash", "admin")
    )

    account_id = cursor.lastrowid
    rbac_db.commit()

    with app_module.app.test_client() as client:
        with client.session_transaction() as session:
            session["admin_id"] = account_id
            session["session_version"] = 1

        rbac_db.execute(
            "DELETE FROM admins WHERE id = ?",
            (account_id,)
        )

        rbac_db.commit()

        response = client.get("/")

        assert response.status_code == 302
        assert "/login" in response.headers["Location"]

        with client.session_transaction() as session:
            assert "admin_id" not in session



@pytest.mark.parametrize("role", ["admin", "hr", "employee"])
def test_role_based_logout(rbac_db, monkeypatch, role):
    monkeypatch.setitem(
        app_module.app.config, "TESTING", True
    )

    monkeypatch.setitem(
        app_module.app.config, "WTF_CSRF_ENABLED", False
    )

    employee_id = None

    if role == "employee":
        employee = rbac_db.execute(
            "SELECT id FROM employees LIMIT 1"
        ).fetchone()

        employee_id = employee["id"]

    cursor = rbac_db.execute(
        """
        INSERT INTO admins
        (username, password_hash, role, employee_id)
        VALUES (?, ?, ?, ?)
        """,
        (
            f"logout_test_{role}",
            "test_hash",
            role,
            employee_id
        )
    )

    account_id = cursor.lastrowid
    rbac_db.commit()

    with app_module.app.test_client() as client:
        with client.session_transaction() as session:
            session["admin_id"] = account_id
            session["session_version"] = 1
            session["admin_username"] = f"logout_test_{role}"
            session["role"] = role
            session["employee_id"] = employee_id

        response = client.post("/logout")

        assert response.status_code == 302
        assert "/login" in response.headers["Location"]

        with client.session_transaction() as session:
            assert "admin_id" not in session
            assert "admin_username" not in session
            assert "role" not in session
            assert "employee_id" not in session
            assert "last_activity" not in session



@pytest.mark.parametrize("role", ["admin", "hr", "employee"])
def test_role_based_login(rbac_db, monkeypatch, role):
    from werkzeug.security import generate_password_hash

    monkeypatch.setitem(
        app_module.app.config, "TESTING", True
    )

    monkeypatch.setitem(
        app_module.app.config, "WTF_CSRF_ENABLED", False
    )

    username = f"login_test_{role}"
    password = "TestPassword123!"
    employee_id = None

    if role == "employee":
        employee = rbac_db.execute(
            "SELECT id FROM employees LIMIT 1"
        ).fetchone()

        assert employee is not None
        employee_id = employee["id"]

    cursor = rbac_db.execute(
        """
        INSERT INTO admins
        (username, password_hash, role, employee_id)
        VALUES (?, ?, ?, ?)
        """,
        (
            username,
            generate_password_hash(password),
            role,
            employee_id
        )
    )

    account_id = cursor.lastrowid
    rbac_db.commit()

    with app_module.app.test_client() as client:
        response = client.post(
            "/login",
            data={
                "username": username,
                "password": password
            },
            follow_redirects=False
        )

        assert response.status_code == 302

        with client.session_transaction() as session:
            assert session["admin_id"] == account_id
            assert session["admin_username"] == username
            assert session["role"] == role
            assert session["employee_id"] == employee_id
            assert "last_activity" in session



@pytest.mark.parametrize(
    "role, expected_status",
    [
        ("admin", 403),
        ("hr", 200),
        ("employee", 403)
    ]
)
def test_hr_dashboard_access(
    rbac_db, monkeypatch, role, expected_status
):
    monkeypatch.setitem(
        app_module.app.config, "TESTING", True
    )

    username = f"hr_dashboard_test_{role}"
    employee_id = None

    if role == "employee":
        employee = rbac_db.execute(
            "SELECT id FROM employees LIMIT 1"
        ).fetchone()

        assert employee is not None
        employee_id = employee["id"]

    cursor = rbac_db.execute(
        """
        INSERT INTO admins
        (username, password_hash, role, employee_id)
        VALUES (?, ?, ?, ?)
        """,
        (username, "test_hash", role, employee_id)
    )

    account_id = cursor.lastrowid
    rbac_db.commit()

    with app_module.app.test_client() as client:
        with client.session_transaction() as session:
            session["admin_id"] = account_id
            session["session_version"] = 1
            session["admin_username"] = username
            session["role"] = role
            session["employee_id"] = employee_id

        response = client.get("/hr/dashboard")

        assert response.status_code == expected_status

        if role == "hr":
            assert b"Human Resources Management Dashboard" in response.data
            assert username.encode() in response.data


def test_hr_dashboard_requires_login(rbac_db):
    with app_module.app.test_client() as client:
        response = client.get("/hr/dashboard")

        assert response.status_code == 302
        assert "/login" in response.headers["Location"]



@pytest.mark.parametrize(
    "role, expected_status",
    [
        ("admin", 403),
        ("hr", 403),
        ("employee", 200)
    ]
)
def test_employee_dashboard_access(
    rbac_db, role, expected_status
):
    employee = rbac_db.execute(
        "SELECT id, name FROM employees LIMIT 1"
    ).fetchone()

    assert employee is not None

    employee_id = (
        employee["id"] if role == "employee" else None
    )

    cursor = rbac_db.execute(
        """
        INSERT INTO admins
        (username, password_hash, role, employee_id)
        VALUES (?, ?, ?, ?)
        """,
        (
            f"employee_dashboard_test_{role}",
            "test_hash",
            role,
            employee_id
        )
    )

    account_id = cursor.lastrowid
    rbac_db.commit()

    with app_module.app.test_client() as client:
        with client.session_transaction() as session:
            session["admin_id"] = account_id
            session["session_version"] = 1
            session["role"] = role
            session["employee_id"] = employee_id

        response = client.get("/employee/dashboard")

        assert response.status_code == expected_status

        if role == "employee":
            assert b"Employee Self-Service Dashboard" in response.data


def test_employee_dashboard_requires_login(rbac_db):
    with app_module.app.test_client() as client:
        response = client.get("/employee/dashboard")

        assert response.status_code == 302
        assert "/login" in response.headers["Location"]


def test_employee_dashboard_without_mapping(rbac_db):
    cursor = rbac_db.execute(
        """
        INSERT INTO admins
        (username, password_hash, role, employee_id)
        VALUES (?, ?, ?, ?)
        """,
        ("unmapped_employee", "test_hash", "employee", None)
    )

    account_id = cursor.lastrowid
    rbac_db.commit()

    with app_module.app.test_client() as client:
        with client.session_transaction() as session:
            session["admin_id"] = account_id
            session["session_version"] = 1
            session["role"] = "employee"

        response = client.get("/employee/dashboard")

        assert response.status_code == 403
        assert b"No linked employee record" in response.data


def test_employee_dashboard_ignores_session_mapping(rbac_db):
    employees = rbac_db.execute(
        "SELECT id FROM employees ORDER BY id LIMIT 2"
    ).fetchall()

    assert len(employees) == 2

    own_id = employees[0]["id"]
    other_id = employees[1]["id"]

    rbac_db.execute(
        "UPDATE employees SET name = ? WHERE id = ?",
        ("Authorized Employee Alpha", own_id)
    )

    rbac_db.execute(
        "UPDATE employees SET name = ? WHERE id = ?",
        ("Restricted Employee Beta", other_id)
    )

    cursor = rbac_db.execute(
        """
        INSERT INTO admins
        (username, password_hash, role, employee_id)
        VALUES (?, ?, ?, ?)
        """,
        ("ownership_test", "test_hash", "employee", own_id)
    )

    account_id = cursor.lastrowid
    rbac_db.commit()

    with app_module.app.test_client() as client:
        with client.session_transaction() as session:
            session["admin_id"] = account_id
            session["session_version"] = 1
            session["role"] = "employee"
            session["employee_id"] = other_id

        response = client.get("/employee/dashboard")

        assert response.status_code == 200
        assert b"Authorized Employee Alpha" in response.data
        assert b"Restricted Employee Beta" not in response.data



@pytest.mark.parametrize(
    "role, expected_path",
    [
        ("admin", "/"),
        ("hr", "/hr/dashboard"),
        ("employee", "/employee/dashboard")
    ]
)
def test_role_dashboard_redirection(
    rbac_db, monkeypatch, role, expected_path
):
    from werkzeug.security import generate_password_hash
    from urllib.parse import urlsplit

    monkeypatch.setitem(
        app_module.app.config, "TESTING", True
    )

    monkeypatch.setitem(
        app_module.app.config, "WTF_CSRF_ENABLED", False
    )

    username = f"redirect_test_{role}"
    password = "TestPassword123!"
    employee_id = None

    if role == "employee":
        employee = rbac_db.execute(
            "SELECT id FROM employees LIMIT 1"
        ).fetchone()

        assert employee is not None
        employee_id = employee["id"]

    rbac_db.execute(
        """
        INSERT INTO admins
        (username, password_hash, role, employee_id)
        VALUES (?, ?, ?, ?)
        """,
        (
            username,
            generate_password_hash(password),
            role,
            employee_id
        )
    )

    rbac_db.commit()

    with app_module.app.test_client() as client:
        response = client.post(
            "/login",
            data={
                "username": username,
                "password": password
            },
            follow_redirects=False
        )

        assert response.status_code == 302

        assert urlsplit(
            response.headers["Location"]
        ).path == expected_path

        dashboard = client.get(expected_path)

        assert dashboard.status_code == 200

        response = client.get("/login")

        assert response.status_code == 302

        assert urlsplit(
            response.headers["Location"]
        ).path == expected_path


def test_login_redirection_uses_database_role(rbac_db):
    cursor = rbac_db.execute(
        """
        INSERT INTO admins
        (username, password_hash, role)
        VALUES (?, ?, ?)
        """,
        ("database_role_test", "test_hash", "hr")
    )

    account_id = cursor.lastrowid
    rbac_db.commit()

    with app_module.app.test_client() as client:
        with client.session_transaction() as session:
            session["admin_id"] = account_id
            session["session_version"] = 1
            session["admin_username"] = "database_role_test"
            session["role"] = "admin"

        response = client.get("/login")

        assert response.status_code == 302
        assert response.headers["Location"] == "/hr/dashboard"



# ============================================================
# HR EMPLOYEE MANAGEMENT SECURITY TESTS
# ============================================================

@pytest.mark.parametrize(
    "role, expected_status",
    [
        ("admin", 403),
        ("hr", 200),
        ("employee", 403)
    ]
)
def test_hr_employee_directory_access(
    rbac_db, monkeypatch, role, expected_status
):
    conn = rbac_db

    conn.execute(
        """
        INSERT INTO admins (username, password_hash, role)
        VALUES (?, ?, ?)
        """,
        ("directory_test_user", "dummy_hash", role)
    )

    account = conn.execute(
        "SELECT id FROM admins WHERE username = ?",
        ("directory_test_user",)
    ).fetchone()

    conn.commit()

    monkeypatch.setitem(
        app_module.app.config, "TESTING", True
    )

    with app_module.app.test_client() as client:

        with client.session_transaction() as session:
            session["admin_id"] = account["id"]
            session["session_version"] = 1
            session["admin_username"] = "directory_test_user"
            session["role"] = role

        response = client.get("/hr/employees")

        assert response.status_code == expected_status

        if role == "hr":
            assert b"Employee Directory" in response.data
            assert b"Add New Employee" in response.data


def test_hr_employee_directory_requires_login(
    rbac_db, monkeypatch
):
    monkeypatch.setitem(
        app_module.app.config, "TESTING", True
    )

    with app_module.app.test_client() as client:

        response = client.get("/hr/employees")

        assert response.status_code == 302
        assert "/login" in response.headers["Location"]



# ============================================================
# HR EMPLOYEE MANAGEMENT FUNCTIONAL TESTS
# ============================================================

@pytest.fixture
def hr_client(rbac_db, monkeypatch):
    conn = rbac_db

    conn.execute(
        """
        INSERT INTO admins (username, password_hash, role)
        VALUES (?, ?, ?)
        """,
        ("hr_functional_user", "dummy_hash", "hr")
    )

    account = conn.execute(
        "SELECT id FROM admins WHERE username = ?",
        ("hr_functional_user",)
    ).fetchone()

    conn.commit()

    monkeypatch.setitem(
        app_module.app.config, "TESTING", True
    )

    monkeypatch.setitem(
        app_module.app.config, "WTF_CSRF_ENABLED", False
    )

    with app_module.app.test_client() as client:

        with client.session_transaction() as session:
            session["admin_id"] = account["id"]
            session["session_version"] = 1
            session["admin_username"] = "hr_functional_user"
            session["role"] = "hr"

        yield client


def test_hr_can_add_employee(hr_client, rbac_db):

    response = hr_client.post(
        "/add",
        data={
            "name": "HR Added Employee",
            "department": "IT",
            "email": "employee@example.com",
            "phone": "9876543210",
            "designation": "Software Engineer"
        }
    )

    assert response.status_code == 302
    assert response.headers["Location"] == "/hr/employees"

    employee = rbac_db.execute(
        "SELECT * FROM employees WHERE name = ?",
        ("HR Added Employee",)
    ).fetchone()

    assert employee is not None
    assert employee["department"] == "IT"


def test_hr_can_open_edit_page(hr_client, rbac_db):

    employee = rbac_db.execute(
        "SELECT id FROM employees ORDER BY id LIMIT 1"
    ).fetchone()

    response = hr_client.get(
        f"/edit/{employee['id']}"
    )

    assert response.status_code == 200
    assert b"/hr/employees" in response.data


def test_hr_can_edit_employee(hr_client, rbac_db):

    employee = rbac_db.execute(
        "SELECT id FROM employees ORDER BY id LIMIT 1"
    ).fetchone()

    response = hr_client.post(
        f"/edit/{employee['id']}",
        data={
            "name": "HR Updated Employee",
            "department": "Finance",
            "email": "updated@example.com",
            "phone": "9876543211",
            "designation": "Finance Analyst"
        }
    )

    assert response.status_code == 302
    assert response.headers["Location"] == "/hr/employees"

    updated_employee = rbac_db.execute(
        "SELECT * FROM employees WHERE id = ?",
        (employee["id"],)
    ).fetchone()

    assert updated_employee["name"] == "HR Updated Employee"
    assert updated_employee["department"] == "Finance"


def test_hr_can_view_employee_profile(hr_client, rbac_db):

    employee = rbac_db.execute(
        "SELECT id, name FROM employees ORDER BY id LIMIT 1"
    ).fetchone()

    response = hr_client.get(
        f"/employee/{employee['id']}"
    )

    assert response.status_code == 200
    assert employee["name"].encode() in response.data
    assert b"/hr/employees" in response.data



# ============================================================
# HR RESTRICTED OPERATION SECURITY TESTS
# ============================================================

def test_hr_cannot_delete_employee(hr_client, rbac_db):

    employee = rbac_db.execute(
        "SELECT id FROM employees ORDER BY id LIMIT 1"
    ).fetchone()

    response = hr_client.post(
        f"/delete/{employee['id']}"
    )

    assert response.status_code == 403

    existing_employee = rbac_db.execute(
        "SELECT id FROM employees WHERE id = ?",
        (employee["id"],)
    ).fetchone()

    assert existing_employee is not None


def test_hr_cannot_export_employees(hr_client):

    response = hr_client.get("/export")

    assert response.status_code == 403


@pytest.mark.parametrize(
    "method, path",
    [
        ("GET", "/payroll"),
        ("POST", "/payroll/salary"),
        ("POST", "/payroll/generate"),
        ("POST", "/payroll/1/status"),
        ("GET", "/payroll/1/payslip")
    ]
)
def test_hr_cannot_access_payroll(hr_client, method, path):

    response = hr_client.open(
        path,
        method=method
    )

    assert response.status_code == 403


def test_hr_cannot_access_admin_dashboard(hr_client):

    response = hr_client.get("/")

    assert response.status_code == 403


def test_hr_cannot_bypass_permissions_using_session(hr_client):

    with hr_client.session_transaction() as session:
        session["role"] = "admin"

    response = hr_client.get("/payroll")

    assert response.status_code == 403





# ============================================================
# EMPLOYEE RESTRICTED OPERATION SECURITY TESTS
# ============================================================

@pytest.fixture
def employee_client(rbac_db, monkeypatch):

    conn = rbac_db

    employee = conn.execute(
        "SELECT id FROM employees ORDER BY id LIMIT 1"
    ).fetchone()

    conn.execute(
        """
        INSERT INTO admins
        (username, password_hash, role, employee_id)
        VALUES (?, ?, ?, ?)
        """,
        (
            "employee_security_user",
            "dummy_hash",
            "employee",
            employee["id"]
        )
    )

    account = conn.execute(
        "SELECT id FROM admins WHERE username = ?",
        ("employee_security_user",)
    ).fetchone()

    conn.commit()

    monkeypatch.setitem(
        app_module.app.config, "TESTING", True
    )

    monkeypatch.setitem(
        app_module.app.config, "WTF_CSRF_ENABLED", False
    )

    with app_module.app.test_client() as client:

        with client.session_transaction() as session:
            session["admin_id"] = account["id"]
            session["session_version"] = 1
            session["admin_username"] = "employee_security_user"
            session["role"] = "employee"
            session["employee_id"] = employee["id"]

        yield client


@pytest.mark.parametrize(
    "method, path",
    [
        ("GET", "/"),
        ("GET", "/hr/dashboard"),
        ("GET", "/hr/employees"),
        ("POST", "/add"),
        ("GET", "/edit/1"),
        ("POST", "/edit/1"),
        ("GET", "/employee/1"),
        ("POST", "/delete/1"),
        ("GET", "/export"),
        ("GET", "/payroll"),
        ("POST", "/payroll/salary"),
        ("POST", "/payroll/generate"),
        ("POST", "/payroll/1/status"),
        ("GET", "/payroll/1/payslip")
    ]
)
def test_employee_restricted_operations(
    employee_client, method, path
):

    response = employee_client.open(
        path,
        method=method
    )

    assert response.status_code == 403


def test_employee_cannot_impersonate_hr(employee_client):

    with employee_client.session_transaction() as session:
        session["role"] = "hr"

    response = employee_client.get("/hr/employees")

    assert response.status_code == 403


def test_employee_cannot_impersonate_admin(employee_client):

    with employee_client.session_transaction() as session:
        session["role"] = "admin"

    response = employee_client.get("/")

    assert response.status_code == 403



# ============================================================
# HR ATTENDANCE MANAGEMENT FUNCTIONAL TESTS
# ============================================================

def test_hr_can_view_attendance(hr_client):

    response = hr_client.get("/attendance")

    assert response.status_code == 200
    assert b"/hr/dashboard" in response.data


def test_hr_can_filter_attendance(hr_client):

    response = hr_client.get(
        "/attendance?date=2026-11-25"
    )

    assert response.status_code == 200
    assert b"2026-11-25" in response.data


def test_hr_can_mark_attendance(hr_client, rbac_db):

    employee = rbac_db.execute(
        "SELECT id FROM employees ORDER BY id LIMIT 1"
    ).fetchone()

    response = hr_client.post(
        "/attendance/mark",
        data={
            "employee_id": employee["id"],
            "attendance_date": "2026-11-25",
            "status": "Present",
            "remarks": "Marked by HR"
        }
    )

    assert response.status_code == 302
    assert response.headers["Location"] == (
        "/attendance?date=2026-11-25"
    )

    record = rbac_db.execute(
        """
        SELECT * FROM attendance
        WHERE employee_id = ?
        AND attendance_date = ?
        """,
        (employee["id"], "2026-11-25")
    ).fetchone()

    assert record is not None
    assert record["status"] == "Present"
    assert record["remarks"] == "Marked by HR"


def test_hr_can_update_attendance(hr_client, rbac_db):

    employee = rbac_db.execute(
        "SELECT id FROM employees ORDER BY id LIMIT 1"
    ).fetchone()

    rbac_db.execute(
        """
        INSERT INTO attendance
        (employee_id, attendance_date, status, remarks)
        VALUES (?, ?, ?, ?)
        """,
        (
            employee["id"],
            "2026-11-25",
            "Absent",
            "Initial record"
        )
    )

    rbac_db.commit()

    response = hr_client.post(
        "/attendance/mark",
        data={
            "employee_id": employee["id"],
            "attendance_date": "2026-11-25",
            "status": "Present",
            "remarks": "Updated by HR"
        }
    )

    assert response.status_code == 302

    records = rbac_db.execute(
        """
        SELECT * FROM attendance
        WHERE employee_id = ?
        AND attendance_date = ?
        """,
        (employee["id"], "2026-11-25")
    ).fetchall()

    assert len(records) == 1
    assert records[0]["status"] == "Present"
    assert records[0]["remarks"] == "Updated by HR"


def test_hr_attendance_dashboard_navigation(hr_client):

    response = hr_client.get("/hr/dashboard")

    assert response.status_code == 200
    assert b"Manage Attendance" in response.data
    assert b'href="/attendance"' in response.data

# ============================================================
# ATTENDANCE RESTRICTION AND SECURITY TESTS
# ============================================================

def test_employee_cannot_view_attendance(employee_client):

    response = employee_client.get("/attendance")

    assert response.status_code == 403


def test_employee_cannot_filter_attendance(employee_client):

    response = employee_client.get(
        "/attendance?date=2026-11-25"
    )

    assert response.status_code == 403


def test_employee_cannot_mark_attendance(
    employee_client, rbac_db
):

    employee = rbac_db.execute(
        "SELECT id FROM employees ORDER BY id LIMIT 1"
    ).fetchone()

    response = employee_client.post(
        "/attendance/mark",
        data={
            "employee_id": employee["id"],
            "attendance_date": "2026-11-25",
            "status": "Present",
            "remarks": "Unauthorized attendance"
        }
    )

    assert response.status_code == 403

    record = rbac_db.execute(
        """
        SELECT * FROM attendance
        WHERE employee_id = ?
        AND attendance_date = ?
        """,
        (employee["id"], "2026-11-25")
    ).fetchone()

    assert record is None


def test_employee_cannot_update_attendance(
    employee_client, rbac_db
):

    employee = rbac_db.execute(
        "SELECT id FROM employees ORDER BY id LIMIT 1"
    ).fetchone()

    rbac_db.execute(
        """
        INSERT INTO attendance
        (employee_id, attendance_date, status, remarks)
        VALUES (?, ?, ?, ?)
        """,
        (
            employee["id"],
            "2026-11-25",
            "Absent",
            "Original attendance"
        )
    )

    rbac_db.commit()

    response = employee_client.post(
        "/attendance/mark",
        data={
            "employee_id": employee["id"],
            "attendance_date": "2026-11-25",
            "status": "Present",
            "remarks": "Unauthorized update"
        }
    )

    assert response.status_code == 403

    record = rbac_db.execute(
        """
        SELECT * FROM attendance
        WHERE employee_id = ?
        AND attendance_date = ?
        """,
        (employee["id"], "2026-11-25")
    ).fetchone()

    assert record["status"] == "Absent"
    assert record["remarks"] == "Original attendance"


def test_employee_cannot_bypass_attendance_permissions(
    employee_client
):

    with employee_client.session_transaction() as session:
        session["role"] = "hr"

    response = employee_client.get("/attendance")

    assert response.status_code == 403


@pytest.mark.parametrize(
    "method, path",
    [
        ("GET", "/attendance"),
        ("POST", "/attendance/mark")
    ]
)
def test_attendance_requires_login(
    rbac_db, monkeypatch, method, path
):

    monkeypatch.setitem(
        app_module.app.config, "TESTING", True
    )

    monkeypatch.setitem(
        app_module.app.config, "WTF_CSRF_ENABLED", False
    )

    with app_module.app.test_client() as client:

        response = client.open(
            path,
            method=method
        )

        assert response.status_code == 302
        assert "/login" in response.headers["Location"]


# ============================================================
# HR LEAVE MANAGEMENT FUNCTIONAL TESTS
# ============================================================

@pytest.fixture
def pending_leave(rbac_db):
    employee = rbac_db.execute(
        "SELECT id FROM employees ORDER BY id LIMIT 1"
    ).fetchone()

    rbac_db.execute(
        """
        INSERT INTO leave_requests
            (employee_id, leave_type, start_date,
             end_date, reason, status)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            employee["id"],
            "Casual",
            "2026-12-01",
            "2026-12-02",
            "HR leave testing",
            "Pending"
        )
    )

    rbac_db.commit()

    leave = rbac_db.execute(
        """
        SELECT id FROM leave_requests
        WHERE reason = ?
        """,
        ("HR leave testing",)
    ).fetchone()

    return leave["id"]


def test_hr_can_view_leaves(hr_client):
    response = hr_client.get("/leaves")

    assert response.status_code == 200
    assert b"Leave Request History" in response.data


def test_hr_cannot_see_leave_application_form(hr_client):
    response = hr_client.get("/leaves")

    assert response.status_code == 200
    assert b"Apply for Leave" not in response.data
    assert b"Submit Leave Request" not in response.data


def test_hr_leave_dashboard_navigation(hr_client):
    response = hr_client.get("/hr/dashboard")

    assert response.status_code == 200
    assert b"Manage Leaves" in response.data
    assert b'href="/leaves"' in response.data


def test_hr_leave_back_navigation(hr_client):
    response = hr_client.get("/leaves")

    assert response.status_code == 200
    assert b'href="/hr/dashboard"' in response.data


def test_hr_can_approve_leave(
    hr_client, rbac_db, pending_leave
):
    response = hr_client.post(
        f"/leaves/{pending_leave}/status",
        data={"status": "Approved"}
    )

    assert response.status_code == 302
    assert response.headers["Location"] == "/leaves"

    record = rbac_db.execute(
        "SELECT status FROM leave_requests WHERE id = ?",
        (pending_leave,)
    ).fetchone()

    assert record["status"] == "Approved"


def test_hr_can_reject_leave(
    hr_client, rbac_db, pending_leave
):
    response = hr_client.post(
        f"/leaves/{pending_leave}/status",
        data={"status": "Rejected"}
    )

    assert response.status_code == 302
    assert response.headers["Location"] == "/leaves"

    record = rbac_db.execute(
        "SELECT status FROM leave_requests WHERE id = ?",
        (pending_leave,)
    ).fetchone()

    assert record["status"] == "Rejected"


def test_hr_cannot_change_processed_leave(
    hr_client, rbac_db, pending_leave
):
    response = hr_client.post(
        f"/leaves/{pending_leave}/status",
        data={"status": "Approved"}
    )

    assert response.status_code == 302

    record = rbac_db.execute(
        "SELECT status FROM leave_requests WHERE id = ?",
        (pending_leave,)
    ).fetchone()

    assert record["status"] == "Approved"

    response = hr_client.post(
        f"/leaves/{pending_leave}/status",
        data={"status": "Rejected"}
    )

    assert response.status_code == 302

    record = rbac_db.execute(
        "SELECT status FROM leave_requests WHERE id = ?",
        (pending_leave,)
    ).fetchone()

    assert record["status"] == "Approved"

# ============================================================
# LEAVE MANAGEMENT SECURITY TESTS
# ============================================================

def test_hr_cannot_submit_leave(hr_client, rbac_db):
    employee = rbac_db.execute(
        "SELECT id FROM employees ORDER BY id LIMIT 1"
    ).fetchone()

    response = hr_client.post(
        "/leaves/apply",
        data={
            "employee_id": employee["id"],
            "leave_type": "Casual",
            "start_date": "2026-12-01",
            "end_date": "2026-12-02",
            "reason": "Unauthorized HR application"
        }
    )

    assert response.status_code == 403

    record = rbac_db.execute(
        "SELECT id FROM leave_requests WHERE reason = ?",
        ("Unauthorized HR application",)
    ).fetchone()

    assert record is None


def test_employee_cannot_view_all_leaves(employee_client):
    response = employee_client.get("/leaves")

    assert response.status_code == 403


def test_employee_cannot_submit_admin_leave(
    employee_client, rbac_db
):
    employee = rbac_db.execute(
        "SELECT id FROM employees ORDER BY id LIMIT 1"
    ).fetchone()

    response = employee_client.post(
        "/leaves/apply",
        data={
            "employee_id": employee["id"],
            "leave_type": "Sick",
            "start_date": "2026-12-01",
            "end_date": "2026-12-02",
            "reason": "Unauthorized employee application"
        }
    )

    assert response.status_code == 403

    record = rbac_db.execute(
        "SELECT id FROM leave_requests WHERE reason = ?",
        ("Unauthorized employee application",)
    ).fetchone()

    assert record is None


@pytest.mark.parametrize(
    "status", ["Approved", "Rejected"]
)
def test_employee_cannot_update_leave_status(
    employee_client, rbac_db, pending_leave, status
):
    response = employee_client.post(
        f"/leaves/{pending_leave}/status",
        data={"status": status}
    )

    assert response.status_code == 403

    record = rbac_db.execute(
        "SELECT status FROM leave_requests WHERE id = ?",
        (pending_leave,)
    ).fetchone()

    assert record["status"] == "Pending"


def test_employee_cannot_bypass_leave_permissions(
    employee_client
):
    with employee_client.session_transaction() as session:
        session["role"] = "hr"

    response = employee_client.get("/leaves")

    assert response.status_code == 403


@pytest.mark.parametrize(
    "method, path",
    [
        ("GET", "/leaves"),
        ("POST", "/leaves/apply"),
        ("POST", "/leaves/1/status")
    ]
)
def test_leave_management_requires_login(
    rbac_db, monkeypatch, method, path
):
    monkeypatch.setitem(
        app_module.app.config, "TESTING", True
    )

    monkeypatch.setitem(
        app_module.app.config, "WTF_CSRF_ENABLED", False
    )

    with app_module.app.test_client() as client:
        response = client.open(path, method=method)

        assert response.status_code == 302
        assert "/login" in response.headers["Location"]


def test_hr_cannot_bypass_leave_application_permissions(
    hr_client
):
    with hr_client.session_transaction() as session:
        session["role"] = "admin"

    response = hr_client.post("/leaves/apply")

    assert response.status_code == 403

# ============================================================
# EMPLOYEE OWNERSHIP SECURITY TESTS
# ============================================================

def test_employee_dashboard_without_session_mapping(employee_client):
    with employee_client.session_transaction() as session:
        session.pop("employee_id", None)

    response = employee_client.get("/employee/dashboard")

    assert response.status_code == 200


def test_employee_dashboard_with_fake_session_mapping(employee_client):
    with employee_client.session_transaction() as session:
        session["employee_id"] = 999999

    response = employee_client.get("/employee/dashboard")

    assert response.status_code == 200


def test_employee_dashboard_after_mapping_removed(
    employee_client, rbac_db
):
    rbac_db.execute(
        """
        UPDATE admins
        SET employee_id = NULL
        WHERE username = ?
        """,
        ("employee_security_user",)
    )
    rbac_db.commit()

    response = employee_client.get("/employee/dashboard")

    assert response.status_code == 403
    assert b"No linked employee record" in response.data


def test_employee_dashboard_after_role_changed(
    employee_client, rbac_db
):
    rbac_db.execute(
        """
        UPDATE admins
        SET role = ?
        WHERE username = ?
        """,
        ("hr", "employee_security_user")
    )
    rbac_db.commit()

    response = employee_client.get("/employee/dashboard")

    assert response.status_code == 403


def test_employee_dashboard_after_account_deleted(
    employee_client, rbac_db
):
    rbac_db.execute(
        "DELETE FROM admins WHERE username = ?",
        ("employee_security_user",)
    )
    rbac_db.commit()

    response = employee_client.get("/employee/dashboard")

    assert response.status_code == 302
    assert "/login" in response.headers["Location"]

    with employee_client.session_transaction() as session:
        assert "admin_id" not in session


# ============================================================
# EMPLOYEE MY PROFILE FUNCTIONAL AND SECURITY TESTS
# ============================================================

def test_employee_can_view_my_profile(employee_client):
    response = employee_client.get("/employee/profile")

    assert response.status_code == 200
    assert b"My Profile" in response.data
    assert b"Employee Information" in response.data
    assert b"Full Name" in response.data
    assert b"Department" in response.data
    assert b"Email Address" in response.data
    assert b"Phone Number" in response.data


def test_employee_profile_dashboard_navigation(employee_client):
    response = employee_client.get("/employee/dashboard")

    assert response.status_code == 200
    assert b"View My Profile" in response.data
    assert b'href="/employee/profile"' in response.data


def test_employee_profile_back_navigation(employee_client):
    response = employee_client.get("/employee/profile")

    assert response.status_code == 200
    assert b"Back to Dashboard" in response.data
    assert b'href="/employee/dashboard"' in response.data


def test_employee_profile_is_read_only(employee_client):
    response = employee_client.post(
        "/employee/profile",
        data={"name": "Unauthorized Update"}
    )

    assert response.status_code == 405


def test_hr_cannot_access_employee_self_profile(hr_client):
    response = hr_client.get("/employee/profile")

    assert response.status_code == 403


def test_admin_cannot_access_employee_self_profile(
    rbac_db, monkeypatch
):
    account = rbac_db.execute(
        "SELECT id FROM admins WHERE role = 'admin' LIMIT 1"
    ).fetchone()

    monkeypatch.setitem(
        app_module.app.config, "TESTING", True
    )

    with app_module.app.test_client() as client:
        with client.session_transaction() as session:
            session["admin_id"] = account["id"]
            session["session_version"] = 1
            session["role"] = "admin"

        response = client.get("/employee/profile")

        assert response.status_code == 403


def test_employee_profile_requires_login(
    rbac_db, monkeypatch
):
    monkeypatch.setitem(
        app_module.app.config, "TESTING", True
    )

    with app_module.app.test_client() as client:
        response = client.get("/employee/profile")

        assert response.status_code == 302
        assert "/login" in response.headers["Location"]


def test_employee_profile_data_isolation(
    employee_client, rbac_db
):
    account = rbac_db.execute(
        """
        SELECT employee_id
        FROM admins
        WHERE username = ?
        """,
        ("employee_security_user",)
    ).fetchone()

    own_id = account["employee_id"]

    rbac_db.execute(
        """
        UPDATE employees
        SET name = ?, email = ?, phone = ?
        WHERE id = ?
        """,
        (
            "Authorized Profile Alpha",
            "alpha@example.com",
            "1111111111",
            own_id
        )
    )

    rbac_db.execute(
        """
        INSERT INTO employees
        (name, department, email, phone)
        VALUES (?, ?, ?, ?)
        """,
        (
            "Restricted Profile Beta",
            "Finance",
            "beta@example.com",
            "2222222222"
        )
    )

    other = rbac_db.execute(
        "SELECT id FROM employees WHERE name = ?",
        ("Restricted Profile Beta",)
    ).fetchone()

    rbac_db.commit()

    with employee_client.session_transaction() as session:
        session["employee_id"] = other["id"]

    response = employee_client.get(
        f"/employee/profile?employee_id={other['id']}"
    )

    assert response.status_code == 200

    assert b"Authorized Profile Alpha" in response.data
    assert b"alpha@example.com" in response.data
    assert b"1111111111" in response.data

    assert b"Restricted Profile Beta" not in response.data
    assert b"beta@example.com" not in response.data
    assert b"2222222222" not in response.data


def test_employee_profile_after_mapping_removed(
    employee_client, rbac_db
):
    rbac_db.execute(
        """
        UPDATE admins
        SET employee_id = NULL
        WHERE username = ?
        """,
        ("employee_security_user",)
    )

    rbac_db.commit()

    response = employee_client.get("/employee/profile")

    assert response.status_code == 403
    assert b"No linked employee record" in response.data

# ============================================================
# EMPLOYEE MY ATTENDANCE FUNCTIONAL TESTS
# ============================================================

@pytest.fixture
def employee_attendance_records(employee_client, rbac_db):

    account = rbac_db.execute(
        "SELECT employee_id FROM admins WHERE username = ?",
        ("employee_security_user",)
    ).fetchone()

    employee_id = account["employee_id"]

    records = [
        (employee_id, "2026-11-20", "Present", "Regular attendance"),
        (employee_id, "2026-11-21", "Absent", "Absent record"),
        (employee_id, "2026-11-22", "Leave", "Approved leave"),
        (employee_id, "2026-10-15", "Present", "October attendance")
    ]

    for record in records:
        rbac_db.execute(
            """
            INSERT INTO attendance
            (employee_id, attendance_date, status, remarks)
            VALUES (?, ?, ?, ?)
            """,
            record
        )

    rbac_db.commit()

    return employee_id


def test_employee_can_view_my_attendance(employee_client):

    response = employee_client.get("/employee/attendance")

    assert response.status_code == 200
    assert b"My Attendance" in response.data
    assert b"Attendance History" in response.data
    assert b"Total Records" in response.data


def test_employee_attendance_dashboard_navigation(employee_client):

    response = employee_client.get("/employee/dashboard")

    assert response.status_code == 200
    assert b"View My Attendance" in response.data
    assert b'href="/employee/attendance"' in response.data


def test_employee_attendance_back_navigation(employee_client):

    response = employee_client.get("/employee/attendance")

    assert response.status_code == 200
    assert b"Back to Dashboard" in response.data
    assert b'href="/employee/dashboard"' in response.data


def test_employee_attendance_month_filter(
    employee_client, employee_attendance_records
):

    response = employee_client.get(
        "/employee/attendance?month=2026-11"
    )

    assert response.status_code == 200

    assert b"2026-11-20" in response.data
    assert b"2026-11-21" in response.data
    assert b"2026-11-22" in response.data

    assert b"2026-10-15" not in response.data
    assert b"October attendance" not in response.data


def test_employee_attendance_status_records(
    employee_client, employee_attendance_records
):

    response = employee_client.get(
        "/employee/attendance?month=2026-11"
    )

    assert response.status_code == 200

    assert b"Regular attendance" in response.data
    assert b"Absent record" in response.data
    assert b"Approved leave" in response.data

    assert b'class="status present"' in response.data
    assert b'class="status absent"' in response.data
    assert b'class="status leave"' in response.data


def test_employee_attendance_previous_month(
    employee_client, employee_attendance_records
):

    response = employee_client.get(
        "/employee/attendance?month=2026-10"
    )

    assert response.status_code == 200
    assert b"2026-10-15" in response.data
    assert b"October attendance" in response.data

    assert b"Regular attendance" not in response.data
    assert b"Absent record" not in response.data
    assert b"Approved leave" not in response.data


def test_employee_attendance_empty_month(
    employee_client, employee_attendance_records
):

    response = employee_client.get(
        "/employee/attendance?month=2025-01"
    )

    assert response.status_code == 200

    assert (
        b"No attendance records found for the selected month."
        in response.data
    )


def test_employee_attendance_invalid_month(employee_client):

    response = employee_client.get(
        "/employee/attendance?month=2026-13"
    )

    assert response.status_code == 302
    assert "/employee/attendance" in response.headers["Location"]

    with employee_client.session_transaction() as session:
        messages = session.get("_flashes", [])

        assert (
            "error", "Invalid attendance month."
        ) in messages

# ============================================================
# EMPLOYEE MY ATTENDANCE OWNERSHIP AND SECURITY TESTS
# ============================================================

def test_employee_attendance_summary_counts(
    employee_client, employee_attendance_records
):
    from flask import template_rendered

    captured = []

    def record_template(sender, template, context, **extra):
        captured.append(context)

    with template_rendered.connected_to(
        record_template, app_module.app
    ):
        response = employee_client.get(
            "/employee/attendance?month=2026-11"
        )

    assert response.status_code == 200
    assert len(captured) == 1

    assert captured[0]["stats"] == {
        "total": 3,
        "present": 1,
        "absent": 1,
        "leave": 1
    }


def test_employee_attendance_data_isolation(
    employee_client, employee_attendance_records, rbac_db
):
    own_id = employee_attendance_records

    rbac_db.execute(
        """
        INSERT INTO employees (name, department)
        VALUES (?, ?)
        """,
        ("Restricted Attendance Employee", "Finance")
    )

    other = rbac_db.execute(
        "SELECT id FROM employees WHERE name = ?",
        ("Restricted Attendance Employee",)
    ).fetchone()

    other_id = other["id"]

    assert own_id != other_id

    rbac_db.execute(
        """
        INSERT INTO attendance
        (employee_id, attendance_date, status, remarks)
        VALUES (?, ?, ?, ?)
        """,
        (
            other_id,
            "2026-11-25",
            "Present",
            "Confidential Other Employee Attendance"
        )
    )

    rbac_db.commit()

    response = employee_client.get(
        f"/employee/attendance?month=2026-11&employee_id={other_id}"
    )

    assert response.status_code == 200
    assert b"Regular attendance" in response.data
    assert b"Confidential Other Employee Attendance" not in response.data
    assert b"2026-11-25" not in response.data


def test_employee_attendance_ignores_session_mapping(
    employee_client, employee_attendance_records, rbac_db
):
    rbac_db.execute(
        """
        INSERT INTO employees (name, department)
        VALUES (?, ?)
        """,
        ("Session Spoof Employee", "Finance")
    )

    other = rbac_db.execute(
        "SELECT id FROM employees WHERE name = ?",
        ("Session Spoof Employee",)
    ).fetchone()

    rbac_db.execute(
        """
        INSERT INTO attendance
        (employee_id, attendance_date, status, remarks)
        VALUES (?, ?, ?, ?)
        """,
        (
            other["id"],
            "2026-11-26",
            "Absent",
            "Restricted Session Attendance"
        )
    )

    rbac_db.commit()

    with employee_client.session_transaction() as session:
        session["employee_id"] = other["id"]

    response = employee_client.get(
        "/employee/attendance?month=2026-11"
    )

    assert response.status_code == 200
    assert b"Regular attendance" in response.data
    assert b"Restricted Session Attendance" not in response.data


def test_employee_my_attendance_is_read_only(
    employee_client, employee_attendance_records, rbac_db
):
    response = employee_client.post(
        "/employee/attendance",
        data={
            "attendance_date": "2026-11-20",
            "status": "Absent",
            "remarks": "Unauthorized modification"
        }
    )

    assert response.status_code == 405

    record = rbac_db.execute(
        """
        SELECT status, remarks
        FROM attendance
        WHERE employee_id = ?
        AND attendance_date = ?
        """,
        (employee_attendance_records, "2026-11-20")
    ).fetchone()

    assert record["status"] == "Present"
    assert record["remarks"] == "Regular attendance"


def test_hr_cannot_access_employee_self_attendance(hr_client):

    response = hr_client.get("/employee/attendance")

    assert response.status_code == 403


def test_admin_cannot_access_employee_self_attendance(
    rbac_db, monkeypatch
):
    account = rbac_db.execute(
        "SELECT id FROM admins WHERE role = 'admin' LIMIT 1"
    ).fetchone()

    monkeypatch.setitem(
        app_module.app.config, "TESTING", True
    )

    with app_module.app.test_client() as client:
        with client.session_transaction() as session:
            session["admin_id"] = account["id"]
            session["session_version"] = 1
            session["role"] = "admin"

        response = client.get("/employee/attendance")

        assert response.status_code == 403


def test_employee_my_attendance_requires_login(
    rbac_db, monkeypatch
):
    monkeypatch.setitem(
        app_module.app.config, "TESTING", True
    )

    with app_module.app.test_client() as client:

        response = client.get("/employee/attendance")

        assert response.status_code == 302
        assert "/login" in response.headers["Location"]


def test_employee_attendance_after_mapping_removed(
    employee_client, rbac_db
):
    rbac_db.execute(
        """
        UPDATE admins
        SET employee_id = NULL
        WHERE username = ?
        """,
        ("employee_security_user",)
    )

    rbac_db.commit()

    response = employee_client.get("/employee/attendance")

    assert response.status_code == 403
    assert b"No linked employee record" in response.data


def test_employee_attendance_after_role_changed(
    employee_client, rbac_db
):
    rbac_db.execute(
        """
        UPDATE admins
        SET role = ?
        WHERE username = ?
        """,
        ("hr", "employee_security_user")
    )

    rbac_db.commit()

    response = employee_client.get("/employee/attendance")

    assert response.status_code == 403

# ============================================================
# EMPLOYEE MY LEAVE REQUESTS FUNCTIONAL TESTS
# ============================================================

@pytest.fixture
def employee_leave_records(employee_client, rbac_db):

    account = rbac_db.execute(
        "SELECT employee_id FROM admins WHERE username = ?",
        ("employee_security_user",)
    ).fetchone()

    employee_id = account["employee_id"]

    records = [
        (
            employee_id,
            "Sick",
            "2026-12-01",
            "2026-12-02",
            "Medical appointment",
            "Pending"
        ),
        (
            employee_id,
            "Casual",
            "2026-12-05",
            "2026-12-06",
            "Family function",
            "Approved"
        ),
        (
            employee_id,
            "Earned",
            "2026-12-10",
            "2026-12-12",
            "Personal vacation",
            "Rejected"
        )
    ]

    for record in records:
        rbac_db.execute(
            """
            INSERT INTO leave_requests
            (
                employee_id,
                leave_type,
                start_date,
                end_date,
                reason,
                status
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            record
        )

    rbac_db.commit()

    return employee_id


def test_employee_can_view_my_leaves(employee_client):

    response = employee_client.get("/employee/leaves")

    assert response.status_code == 200
    assert b"My Leave Requests" in response.data
    assert b"Apply for Leave" in response.data
    assert b"My Leave History" in response.data


def test_employee_leave_dashboard_navigation(employee_client):

    response = employee_client.get("/employee/dashboard")

    assert response.status_code == 200
    assert b"View My Leave Requests" in response.data
    assert b'href="/employee/leaves"' in response.data


def test_employee_leave_back_navigation(employee_client):

    response = employee_client.get("/employee/leaves")

    assert response.status_code == 200
    assert b"Back to Dashboard" in response.data
    assert b'href="/employee/dashboard"' in response.data


def test_employee_leave_application_form(employee_client):

    response = employee_client.get("/employee/leaves")

    assert response.status_code == 200

    assert b'action="/employee/leaves/apply"' in response.data
    assert b'name="leave_type"' in response.data
    assert b'name="start_date"' in response.data
    assert b'name="end_date"' in response.data
    assert b'name="reason"' in response.data
    assert b'name="csrf_token"' in response.data
    assert b'Submit Leave Request' in response.data

    assert b'name="employee_id"' not in response.data
    assert b'name="status"' not in response.data


def test_employee_leave_history(
    employee_client, employee_leave_records
):

    response = employee_client.get("/employee/leaves")

    assert response.status_code == 200

    assert b"Medical appointment" in response.data
    assert b"Family function" in response.data
    assert b"Personal vacation" in response.data

    assert b"2026-12-01" in response.data
    assert b"2026-12-05" in response.data
    assert b"2026-12-10" in response.data


def test_employee_leave_status_display(
    employee_client, employee_leave_records
):

    response = employee_client.get("/employee/leaves")

    assert response.status_code == 200

    assert b'class="status pending"' in response.data
    assert b'class="status approved"' in response.data
    assert b'class="status rejected"' in response.data


def test_employee_leave_summary_counts(
    employee_client, employee_leave_records
):
    from flask import template_rendered

    captured = []

    def record_template(sender, template, context, **extra):
        captured.append(context)

    with template_rendered.connected_to(
        record_template, app_module.app
    ):
        response = employee_client.get("/employee/leaves")

    assert response.status_code == 200
    assert len(captured) == 1

    assert captured[0]["stats"] == {
        "total": 3,
        "pending": 1,
        "approved": 1,
        "rejected": 1
    }


def test_employee_leave_empty_history(employee_client):

    response = employee_client.get("/employee/leaves")

    assert response.status_code == 200
    assert b"No leave requests found." in response.data

# ============================================================
# EMPLOYEE LEAVE SUBMISSION AND VALIDATION TESTS
# ============================================================

@pytest.mark.parametrize(
    "leave_type",
    ["Sick", "Casual", "Earned"]
)
def test_employee_can_submit_leave(
    employee_client, rbac_db, leave_type
):

    account = rbac_db.execute(
        "SELECT employee_id FROM admins WHERE username = ?",
        ("employee_security_user",)
    ).fetchone()

    response = employee_client.post(
        "/employee/leaves/apply",
        data={
            "leave_type": leave_type,
            "start_date": "2026-12-15",
            "end_date": "2026-12-17",
            "reason": "Employee leave submission test"
        },
        follow_redirects=True
    )

    assert response.status_code == 200

    assert (
        b"Leave request submitted successfully."
        in response.data
    )

    record = rbac_db.execute(
        """
        SELECT employee_id, leave_type, start_date,
               end_date, reason, status
        FROM leave_requests
        WHERE reason = ?
        """,
        ("Employee leave submission test",)
    ).fetchone()

    assert record is not None
    assert record["employee_id"] == account["employee_id"]
    assert record["leave_type"] == leave_type
    assert record["start_date"] == "2026-12-15"
    assert record["end_date"] == "2026-12-17"
    assert record["status"] == "Pending"


@pytest.mark.parametrize(
    "field, invalid_value, expected_message",
    [
        (
            "leave_type",
            "Invalid",
            "Please select a valid leave type."
        ),
        (
            "leave_type",
            "",
            "Please select a valid leave type."
        ),
        (
            "start_date",
            "invalid-date",
            "Invalid leave dates."
        ),
        (
            "end_date",
            "invalid-date",
            "Invalid leave dates."
        ),
        (
            "start_date",
            "",
            "Invalid leave dates."
        ),
        (
            "end_date",
            "",
            "Invalid leave dates."
        ),
        (
            "end_date",
            "2026-12-14",
            "End date cannot be before start date."
        ),
        (
            "reason",
            "",
            "Please provide a reason for leave."
        ),
        (
            "reason",
            "   ",
            "Please provide a reason for leave."
        ),
        (
            "reason",
            "A" * 501,
            "Reason must be 500 characters or fewer."
        )
    ]
)
def test_employee_leave_invalid_submission(
    employee_client,
    rbac_db,
    field,
    invalid_value,
    expected_message
):

    before = rbac_db.execute(
        "SELECT COUNT(*) AS total FROM leave_requests"
    ).fetchone()["total"]

    data = {
        "leave_type": "Casual",
        "start_date": "2026-12-15",
        "end_date": "2026-12-17",
        "reason": "Valid leave reason"
    }

    data[field] = invalid_value

    response = employee_client.post(
        "/employee/leaves/apply",
        data=data,
        follow_redirects=True
    )

    assert response.status_code == 200
    assert expected_message.encode() in response.data

    after = rbac_db.execute(
        "SELECT COUNT(*) AS total FROM leave_requests"
    ).fetchone()["total"]

    assert after == before


def test_employee_leave_same_day_allowed(
    employee_client, rbac_db
):

    response = employee_client.post(
        "/employee/leaves/apply",
        data={
            "leave_type": "Sick",
            "start_date": "2026-12-20",
            "end_date": "2026-12-20",
            "reason": "Single day leave test"
        },
        follow_redirects=True
    )

    assert response.status_code == 200

    record = rbac_db.execute(
        """
        SELECT start_date, end_date, status
        FROM leave_requests
        WHERE reason = ?
        """,
        ("Single day leave test",)
    ).fetchone()

    assert record is not None
    assert record["start_date"] == record["end_date"]
    assert record["status"] == "Pending"


def test_employee_leave_maximum_reason_length(
    employee_client, rbac_db
):

    reason = "A" * 500

    response = employee_client.post(
        "/employee/leaves/apply",
        data={
            "leave_type": "Earned",
            "start_date": "2026-12-21",
            "end_date": "2026-12-23",
            "reason": reason
        },
        follow_redirects=True
    )

    assert response.status_code == 200

    record = rbac_db.execute(
        """
        SELECT reason, status
        FROM leave_requests
        WHERE reason = ?
        """,
        (reason,)
    ).fetchone()

    assert record is not None
    assert len(record["reason"]) == 500
    assert record["status"] == "Pending"

# ============================================================
# EMPLOYEE LEAVE OWNERSHIP AND SECURITY TESTS
# ============================================================

@pytest.fixture
def other_leave_employee(employee_client, rbac_db):

    account = rbac_db.execute(
        "SELECT employee_id FROM admins WHERE username = ?",
        ("employee_security_user",)
    ).fetchone()

    employee = rbac_db.execute(
        """
        SELECT id FROM employees
        WHERE id != ?
        ORDER BY id
        LIMIT 1
        """,
        (account["employee_id"],)
    ).fetchone()

    other_id = employee["id"]

    rbac_db.execute(
        """
        INSERT INTO leave_requests
        (
            employee_id,
            leave_type,
            start_date,
            end_date,
            reason,
            status
        )
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            other_id,
            "Casual",
            "2026-12-25",
            "2026-12-26",
            "Restricted employee private leave",
            "Pending"
        )
    )

    rbac_db.commit()

    return other_id


def test_employee_leave_data_isolation(
    employee_client, other_leave_employee
):

    response = employee_client.get(
        "/employee/leaves"
    )

    assert response.status_code == 200

    assert (
        b"Restricted employee private leave"
        not in response.data
    )


def test_employee_leave_ignores_query_employee_id(
    employee_client, other_leave_employee
):

    response = employee_client.get(
        f"/employee/leaves?employee_id={other_leave_employee}"
    )

    assert response.status_code == 200

    assert (
        b"Restricted employee private leave"
        not in response.data
    )


def test_employee_leave_ignores_session_mapping(
    employee_client, other_leave_employee
):

    with employee_client.session_transaction() as session:
        session["employee_id"] = other_leave_employee

    response = employee_client.get("/employee/leaves")

    assert response.status_code == 200

    assert (
        b"Restricted employee private leave"
        not in response.data
    )


def test_employee_leave_ignores_forged_submission(
    employee_client, rbac_db, other_leave_employee
):

    account = rbac_db.execute(
        "SELECT employee_id FROM admins WHERE username = ?",
        ("employee_security_user",)
    ).fetchone()

    with employee_client.session_transaction() as session:
        session["employee_id"] = other_leave_employee

    response = employee_client.post(
        "/employee/leaves/apply",
        data={
            "employee_id": other_leave_employee,
            "leave_type": "Sick",
            "start_date": "2026-12-27",
            "end_date": "2026-12-28",
            "reason": "Forged leave submission test",
            "status": "Approved"
        }
    )

    assert response.status_code == 302

    record = rbac_db.execute(
        """
        SELECT employee_id, status
        FROM leave_requests
        WHERE reason = ?
        """,
        ("Forged leave submission test",)
    ).fetchone()

    assert record is not None
    assert record["employee_id"] == account["employee_id"]
    assert record["employee_id"] != other_leave_employee
    assert record["status"] == "Pending"


@pytest.mark.parametrize(
    "method, path",
    [
        ("GET", "/employee/leaves"),
        ("POST", "/employee/leaves/apply")
    ]
)
def test_hr_cannot_access_employee_leave_routes(
    hr_client, method, path
):

    response = hr_client.open(path, method=method)

    assert response.status_code == 403


@pytest.mark.parametrize(
    "method, path",
    [
        ("GET", "/employee/leaves"),
        ("POST", "/employee/leaves/apply")
    ]
)
def test_admin_cannot_access_employee_leave_routes(
    rbac_db, monkeypatch, method, path
):

    account = rbac_db.execute(
        "SELECT id FROM admins WHERE role = ? LIMIT 1",
        ("admin",)
    ).fetchone()

    monkeypatch.setitem(
        app_module.app.config, "TESTING", True
    )

    monkeypatch.setitem(
        app_module.app.config, "WTF_CSRF_ENABLED", False
    )

    with app_module.app.test_client() as client:

        with client.session_transaction() as session:
            session["admin_id"] = account["id"]
            session["session_version"] = 1
            session["role"] = "admin"

        response = client.open(path, method=method)

    assert response.status_code == 403


@pytest.mark.parametrize(
    "method, path",
    [
        ("GET", "/employee/leaves"),
        ("POST", "/employee/leaves/apply")
    ]
)
def test_guest_cannot_access_employee_leave_routes(
    rbac_db, monkeypatch, method, path
):

    monkeypatch.setitem(
        app_module.app.config, "TESTING", True
    )

    monkeypatch.setitem(
        app_module.app.config, "WTF_CSRF_ENABLED", False
    )

    with app_module.app.test_client() as client:

        response = client.open(path, method=method)

    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


@pytest.mark.parametrize(
    "method, path",
    [
        ("GET", "/employee/leaves"),
        ("POST", "/employee/leaves/apply")
    ]
)
def test_employee_leave_requires_database_mapping(
    employee_client, rbac_db, method, path
):

    rbac_db.execute(
        """
        UPDATE admins
        SET employee_id = NULL
        WHERE username = ?
        """,
        ("employee_security_user",)
    )

    rbac_db.commit()

    response = employee_client.open(
        path, method=method
    )

    assert response.status_code == 403


@pytest.mark.parametrize(
    "method, path",
    [
        ("GET", "/employee/leaves"),
        ("POST", "/employee/leaves/apply")
    ]
)
def test_employee_leave_checks_current_database_role(
    employee_client, rbac_db, method, path
):

    rbac_db.execute(
        """
        UPDATE admins
        SET role = 'hr'
        WHERE username = ?
        """,
        ("employee_security_user",)
    )

    rbac_db.commit()

    response = employee_client.open(
        path, method=method
    )

    assert response.status_code == 403


def test_employee_cannot_approve_own_leave(
    employee_client, rbac_db, employee_leave_records
):

    leave = rbac_db.execute(
        """
        SELECT id FROM leave_requests
        WHERE employee_id = ?
        AND status = 'Pending'
        LIMIT 1
        """,
        (employee_leave_records,)
    ).fetchone()

    response = employee_client.post(
        f"/leaves/{leave['id']}/status",
        data={"status": "Approved"}
    )

    assert response.status_code == 403

    record = rbac_db.execute(
        "SELECT status FROM leave_requests WHERE id = ?",
        (leave["id"],)
    ).fetchone()

    assert record["status"] == "Pending"


def test_employee_leave_requires_csrf_token(
    employee_client, rbac_db, monkeypatch
):

    monkeypatch.setitem(
        app_module.app.config, "WTF_CSRF_ENABLED", True
    )

    before = rbac_db.execute(
        "SELECT COUNT(*) AS total FROM leave_requests"
    ).fetchone()["total"]

    response = employee_client.post(
        "/employee/leaves/apply",
        data={
            "leave_type": "Casual",
            "start_date": "2026-12-29",
            "end_date": "2026-12-30",
            "reason": "Missing CSRF token test"
        }
    )

    assert response.status_code == 400

    after = rbac_db.execute(
        "SELECT COUNT(*) AS total FROM leave_requests"
    ).fetchone()["total"]

    assert after == before

# ============================================================
# EMPLOYEE LEAVE FINAL INTEGRATION TESTS
# ============================================================

@pytest.mark.parametrize(
    "final_status",
    ["Approved", "Rejected"]
)
def test_employee_hr_leave_workflow(
    employee_client, rbac_db, final_status
):

    employee_account = rbac_db.execute(
        """
        SELECT id, employee_id
        FROM admins
        WHERE username = ?
        """,
        ("employee_security_user",)
    ).fetchone()

    # Employee submits a leave request
    response = employee_client.post(
        "/employee/leaves/apply",
        data={
            "leave_type": "Casual",
            "start_date": "2026-12-30",
            "end_date": "2026-12-31",
            "reason": "Complete leave workflow test"
        }
    )

    assert response.status_code == 302

    leave = rbac_db.execute(
        """
        SELECT id, employee_id, status
        FROM leave_requests
        WHERE reason = ?
        """,
        ("Complete leave workflow test",)
    ).fetchone()

    assert leave is not None
    assert leave["status"] == "Pending"
    assert leave["employee_id"] == employee_account["employee_id"]

    # Create a temporary HR account
    rbac_db.execute(
        """
        INSERT INTO admins
        (username, password_hash, role)
        VALUES (?, ?, ?)
        """,
        (
            "hr_leave_integration_user",
            "dummy_hash",
            "hr"
        )
    )

    rbac_db.commit()

    hr_account = rbac_db.execute(
        "SELECT id FROM admins WHERE username = ?",
        ("hr_leave_integration_user",)
    ).fetchone()

    # Switch the test session to HR
    with employee_client.session_transaction() as session:
        session.clear()
        session["admin_id"] = hr_account["id"]
        session["session_version"] = 1
        session["admin_username"] = "hr_leave_integration_user"
        session["role"] = "hr"

    # HR views the employee's leave request
    response = employee_client.get("/leaves")

    assert response.status_code == 200
    assert b"Complete leave workflow test" in response.data

    # HR approves or rejects the request
    response = employee_client.post(
        f"/leaves/{leave['id']}/status",
        data={"status": final_status}
    )

    assert response.status_code == 302

    updated_leave = rbac_db.execute(
        "SELECT status FROM leave_requests WHERE id = ?",
        (leave["id"],)
    ).fetchone()

    assert updated_leave["status"] == final_status

    # Switch back to the employee session
    with employee_client.session_transaction() as session:
        session.clear()
        session["admin_id"] = employee_account["id"]
        session["session_version"] = 1
        session["admin_username"] = "employee_security_user"
        session["role"] = "employee"
        session["employee_id"] = employee_account["employee_id"]

    # Employee views the updated leave status
    from flask import template_rendered

    captured = []

    def record_template(sender, template, context, **extra):
        captured.append(context)

    with template_rendered.connected_to(
        record_template, app_module.app
    ):
        response = employee_client.get("/employee/leaves")

    assert response.status_code == 200
    assert b"Complete leave workflow test" in response.data

    records = captured[-1]["leave_requests"]

    matching = [
        record for record in records
        if record["id"] == leave["id"]
    ]

    assert len(matching) == 1
    assert matching[0]["status"] == final_status

    stats = captured[-1]["stats"]

    assert stats["total"] == 1
    assert stats["pending"] == 0
    assert stats[final_status.lower()] == 1


def test_employee_leave_valid_csrf_submission(
    employee_client, rbac_db, monkeypatch
):

    import re

    monkeypatch.setitem(
        app_module.app.config,
        "WTF_CSRF_ENABLED",
        True
    )

    response = employee_client.get("/employee/leaves")

    assert response.status_code == 200

    html = response.get_data(as_text=True)

    token_match = re.search(
        r'name="csrf_token"\s+value="([^"]+)"',
        html
    )

    assert token_match is not None

    csrf_token = token_match.group(1)

    response = employee_client.post(
        "/employee/leaves/apply",
        data={
            "csrf_token": csrf_token,
            "leave_type": "Sick",
            "start_date": "2026-12-30",
            "end_date": "2026-12-30",
            "reason": "Valid CSRF leave submission"
        },
        follow_redirects=True
    )

    assert response.status_code == 200

    assert (
        b"Leave request submitted successfully."
        in response.data
    )

    record = rbac_db.execute(
        """
        SELECT status
        FROM leave_requests
        WHERE reason = ?
        """,
        ("Valid CSRF leave submission",)
    ).fetchone()

    assert record is not None
    assert record["status"] == "Pending"

# ============================================================
# EMPLOYEE PAYSLIP FUNCTIONAL TESTS
# ============================================================

@pytest.fixture
def employee_payroll_records(employee_client, rbac_db):

    account = rbac_db.execute(
        """
        SELECT employee_id
        FROM admins
        WHERE username = ?
        """,
        ("employee_security_user",)
    ).fetchone()

    employee_id = account["employee_id"]

    records = [
        (
            employee_id, "2026-11",
            25000, 5000, 3000, 1000,
            32000, "Paid"
        ),
        (
            employee_id, "2026-10",
            24000, 5000, 3000, 1000,
            31000, "Paid"
        ),
        (
            employee_id, "2026-09",
            23000, 5000, 3000, 1000,
            30000, "Pending"
        )
    ]

    for record in records:

        rbac_db.execute(
            """
            INSERT INTO payroll_records (
                employee_id,
                payroll_month,
                basic_salary,
                hra,
                allowances,
                deductions,
                net_salary,
                payment_status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            record
        )

    rbac_db.commit()

    return employee_id


def test_employee_can_view_my_payslips(
    employee_client, employee_payroll_records
):

    response = employee_client.get(
        "/employee/payslips"
    )

    assert response.status_code == 200
    assert b"My Payslips" in response.data
    assert b"My Payroll History" in response.data


def test_employee_payslip_dashboard_navigation(
    employee_client
):

    response = employee_client.get(
        "/employee/dashboard"
    )

    assert response.status_code == 200

    assert (
        b'href="/employee/payslips"'
        in response.data
    )

    assert b"View My Payslips" in response.data


def test_employee_payslip_back_navigation(
    employee_client
):

    response = employee_client.get(
        "/employee/payslips"
    )

    assert response.status_code == 200

    assert (
        b'href="/employee/dashboard"'
        in response.data
    )

    assert b"Back to Dashboard" in response.data


def test_employee_payroll_history_display(
    employee_client, employee_payroll_records
):

    response = employee_client.get(
        "/employee/payslips"
    )

    assert response.status_code == 200

    assert b"2026-11" in response.data
    assert b"2026-10" in response.data
    assert b"2026-09" in response.data

    assert b"INR 32,000.00" in response.data
    assert b"INR 31,000.00" in response.data
    assert b"INR 30,000.00" in response.data

    assert (
        response.data.index(b"2026-11")
        < response.data.index(b"2026-10")
        < response.data.index(b"2026-09")
    )


def test_employee_payslip_summary_counts(
    employee_client, employee_payroll_records
):

    from flask import template_rendered

    captured = []

    def record_template(sender, template, context, **extra):
        captured.append(context)

    with template_rendered.connected_to(
        record_template, app_module.app
    ):

        response = employee_client.get(
            "/employee/payslips"
        )

    assert response.status_code == 200

    stats = captured[-1]["stats"]

    assert stats["total"] == 3
    assert stats["paid"] == 2
    assert stats["pending"] == 1


def test_employee_payslip_payment_status(
    employee_client,
    employee_payroll_records,
    rbac_db
):

    response = employee_client.get(
        "/employee/payslips"
    )

    assert response.status_code == 200

    assert b'class="status paid"' in response.data
    assert b'class="status pending"' in response.data

    assert b"Download PDF" in response.data
    assert b"Awaiting payment" in response.data

    records = rbac_db.execute(
        """
        SELECT id, payment_status
        FROM payroll_records
        WHERE employee_id = ?
        """,
        (employee_payroll_records,)
    ).fetchall()

    for record in records:

        download_link = (
            f"/employee/payslips/"
            f"{record['id']}/download"
        ).encode()

        if record["payment_status"] == "Paid":

            assert download_link in response.data

        else:

            assert download_link not in response.data


def test_employee_payslip_empty_history(
    employee_client
):

    response = employee_client.get(
        "/employee/payslips"
    )

    assert response.status_code == 200

    assert (
        b"No payroll records found."
        in response.data
    )


def test_employee_can_download_paid_payslip(
    employee_client,
    employee_payroll_records,
    rbac_db
):

    record = rbac_db.execute(
        """
        SELECT id, payroll_month
        FROM payroll_records
        WHERE employee_id = ?
          AND payment_status = 'Paid'
        ORDER BY payroll_month DESC
        LIMIT 1
        """,
        (employee_payroll_records,)
    ).fetchone()

    response = employee_client.get(
        f"/employee/payslips/{record['id']}/download"
    )

    assert response.status_code == 200

    assert response.mimetype == "application/pdf"

    assert response.data.startswith(b"%PDF-")

    filename = (
        f"payslip_{record['id']}_"
        f"{record['payroll_month']}.pdf"
    )

    assert filename in response.headers[
        "Content-Disposition"
    ]

    assert "attachment" in response.headers[
        "Content-Disposition"
    ]

    assert response.headers["Cache-Control"] == (
        "private, no-store"
    )

    assert response.headers[
        "X-Content-Type-Options"
    ] == "nosniff"

# ============================================================
# EMPLOYEE PAYSLIP OWNERSHIP AND SECURITY TESTS
# ============================================================






























# ============================================================
# EMPLOYEE PAYSLIP OWNERSHIP AND SECURITY TESTS
# ============================================================

@pytest.fixture
def other_employee_payroll(
    employee_payroll_records, rbac_db
):

    other_employee = rbac_db.execute(
        """
        SELECT id
        FROM employees
        WHERE id != ?
        ORDER BY id
        LIMIT 1
        """,
        (employee_payroll_records,)
    ).fetchone()

    assert other_employee is not None

    rbac_db.execute(
        """
        INSERT INTO payroll_records (
            employee_id,
            payroll_month,
            basic_salary,
            hra,
            allowances,
            deductions,
            net_salary,
            payment_status
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            other_employee["id"],
            "2026-08",
            90000,
            10000,
            5000,
            1000,
            104000,
            "Paid"
        )
    )

    rbac_db.commit()

    record = rbac_db.execute(
        """
        SELECT id, employee_id
        FROM payroll_records
        WHERE employee_id = ?
          AND payroll_month = ?
        """,
        (other_employee["id"], "2026-08")
    ).fetchone()

    return dict(record)


def test_employee_payslip_data_isolation(
    employee_client, other_employee_payroll
):

    response = employee_client.get(
        "/employee/payslips"
    )

    assert response.status_code == 200
    assert b"INR 32,000.00" in response.data
    assert b"INR 104,000.00" not in response.data
    assert b"2026-08" not in response.data


def test_employee_payslip_ignores_query_employee_id(
    employee_client, other_employee_payroll
):

    response = employee_client.get(
        "/employee/payslips"
        f"?employee_id={other_employee_payroll['employee_id']}"
    )

    assert response.status_code == 200
    assert b"INR 32,000.00" in response.data
    assert b"INR 104,000.00" not in response.data


def test_employee_payslip_ignores_session_mapping(
    employee_client, other_employee_payroll
):

    with employee_client.session_transaction() as session:

        session["employee_id"] = (
            other_employee_payroll["employee_id"]
        )

    response = employee_client.get(
        "/employee/payslips"
    )

    assert response.status_code == 200
    assert b"INR 32,000.00" in response.data
    assert b"INR 104,000.00" not in response.data


def test_employee_cannot_download_other_payslip(
    employee_client, other_employee_payroll
):

    response = employee_client.get(
        f"/employee/payslips/"
        f"{other_employee_payroll['id']}/download"
    )

    assert response.status_code == 404
    assert response.mimetype != "application/pdf"
    assert not response.data.startswith(b"%PDF-")


def test_employee_cannot_download_other_payslip_with_fake_session(
    employee_client, other_employee_payroll
):

    with employee_client.session_transaction() as session:

        session["employee_id"] = (
            other_employee_payroll["employee_id"]
        )

    response = employee_client.get(
        f"/employee/payslips/"
        f"{other_employee_payroll['id']}/download"
    )

    assert response.status_code == 404
    assert response.mimetype != "application/pdf"


def test_employee_cannot_download_pending_payslip(
    employee_client,
    employee_payroll_records,
    rbac_db
):

    record = rbac_db.execute(
        """
        SELECT id
        FROM payroll_records
        WHERE employee_id = ?
          AND payment_status = 'Pending'
        """,
        (employee_payroll_records,)
    ).fetchone()

    response = employee_client.get(
        f"/employee/payslips/{record['id']}/download"
    )

    assert response.status_code == 404
    assert response.mimetype != "application/pdf"


def test_employee_missing_payslip_returns_404(
    employee_client
):

    response = employee_client.get(
        "/employee/payslips/999999/download"
    )

    assert response.status_code == 404
    assert response.mimetype != "application/pdf"


def test_employee_payroll_history_cache_protection(
    employee_client, employee_payroll_records
):

    response = employee_client.get(
        "/employee/payslips"
    )

    assert response.status_code == 200

    assert response.headers["Cache-Control"] == (
        "private, no-store"
    )


@pytest.mark.parametrize(
    "path",
    [
        "/employee/payslips",
        "/employee/payslips/1/download"
    ]
)
def test_hr_cannot_access_employee_payslip_routes(
    hr_client, path
):

    response = hr_client.get(path)

    assert response.status_code == 403


@pytest.mark.parametrize(
    "path",
    [
        "/employee/payslips",
        "/employee/payslips/1/download"
    ]
)
def test_admin_cannot_access_employee_payslip_routes(
    rbac_db, monkeypatch, path
):

    account = rbac_db.execute(
        """
        SELECT id, username
        FROM admins
        WHERE role = 'admin'
        ORDER BY id
        LIMIT 1
        """
    ).fetchone()

    monkeypatch.setitem(
        app_module.app.config,
        "TESTING",
        True
    )

    with app_module.app.test_client() as client:

        with client.session_transaction() as session:

            session["admin_id"] = account["id"]
            session["session_version"] = 1
            session["admin_username"] = account["username"]
            session["role"] = "admin"

        response = client.get(path)

        assert response.status_code == 403


@pytest.mark.parametrize(
    "path",
    [
        "/employee/payslips",
        "/employee/payslips/1/download"
    ]
)
def test_guest_cannot_access_employee_payslip_routes(
    rbac_db, monkeypatch, path
):

    monkeypatch.setitem(
        app_module.app.config,
        "TESTING",
        True
    )

    with app_module.app.test_client() as client:

        response = client.get(path)

        assert response.status_code == 302
        assert "/login" in response.headers["Location"]


@pytest.mark.parametrize(
    "path",
    [
        "/employee/payslips",
        "/employee/payslips/1/download"
    ]
)
def test_employee_payslip_requires_database_mapping(
    employee_client, rbac_db, path
):

    rbac_db.execute(
        """
        UPDATE admins
        SET employee_id = NULL
        WHERE username = ?
        """,
        ("employee_security_user",)
    )

    rbac_db.commit()

    response = employee_client.get(path)

    assert response.status_code == 403


@pytest.mark.parametrize(
    "path",
    [
        "/employee/payslips",
        "/employee/payslips/1/download"
    ]
)
def test_employee_payslip_checks_current_database_role(
    employee_client, rbac_db, path
):

    rbac_db.execute(
        """
        UPDATE admins
        SET role = 'hr'
        WHERE username = ?
        """,
        ("employee_security_user",)
    )

    rbac_db.commit()

    response = employee_client.get(path)

    assert response.status_code == 403


@pytest.mark.parametrize(
    "path",
    [
        "/employee/payslips",
        "/employee/payslips/1/download"
    ]
)
def test_employee_payslip_routes_are_read_only(
    employee_client, rbac_db, path
):

    before = rbac_db.execute(
        "SELECT COUNT(*) AS total FROM payroll_records"
    ).fetchone()["total"]

    response = employee_client.post(
        path,
        data={
            "net_salary": "999999",
            "payment_status": "Paid"
        }
    )

    assert response.status_code == 405

    after = rbac_db.execute(
        "SELECT COUNT(*) AS total FROM payroll_records"
    ).fetchone()["total"]

    assert before == after

# ============================================================
# EMPLOYEE PAYSLIP FINAL INTEGRATION TESTS
# ============================================================

def test_admin_to_employee_payroll_workflow(
    employee_client, rbac_db
):

    employee_account = rbac_db.execute(
        """
        SELECT id, username, employee_id
        FROM admins
        WHERE username = ?
        """,
        ("employee_security_user",)
    ).fetchone()

    admin_account = rbac_db.execute(
        """
        SELECT id, username
        FROM admins
        WHERE role = 'admin'
        ORDER BY id
        LIMIT 1
        """
    ).fetchone()

    employee_id = employee_account["employee_id"]

    # Step 1: Switch to Admin account

    with employee_client.session_transaction() as session:

        session.clear()
        session["admin_id"] = admin_account["id"]
        session["session_version"] = 1
        session["admin_username"] = admin_account["username"]
        session["role"] = "admin"

    # Step 2: Configure employee salary

    response = employee_client.post(
        "/payroll/salary",
        data={
            "employee_id": str(employee_id),
            "basic_salary": "25000",
            "hra": "5000",
            "allowances": "3000",
            "deductions": "1000"
        }
    )

    assert response.status_code == 302

    salary = rbac_db.execute(
        """
        SELECT basic_salary, hra,
               allowances, deductions
        FROM employee_salaries
        WHERE employee_id = ?
        """,
        (employee_id,)
    ).fetchone()

    assert salary is not None
    assert salary["basic_salary"] == 25000

    # Step 3: Generate monthly payroll

    response = employee_client.post(
        "/payroll/generate",
        data={
            "employee_id": str(employee_id),
            "payroll_month": "2026-12"
        }
    )

    assert response.status_code == 302

    payroll = rbac_db.execute(
        """
        SELECT id, employee_id,
               net_salary, payment_status
        FROM payroll_records
        WHERE employee_id = ?
          AND payroll_month = ?
        """,
        (employee_id, "2026-12")
    ).fetchone()

    assert payroll is not None
    assert payroll["employee_id"] == employee_id
    assert payroll["net_salary"] == 32000
    assert payroll["payment_status"] == "Pending"

    payroll_id = payroll["id"]

    download_url = (
        f"/employee/payslips/{payroll_id}/download"
    )

    # Step 4: Switch to Employee account

    with employee_client.session_transaction() as session:

        session.clear()
        session["admin_id"] = employee_account["id"]
        session["session_version"] = 1
        session["admin_username"] = employee_account["username"]
        session["role"] = "employee"
        session["employee_id"] = employee_id

    # Step 5: Verify Pending payroll visibility

    response = employee_client.get(
        "/employee/payslips"
    )

    assert response.status_code == 200
    assert b"2026-12" in response.data
    assert b"INR 32,000.00" in response.data
    assert b'class="status pending"' in response.data
    assert b"Awaiting payment" in response.data
    assert download_url.encode() not in response.data

    # Pending PDF download must be rejected

    response = employee_client.get(download_url)

    assert response.status_code == 404

    # Step 6: Switch back to Admin account

    with employee_client.session_transaction() as session:

        session.clear()
        session["admin_id"] = admin_account["id"]
        session["session_version"] = 1
        session["admin_username"] = admin_account["username"]
        session["role"] = "admin"

    # Step 7: Mark payroll as Paid

    response = employee_client.post(
        f"/payroll/{payroll_id}/status",
        data={"status": "Paid"}
    )

    assert response.status_code == 302

    updated = rbac_db.execute(
        """
        SELECT payment_status, net_salary
        FROM payroll_records
        WHERE id = ?
        """,
        (payroll_id,)
    ).fetchone()

    assert updated["payment_status"] == "Paid"
    assert updated["net_salary"] == 32000

    # Step 8: Switch back to Employee account

    with employee_client.session_transaction() as session:

        session.clear()
        session["admin_id"] = employee_account["id"]
        session["session_version"] = 1
        session["admin_username"] = employee_account["username"]
        session["role"] = "employee"
        session["employee_id"] = employee_id

    # Step 9: Verify updated payment status

    response = employee_client.get(
        "/employee/payslips"
    )

    assert response.status_code == 200
    assert b'class="status paid"' in response.data
    assert download_url.encode() in response.data

    # Step 10: Download the Paid payslip

    response = employee_client.get(download_url)

    assert response.status_code == 200
    assert response.mimetype == "application/pdf"
    assert response.data.startswith(b"%PDF-")

    assert response.headers["Cache-Control"] == (
        "private, no-store"
    )


def test_employee_payslip_uses_saved_salary_snapshot(
    employee_client,
    employee_payroll_records,
    rbac_db,
    monkeypatch
):

    from decimal import Decimal

    employee_id = employee_payroll_records

    employee = rbac_db.execute(
        """
        SELECT name FROM employees
        WHERE id = ?
        """,
        (employee_id,)
    ).fetchone()

    # Configure a different current salary

    rbac_db.execute(
        """
        INSERT INTO employee_salaries (
            employee_id,
            basic_salary,
            hra,
            allowances,
            deductions
        )
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT (employee_id) DO UPDATE SET
            basic_salary = excluded.basic_salary,
            hra = excluded.hra,
            allowances = excluded.allowances,
            deductions = excluded.deductions
        """,
        (employee_id, 50000, 10000, 6000, 2000)
    )

    rbac_db.commit()

    payroll = rbac_db.execute(
        """
        SELECT id
        FROM payroll_records
        WHERE employee_id = ?
          AND payroll_month = ?
        """,
        (employee_id, "2026-11")
    ).fetchone()

    captured = {}

    original_generator = app_module.generate_payslip_pdf

    def capture_payslip(data):

        captured.update(data)

        return original_generator(data)

    monkeypatch.setattr(
        app_module,
        "generate_payslip_pdf",
        capture_payslip
    )

    response = employee_client.get(
        f"/employee/payslips/{payroll['id']}/download"
    )

    assert response.status_code == 200
    assert response.data.startswith(b"%PDF-")

    # Verify the original monthly salary snapshot

    assert captured["employee_name"] == employee["name"]
    assert captured["payroll_month"] == "2026-11"
    assert captured["payment_status"] == "Paid"

    expected_amounts = {
        "basic_salary": "25000.00",
        "hra": "5000.00",
        "allowances": "3000.00",
        "deductions": "1000.00",
        "gross_salary": "33000.00",
        "net_salary": "32000.00"
    }

    for field, expected in expected_amounts.items():

        assert Decimal(str(captured[field])) == (
            Decimal(expected)
        )


def test_employee_unavailable_payslips_do_not_generate_pdf(
    employee_client,
    employee_payroll_records,
    other_employee_payroll,
    rbac_db,
    monkeypatch
):

    pending = rbac_db.execute(
        """
        SELECT id
        FROM payroll_records
        WHERE employee_id = ?
          AND payment_status = 'Pending'
        """,
        (employee_payroll_records,)
    ).fetchone()

    def forbidden_generator(data):

        pytest.fail(
            "PDF generation must not run "
            "for unavailable payslips."
        )

    monkeypatch.setattr(
        app_module,
        "generate_payslip_pdf",
        forbidden_generator
    )

    unavailable_ids = [
        pending["id"],
        other_employee_payroll["id"],
        999999
    ]

    responses = []

    for payroll_id in unavailable_ids:

        response = employee_client.get(
            f"/employee/payslips/{payroll_id}/download"
        )

        assert response.status_code == 404
        assert response.mimetype != "application/pdf"

        responses.append(response.data)

    # All unavailable records return the same message

    assert responses[0] == responses[1] == responses[2]

# ============================================================
# EMPLOYEE DASHBOARD FINAL INTEGRATION TESTS
# ============================================================

def test_employee_complete_dashboard_navigation(
    employee_client
):

    features = [
        (
            "/employee/profile",
            b"My Profile"
        ),
        (
            "/employee/attendance",
            b"My Attendance"
        ),
        (
            "/employee/leaves",
            b"My Leave Requests"
        ),
        (
            "/employee/payslips",
            b"My Payslips"
        )
    ]

    dashboard = employee_client.get(
        "/employee/dashboard"
    )

    assert dashboard.status_code == 200

    assert (
        b"Employee Self-Service Dashboard"
        in dashboard.data
    )

    assert b"Coming soon" not in dashboard.data

    for path, title in features:

        # Verify dashboard navigation link

        assert (
            f'href="{path}"'.encode()
            in dashboard.data
        )

        # Open the employee feature

        response = employee_client.get(path)

        assert response.status_code == 200
        assert title in response.data

        # Verify back navigation

        assert (
            b'href="/employee/dashboard"'
            in response.data
        )

        # Return to the dashboard

        dashboard = employee_client.get(
            "/employee/dashboard"
        )

        assert dashboard.status_code == 200


def test_employee_session_preserved_across_features(
    employee_client, rbac_db
):

    account = rbac_db.execute(
        """
        SELECT id, employee_id
        FROM admins
        WHERE username = ?
        """,
        ("employee_security_user",)
    ).fetchone()

    paths = [
        "/employee/dashboard",
        "/employee/profile",
        "/employee/attendance",
        "/employee/leaves",
        "/employee/payslips"
    ]

    for path in paths:

        response = employee_client.get(path)

        assert response.status_code == 200

        with employee_client.session_transaction() as session:

            assert session["admin_id"] == account["id"]

            assert session["role"] == "employee"

            assert (
                session["employee_id"]
                == account["employee_id"]
            )


def test_employee_logout_blocks_all_self_service_pages(
    employee_client
):

    response = employee_client.post(
        "/logout"
    )

    assert response.status_code == 302

    with employee_client.session_transaction() as session:

        assert "admin_id" not in session
        assert "role" not in session
        assert "employee_id" not in session

    paths = [
        "/employee/dashboard",
        "/employee/profile",
        "/employee/attendance",
        "/employee/leaves",
        "/employee/payslips",
        "/employee/payslips/1/download"
    ]

    for path in paths:

        response = employee_client.get(path)

        assert response.status_code == 302

        assert (
            "/login"
            in response.headers["Location"]
        )

    response = employee_client.post(
        "/employee/leaves/apply",
        data={
            "leave_type": "Casual",
            "start_date": "2026-12-01",
            "end_date": "2026-12-02",
            "reason": "Unauthorized request"
        }
    )

    assert response.status_code == 302
    assert "/login" in response.headers["Location"]
