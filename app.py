import os
import csv
import sqlite3
from io import StringIO
from decimal import Decimal
from functools import wraps
from datetime import date, datetime, timedelta, timezone

from payroll import calculate_salary
from payslip import generate_payslip_pdf

from dotenv import load_dotenv

from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, Response, send_file, g
)

from flask_wtf.csrf import CSRFProtect, CSRFError
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address


# Load local environment variables
load_dotenv()

app = Flask(__name__)

# Trusted reverse proxy configuration
trusted_proxy_count = int(
    os.environ.get("TRUSTED_PROXY_COUNT", "0")
)


if trusted_proxy_count > 0:
    app.wsgi_app = ProxyFix(
        app.wsgi_app,
        x_for=trusted_proxy_count,
        x_proto=0
    )




# ============================================================
# SECURITY CONFIGURATION
# ============================================================

secret_key = os.environ.get("SECRET_KEY")
admin_username = os.environ.get("ADMIN_USERNAME")
admin_password = os.environ.get("ADMIN_PASSWORD")

if not secret_key or not admin_username or not admin_password:
    raise RuntimeError(
        "SECRET_KEY, ADMIN_USERNAME and ADMIN_PASSWORD must be configured."
    )

app.config["SECRET_KEY"] = secret_key
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("COOKIE_SECURE", "false").lower() == "true"
)
# Administrator session inactivity timeout
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)


@app.before_request
def enforce_admin_session_timeout():
    if "admin_id" not in session:
        return

    now = datetime.now(timezone.utc)
    last_activity = session.get("last_activity")

    if last_activity is not None:
        try:
            last_seen = datetime.fromisoformat(last_activity)

            if last_seen.tzinfo is None:
                raise ValueError("Missing timezone")

            if now - last_seen > timedelta(minutes=30):
                session.clear()
                flash("Your session has expired. Please log in again.", "error")
                return redirect(url_for("login"))

        except (ValueError, TypeError):
            session.clear()
            return redirect(url_for("login"))

    session["last_activity"] = now.isoformat()
csrf = CSRFProtect(app)


# ============================================================
# AUTHENTICATION CACHE CONTROL
# ============================================================

@app.after_request
def prevent_authentication_page_caching(response):
    if request.endpoint in ("login", "logout") or "admin_id" in session:

        # Preserve existing secure cache-control headers.
        if not (
            response.cache_control.no_store
            and response.cache_control.private
        ):
            response.headers["Cache-Control"] = (
                "no-store, no-cache, must-revalidate, "
                "private, max-age=0"
            )

        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"

    return response


# ============================================================
# CSRF ERROR HANDLING
# ============================================================

@app.errorhandler(CSRFError)
def handle_csrf_error(error):
    # Log diagnostic information without exposing credentials,
    # session cookies or CSRF token values.
    app.logger.warning(
        "CSRF validation failed: endpoint=%s method=%s reason=%s",
        request.endpoint,
        request.method,
        error.description
    )

    if request.endpoint == "login":
        if "admin_id" in session:
            return redirect(url_for("login"), code=303)

        session.clear()

        flash(
            "Your login session has expired or is invalid. "
            "Please log in again.",
            "error"
        )

        return redirect(url_for("login"), code=303)

    # Reject invalid requests to other protected endpoints.
    response = Response(
        "Your security token is invalid or expired. "
        "Please reopen the page and try again.",
        status=400,
        mimetype="text/plain"
    )

    response.headers["Cache-Control"] = "no-store"

    return response
# Rate limiting for administrator login
limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=[],
    storage_uri=os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
)

# Verify rate-limiter storage backend at startup
try:
    storage = limiter.storage
    backend_name = type(storage).__name__
    storage_healthy = storage.check()

    print(
        f"[SECURITY] Rate limiter storage: {backend_name}",
        flush=True
    )

    print(
        f"[SECURITY] Storage connectivity: "
        f"{'OK' if storage_healthy else 'FAILED'}",
        flush=True
    )

except Exception as exc:
    print(
        f"[SECURITY] Storage verification failed: "
        f"{type(exc).__name__}",
        flush=True
    )


# ============================================================
# DATABASE CONFIGURATION
# ============================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(BASE_DIR, "data", "employees.db")
DEFAULT_DATABASE = DATABASE


def use_postgres():
    # A monkeypatched DATABASE path keeps SQLite tests isolated.
    return bool(os.environ.get("DATABASE_URL")) and DATABASE == DEFAULT_DATABASE


class PostgresConnection:
    """Compatibility layer for existing SQLite-style route queries."""

    def __init__(self, connection):
        self.connection = connection

    def execute(self, query, parameters=()):
        return self.connection.execute(query.replace("?", "%s"), parameters)

    def executemany(self, query, parameters):
        with self.connection.cursor() as cursor:
            cursor.executemany(query.replace("?", "%s"), parameters)

    def commit(self):
        self.connection.commit()

    def rollback(self):
        self.connection.rollback()

    def close(self):
        self.connection.close()


def get_db_connection():
    if use_postgres():
        import psycopg
        from psycopg.rows import dict_row

        connection = psycopg.connect(
            os.environ["DATABASE_URL"],
            row_factory=dict_row,
            connect_timeout=15
        )
        return PostgresConnection(connection)

    os.makedirs(os.path.dirname(DATABASE), exist_ok=True)
    conn = sqlite3.connect(DATABASE, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


# ============================================================
# SQLITE DATABASE INITIALIZATION
# ============================================================

def init_db():
    if use_postgres():
        init_postgres_db()
        return

    conn = get_db_connection()

    try:
        # Serialize initialization across Gunicorn workers
        conn.execute("BEGIN IMMEDIATE")

        # Create employee table
        conn.execute("""
            CREATE TABLE IF NOT EXISTS employees (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                department TEXT NOT NULL
            )
        """)

        # Attendance records: one entry per employee per date
        conn.execute("""
            CREATE TABLE IF NOT EXISTS attendance (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                employee_id INTEGER NOT NULL,
                attendance_date TEXT NOT NULL,
                status TEXT NOT NULL
                    CHECK (status IN ('Present', 'Absent', 'Leave')),
                remarks TEXT,
                UNIQUE (employee_id, attendance_date),
                FOREIGN KEY (employee_id)
                    REFERENCES employees(id) ON DELETE CASCADE
            )
        """)

        # ====================================================
        # EMPLOYEE LEAVE MANAGEMENT TABLE (SQLITE)
        # ====================================================

        conn.execute("""
            CREATE TABLE IF NOT EXISTS leave_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                employee_id INTEGER NOT NULL,
                leave_type TEXT NOT NULL
                    CHECK (leave_type IN ('Sick', 'Casual', 'Earned')),
                start_date TEXT NOT NULL,
                end_date TEXT NOT NULL,
                reason TEXT,
                status TEXT NOT NULL DEFAULT 'Pending'
                    CHECK (status IN ('Pending', 'Approved', 'Rejected')),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                CHECK (end_date >= start_date),
                FOREIGN KEY (employee_id)
                    REFERENCES employees(id) ON DELETE CASCADE
            )
        """)

        # Payroll salary configuration (one record per employee)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS employee_salaries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                employee_id INTEGER NOT NULL UNIQUE,
                basic_salary NUMERIC NOT NULL DEFAULT 0 CHECK (basic_salary >= 0),
                hra NUMERIC NOT NULL DEFAULT 0 CHECK (hra >= 0),
                allowances NUMERIC NOT NULL DEFAULT 0 CHECK (allowances >= 0),
                deductions NUMERIC NOT NULL DEFAULT 0 CHECK (deductions >= 0),
                FOREIGN KEY (employee_id)
                    REFERENCES employees(id) ON DELETE CASCADE
            )
        """)

        # Monthly payroll snapshot; amounts must be calculated by the app
        conn.execute("""
            CREATE TABLE IF NOT EXISTS payroll_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                employee_id INTEGER NOT NULL,
                payroll_month TEXT NOT NULL,
                basic_salary NUMERIC NOT NULL CHECK (basic_salary >= 0),
                hra NUMERIC NOT NULL CHECK (hra >= 0),
                allowances NUMERIC NOT NULL CHECK (allowances >= 0),
                deductions NUMERIC NOT NULL CHECK (deductions >= 0),
                net_salary NUMERIC NOT NULL CHECK (net_salary >= 0),
                payment_status TEXT NOT NULL DEFAULT 'Pending'
                    CHECK (payment_status IN ('Pending', 'Paid')),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE (employee_id, payroll_month),
                CHECK (length(payroll_month) = 7 AND substr(payroll_month, 5, 1) = '-'),
                FOREIGN KEY (employee_id)
                    REFERENCES employees(id) ON DELETE CASCADE
            )
        """)

        # Create admin table
        conn.execute("""
            CREATE TABLE IF NOT EXISTS admins (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL
            )
        """)

        # RBAC migration for existing SQLite accounts
        admin_columns = {
            row["name"]
            for row in conn.execute(
                "PRAGMA table_info(admins)"
            ).fetchall()
        }

        if "role" not in admin_columns:
            conn.execute("""
                ALTER TABLE admins
                ADD COLUMN role TEXT NOT NULL DEFAULT 'admin'
                CHECK (role IN ('admin', 'hr', 'employee'))
            """)

        if "employee_id" not in admin_columns:
            conn.execute("""
                ALTER TABLE admins
                ADD COLUMN employee_id INTEGER
                REFERENCES employees(id) ON DELETE CASCADE
            """)

        # Account activation migration for SQLite
        if "is_active" not in admin_columns:
            conn.execute("""
                ALTER TABLE admins
                ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1
                CHECK (is_active IN (0, 1))
            """)


        conn.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS
            idx_admins_employee_id
            ON admins(employee_id)
        """)

        # Session version migration for SQLite
        if "session_version" not in admin_columns:
            conn.execute("""
                ALTER TABLE admins
                ADD COLUMN session_version INTEGER
                NOT NULL DEFAULT 1
                CHECK (session_version >= 1)
            """)


        # Check existing employee columns
        existing_columns = {
            row["name"]
            for row in conn.execute(
                "PRAGMA table_info(employees)"
            ).fetchall()
        }


        # Add missing employee columns
        new_columns = {
            "email": "TEXT",
            "phone": "TEXT",
            "designation": "TEXT"
        }

        for column_name, column_type in new_columns.items():
            if column_name not in existing_columns:
                conn.execute(
                    f"ALTER TABLE employees ADD COLUMN {column_name} {column_type}"
                )

        # Insert admin only if the username does not already exist
        conn.execute(
            """
            INSERT OR IGNORE INTO admins (username, password_hash)
            VALUES (?, ?)
            """,
            (
                admin_username,
                generate_password_hash(admin_password)
            )
        )

        # Add sample employees only when the table is empty
        count = conn.execute(
            "SELECT COUNT(*) FROM employees"
        ).fetchone()[0]

        if count == 0:
            conn.executemany(
                "INSERT INTO employees (name, department) VALUES (?, ?)",
                [
                    ("Rahul", "IT"),
                    ("Priya", "HR")
                ]
            )

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


# ============================================================
# POSTGRESQL DATABASE INITIALIZATION
# ============================================================

def init_postgres_db():
    conn = get_db_connection()

    try:
        # Prevent simultaneous Gunicorn workers from initializing together
        conn.execute("SELECT pg_advisory_xact_lock(48291017)")

        # Create employees table
        conn.execute("""
            CREATE TABLE IF NOT EXISTS employees (
                id BIGSERIAL PRIMARY KEY,
                name TEXT NOT NULL,
                department TEXT NOT NULL,
                email TEXT,
                phone TEXT,
                designation TEXT
            )
        """)

        # Create admins table
        conn.execute("""
            CREATE TABLE IF NOT EXISTS admins (
                id BIGSERIAL PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL
            )
        """)

        # Create attendance table for PostgreSQL
        conn.execute("""
            CREATE TABLE IF NOT EXISTS attendance (
                id BIGSERIAL PRIMARY KEY,
                employee_id BIGINT NOT NULL
                    REFERENCES employees(id) ON DELETE CASCADE,
                attendance_date DATE NOT NULL,
                status TEXT NOT NULL
                    CHECK (status IN ('Present', 'Absent', 'Leave')),
                remarks TEXT,
                UNIQUE (employee_id, attendance_date)
            )
        """)

        # ====================================================
        # EMPLOYEE LEAVE MANAGEMENT TABLE (POSTGRESQL)
        # ====================================================

        conn.execute("""
            CREATE TABLE IF NOT EXISTS leave_requests (
                id BIGSERIAL PRIMARY KEY,
                employee_id BIGINT NOT NULL
                    REFERENCES employees(id) ON DELETE CASCADE,
                leave_type TEXT NOT NULL
                    CHECK (leave_type IN ('Sick', 'Casual', 'Earned')),
                start_date DATE NOT NULL,
                end_date DATE NOT NULL,
                reason TEXT,
                status TEXT NOT NULL DEFAULT 'Pending'
                    CHECK (status IN ('Pending', 'Approved', 'Rejected')),
                created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
                CHECK (end_date >= start_date)
            )
        """)

        # Payroll salary configuration (one record per employee)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS employee_salaries (
                id BIGSERIAL PRIMARY KEY,
                employee_id BIGINT NOT NULL UNIQUE
                    REFERENCES employees(id) ON DELETE CASCADE,
                basic_salary NUMERIC(12, 2) NOT NULL DEFAULT 0 CHECK (basic_salary >= 0),
                hra NUMERIC(12, 2) NOT NULL DEFAULT 0 CHECK (hra >= 0),
                allowances NUMERIC(12, 2) NOT NULL DEFAULT 0 CHECK (allowances >= 0),
                deductions NUMERIC(12, 2) NOT NULL DEFAULT 0 CHECK (deductions >= 0)
            )
        """)

        # Monthly payroll snapshot; amounts must be calculated by the app
        conn.execute("""
            CREATE TABLE IF NOT EXISTS payroll_records (
                id BIGSERIAL PRIMARY KEY,
                employee_id BIGINT NOT NULL
                    REFERENCES employees(id) ON DELETE CASCADE,
                payroll_month TEXT NOT NULL,
                basic_salary NUMERIC(12, 2) NOT NULL CHECK (basic_salary >= 0),
                hra NUMERIC(12, 2) NOT NULL CHECK (hra >= 0),
                allowances NUMERIC(12, 2) NOT NULL CHECK (allowances >= 0),
                deductions NUMERIC(12, 2) NOT NULL CHECK (deductions >= 0),
                net_salary NUMERIC(12, 2) NOT NULL CHECK (net_salary >= 0),
                payment_status TEXT NOT NULL DEFAULT 'Pending'
                    CHECK (payment_status IN ('Pending', 'Paid')),
                created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE (employee_id, payroll_month),
                CHECK (payroll_month ~ '^[0-9]{4}-(0[1-9]|1[0-2])$')
            )
        """)

        # Add missing employee columns
        for column in ("email", "phone", "designation"):
            conn.execute(
                f"ALTER TABLE employees ADD COLUMN IF NOT EXISTS {column} TEXT"
            )

        # RBAC migration for existing PostgreSQL accounts
        conn.execute("""
            ALTER TABLE admins
            ADD COLUMN IF NOT EXISTS role TEXT NOT NULL
            DEFAULT 'admin'
            CHECK (role IN ('admin', 'hr', 'employee'))
        """)

        conn.execute("""
            ALTER TABLE admins
            ADD COLUMN IF NOT EXISTS employee_id BIGINT
            REFERENCES employees(id) ON DELETE CASCADE
        """)

        # Account activation migration for PostgreSQL
        conn.execute("""
            ALTER TABLE admins
            ADD COLUMN IF NOT EXISTS is_active INTEGER
            NOT NULL DEFAULT 1
            CHECK (is_active IN (0, 1))
        """)


        conn.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS
            idx_admins_employee_id
            ON admins(employee_id)
        """)

        # Session version migration for PostgreSQL
        conn.execute("""
            ALTER TABLE admins
            ADD COLUMN IF NOT EXISTS session_version
            INTEGER NOT NULL DEFAULT 1
            CHECK (session_version >= 1)
        """)


        # Insert admin if missing
        conn.execute(
            """
            INSERT INTO admins (username, password_hash)
            VALUES (?, ?)
            ON CONFLICT (username) DO NOTHING
            """,
            (
                admin_username,
                generate_password_hash(admin_password)
            )
        )

        # Add sample employees only when the table is empty
        count = conn.execute(
            "SELECT COUNT(*) AS total FROM employees"
        ).fetchone()["total"]

        if count == 0:
            conn.executemany(
                "INSERT INTO employees (name, department) VALUES (?, ?)",
                [
                    ("Rahul", "IT"),
                    ("Priya", "HR")
                ]
            )

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


# ============================================================
# ADMIN AUTHENTICATION
# ============================================================





def roles_required(*allowed_roles):
    def decorator(view_function):
        @wraps(view_function)
        def decorated_function(*args, **kwargs):

            account_id = session.get("admin_id")

            if account_id is None:
                return redirect(url_for("login"))

            conn = get_db_connection()

            try:
                account = conn.execute(
                    """
                    SELECT id, username, role,
                           employee_id, is_active,
                           session_version
                    FROM admins
                    WHERE id = ?
                    """,
                    (account_id,)
                ).fetchone()

            finally:
                conn.close()

            if (
                account is None
                or account["is_active"] != 1
                or session.get("session_version")
                != account["session_version"]
            ):
                session.clear()
                return redirect(url_for("login"))

            if account["role"] not in allowed_roles:
                return "Access denied. Insufficient permissions.", 403

            g.current_account = account

            return view_function(*args, **kwargs)

        return decorated_function

    return decorator



def admin_required(view_function):
    return roles_required("admin")(view_function)

def employee_required(view_function):
    @roles_required("employee")
    @wraps(view_function)
    def decorated_function(*args, **kwargs):
        account = g.current_account

        if account["employee_id"] is None:
            return "Access denied. No linked employee record.", 403

        conn = get_db_connection()

        try:
            employee = conn.execute(
                """
                SELECT id, name, department,
                       designation, email, phone
                FROM employees
                WHERE id = ?
                """,
                (account["employee_id"],)
            ).fetchone()

        finally:
            conn.close()

        if employee is None:
            return "Access denied. No linked employee record.", 403

        g.current_employee = employee

        return view_function(*args, **kwargs)

    return decorated_function




def redirect_to_role_dashboard(role):
    dashboards = {
        "admin": "home",
        "hr": "hr_dashboard",
        "employee": "employee_dashboard"
    }

    endpoint = dashboards.get(role)

    if endpoint is None:
        session.clear()
        return redirect(url_for("login"))

    return redirect(url_for(endpoint))

def employee_management_endpoint():
    if g.current_account["role"] == "hr":
        return "hr_employees"

    return "home"



# Username-based login rate limiting
def login_username_key():
    username = request.form.get("username", "").strip().lower()
    return "admin-login:" + username[:150]


@app.route("/login", methods=["GET", "POST"])

@limiter.limit(
    os.environ.get("LOGIN_IP_RATE_LIMIT", "5 per minute"),
    methods=["POST"]
)


@limiter.limit(
    os.environ.get("LOGIN_USERNAME_RATE_LIMIT", "5 per minute"),
    key_func=login_username_key,
    methods=["POST"]
)



def login():

    if "admin_id" in session:

        conn = get_db_connection()

        try:
            account = conn.execute(
                """
                SELECT role, is_active, session_version
                FROM admins
                WHERE id = ?
                """,
                (session["admin_id"],)
            ).fetchone()

        finally:
            conn.close()

        if (
            account is not None
            and account["is_active"] == 1
            and session.get("session_version")
            == account["session_version"]
        ):
            return redirect_to_role_dashboard(
                account["role"]
            )

        session.clear()

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip()

        password = request.form.get(
            "password", ""
        )

        conn = get_db_connection()

        try:
            admin = conn.execute(
                "SELECT * FROM admins WHERE username = ?",
                (username,)
            ).fetchone()

        finally:
            conn.close()

        if (
            admin
            and check_password_hash(
                admin["password_hash"], password
            )
            and admin["is_active"] == 1
        ):
            session.clear()

            session["admin_id"] = admin["id"]
            session["admin_username"] = admin["username"]
            session["role"] = admin["role"]
            session["employee_id"] = admin["employee_id"]
            session["session_version"] = admin["session_version"]

            session["last_activity"] = (
                datetime.now(timezone.utc).isoformat()
            )

            return redirect_to_role_dashboard(
                admin["role"]
            )

        flash(
            "Invalid username or password.",
            "error"
        )

    return render_template("login.html")




@app.route("/logout", methods=["POST"])
@roles_required("admin", "hr", "employee")
def logout():
    session.clear()
    flash("You have been logged out.", "success")

    return redirect(url_for("login"))



# ============================================================
# EMPLOYEE DASHBOARD
# ============================================================

# ============================================================
# HR DASHBOARD
# ============================================================

@app.route("/hr/dashboard")
@roles_required("hr")
def hr_dashboard():
    return render_template(
        "hr_dashboard.html",
        username=session.get("admin_username")
    )



# ============================================================
# HR EMPLOYEE MANAGEMENT
# ============================================================

@app.route("/hr/employees")
@roles_required("hr")
def hr_employees():
    conn = get_db_connection()

    try:
        employees = conn.execute(
            """
            SELECT id, name, department,
                   email, phone, designation
            FROM employees
            ORDER BY id
            """
        ).fetchall()
    finally:
        conn.close()

    return render_template(
        "hr_employees.html",
        employees=employees
    )





# ============================================================
# EMPLOYEE SELF-SERVICE DASHBOARD
# ============================================================


@app.route("/employee/dashboard")
@employee_required
def employee_dashboard():
    employee = g.current_employee

    return render_template(
        "employee_dashboard.html",
        username=employee["name"],
        employee=employee
    )


# ============================================================
# EMPLOYEE SELF-SERVICE - MY PROFILE
# ============================================================

@app.route("/employee/profile")
@employee_required
def employee_my_profile():
    employee = g.current_employee

    return render_template(
        "employee_my_profile.html",
        employee=employee
    )

# ============================================================
# EMPLOYEE SELF-SERVICE - MY ATTENDANCE
# ============================================================

@app.route("/employee/attendance", methods=["GET"])
@employee_required
def employee_my_attendance():

    employee = g.current_employee

    current_month = date.today().strftime("%Y-%m")

    selected_month = request.args.get(
        "month", current_month
    ).strip()

    try:
        month_start = date.fromisoformat(
            selected_month + "-01"
        )

        if month_start.strftime("%Y-%m") != selected_month:
            raise ValueError("Invalid month")

        if month_start.month == 12:
            next_month = date(
                month_start.year + 1, 1, 1
            )
        else:
            next_month = date(
                month_start.year,
                month_start.month + 1,
                1
            )

    except (ValueError, OverflowError):
        flash("Invalid attendance month.", "error")
        return redirect(
            url_for("employee_my_attendance")
        )

    conn = get_db_connection()

    try:
        attendance_records = conn.execute(
            """
            SELECT
                attendance_date,
                status,
                remarks
            FROM attendance
            WHERE employee_id = ?
                AND attendance_date >= ?
                AND attendance_date < ?
            ORDER BY attendance_date DESC
            """,
            (
                employee["id"],
                month_start.isoformat(),
                next_month.isoformat()
            )
        ).fetchall()

    finally:
        conn.close()

    stats = {
        "total": len(attendance_records),

        "present": sum(
            row["status"] == "Present"
            for row in attendance_records
        ),

        "absent": sum(
            row["status"] == "Absent"
            for row in attendance_records
        ),

        "leave": sum(
            row["status"] == "Leave"
            for row in attendance_records
        )
    }

    return render_template(
        "employee_my_attendance.html",
        employee=employee,
        attendance_records=attendance_records,
        selected_month=selected_month,
        stats=stats
    )

# ============================================================
# EMPLOYEE SELF-SERVICE LEAVE REQUESTS
# ============================================================

@app.route("/employee/leaves", methods=["GET"])
@employee_required
def employee_my_leaves():

    employee = g.current_employee

    conn = get_db_connection()

    try:
        leave_requests = conn.execute(
            """
            SELECT
                id,
                leave_type,
                start_date,
                end_date,
                reason,
                status,
                created_at
            FROM leave_requests
            WHERE employee_id = ?
            ORDER BY created_at DESC, id DESC
            """,
            (employee["id"],)
        ).fetchall()

    finally:
        conn.close()

    stats = {
        "total": len(leave_requests),

        "pending": sum(
            row["status"] == "Pending"
            for row in leave_requests
        ),

        "approved": sum(
            row["status"] == "Approved"
            for row in leave_requests
        ),

        "rejected": sum(
            row["status"] == "Rejected"
            for row in leave_requests
        )
    }

    return render_template(
        "employee_my_leaves.html",
        employee=employee,
        leave_requests=leave_requests,
        stats=stats
    )


@app.route("/employee/leaves/apply", methods=["POST"])
@employee_required
def employee_apply_leave():

    employee = g.current_employee

    leave_type = request.form.get("leave_type", "").strip()
    start_date_text = request.form.get("start_date", "").strip()
    end_date_text = request.form.get("end_date", "").strip()
    reason = request.form.get("reason", "").strip()

    try:
        start = date.fromisoformat(start_date_text)
        end = date.fromisoformat(end_date_text)

    except ValueError:
        flash("Invalid leave dates.", "error")
        return redirect(url_for("employee_my_leaves"))

    if leave_type not in {"Sick", "Casual", "Earned"}:
        flash("Please select a valid leave type.", "error")
        return redirect(url_for("employee_my_leaves"))

    if end < start:
        flash("End date cannot be before start date.", "error")
        return redirect(url_for("employee_my_leaves"))

    if not reason:
        flash("Please provide a reason for leave.", "error")
        return redirect(url_for("employee_my_leaves"))

    if len(reason) > 500:
        flash("Reason must be 500 characters or fewer.", "error")
        return redirect(url_for("employee_my_leaves"))

    conn = get_db_connection()

    try:
        conn.execute(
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
                employee["id"],
                leave_type,
                start.isoformat(),
                end.isoformat(),
                reason,
                "Pending"
            )
        )

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()

    flash("Leave request submitted successfully.", "success")

    return redirect(url_for("employee_my_leaves"))





@app.route("/")
@admin_required
def home():
    conn = get_db_connection()

    try:
        employees = conn.execute(
            "SELECT * FROM employees ORDER BY id"
        ).fetchall()
    finally:
        conn.close()

    return render_template(
        "index.html",
        employees=employees,
        admin_username=session.get("admin_username")
    )


# ============================================================
# ADD EMPLOYEE
# ============================================================


@app.route("/add", methods=["POST"])
@roles_required("admin", "hr")
def add_employee():

    name = request.form.get("name", "").strip()
    department = request.form.get("department", "").strip()
    email = request.form.get("email", "").strip()
    phone = request.form.get("phone", "").strip()
    designation = request.form.get("designation", "").strip()

    if name and department:
        conn = get_db_connection()

        try:
            conn.execute(
                """
                INSERT INTO employees
                (name, department, email, phone, designation)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    name,
                    department,
                    email,
                    phone,
                    designation
                )
            )

            conn.commit()

        finally:
            conn.close()

        flash("Employee added successfully.", "success")


    return redirect(url_for(employee_management_endpoint()))



# ============================================================
# EDIT EMPLOYEE
# ============================================================


@app.route("/edit/<int:employee_id>", methods=["GET", "POST"])
@roles_required("admin", "hr")
def edit_employee(employee_id):

    conn = get_db_connection()

    try:
        employee = conn.execute(
            "SELECT * FROM employees WHERE id = ?",
            (employee_id,)
        ).fetchone()

        if employee is None:
            return "Employee not found", 404

        if request.method == "POST":
            name = request.form.get("name", "").strip()
            department = request.form.get("department", "").strip()
            email = request.form.get("email", "").strip()
            phone = request.form.get("phone", "").strip()
            designation = request.form.get("designation", "").strip()

            if name and department:
                conn.execute(
                    """
                    UPDATE employees
                    SET name = ?, department = ?, email = ?,
                        phone = ?, designation = ?
                    WHERE id = ?
                    """,
                    (
                        name,
                        department,
                        email,
                        phone,
                        designation,
                        employee_id
                    )
                )

                conn.commit()


                flash("Employee updated successfully.", "success")

                return redirect(url_for(employee_management_endpoint()))


    finally:
        conn.close()

    return render_template("edit.html", employee=employee)


# ============================================================
# EMPLOYEE PROFILE
# ============================================================


@app.route("/employee/<int:employee_id>")
@roles_required("admin", "hr")
def employee_profile(employee_id):

    conn = get_db_connection()

    try:
        employee = conn.execute(
            "SELECT * FROM employees WHERE id = ?",
            (employee_id,)
        ).fetchone()
    finally:
        conn.close()

    if employee is None:
        return "Employee not found", 404

    return render_template("profile.html", employee=employee)


# ============================================================
# EXPORT EMPLOYEES TO CSV
# ============================================================

@app.route("/export")
@admin_required
def export_employees():
    conn = get_db_connection()

    try:
        employees = conn.execute(
            """
            SELECT id, name, email, phone, designation, department
            FROM employees
            ORDER BY id
            """
        ).fetchall()
    finally:
        conn.close()

    output = StringIO()
    writer = csv.writer(output)

    writer.writerow([
        "Employee ID",
        "Full Name",
        "Email",
        "Phone",
        "Job Designation",
        "Department"
    ])

    for employee in employees:
        writer.writerow([
            employee["id"],
            employee["name"],
            employee["email"] or "",
            employee["phone"] or "",
            employee["designation"] or "",
            employee["department"]
        ])

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition": "attachment; filename=employees.csv"
        }
    )


# ============================================================
# DELETE EMPLOYEE
# ============================================================

@app.route("/delete/<int:employee_id>", methods=["POST"])
@admin_required
def delete_employee(employee_id):
    conn = get_db_connection()

    try:
        conn.execute(
            "DELETE FROM employees WHERE id = ?",
            (employee_id,)
        )

        conn.commit()

    finally:
        conn.close()

    flash("Employee deleted successfully.", "success")

    return redirect(url_for("home"))


# ============================================================
# EMPLOYEE ATTENDANCE ROUTES
# ============================================================


@app.route("/attendance", methods=["GET"])
@roles_required("admin", "hr")
def attendance():

    selected_date = request.args.get(
        "date", date.today().isoformat()
    ).strip()

    try:
        selected_date = date.fromisoformat(selected_date).isoformat()
    except ValueError:
        flash("Invalid attendance date.", "error")
        return redirect(url_for("attendance"))

    conn = get_db_connection()

    try:
        employees = conn.execute(
            """
            SELECT
                e.id,
                e.name,
                e.department,
                a.status,
                a.remarks
            FROM employees AS e
            LEFT JOIN attendance AS a
                ON a.employee_id = e.id
                AND a.attendance_date = ?
            ORDER BY e.id
            """,
            (selected_date,)
        ).fetchall()

    finally:
        conn.close()

    stats = {
        "total": len(employees),
        "present": sum(
            row["status"] == "Present" for row in employees
        ),
        "absent": sum(
            row["status"] == "Absent" for row in employees
        ),
        "leave": sum(
            row["status"] == "Leave" for row in employees
        )
    }

    return render_template(
        "attendance.html",
        employees=employees,
        selected_date=selected_date,
        stats=stats
    )



@app.route("/attendance/mark", methods=["POST"])
@roles_required("admin", "hr")
def mark_attendance():

    employee_id_text = request.form.get(
        "employee_id", ""
    ).strip()

    attendance_date_text = request.form.get(
        "attendance_date", ""
    ).strip()

    status = request.form.get("status", "").strip()
    remarks = request.form.get("remarks", "").strip()

    try:
        employee_id = int(employee_id_text)

        if employee_id <= 0:
            raise ValueError("Invalid employee ID")

        attendance_date = date.fromisoformat(
            attendance_date_text
        ).isoformat()

    except ValueError:
        flash("Invalid employee or attendance date.", "error")
        return redirect(url_for("attendance"))

    if status not in {"Present", "Absent", "Leave"}:
        flash("Please select a valid attendance status.", "error")
        return redirect(
            url_for("attendance", date=attendance_date)
        )

    if len(remarks) > 250:
        flash("Remarks must be 250 characters or fewer.", "error")
        return redirect(
            url_for("attendance", date=attendance_date)
        )

    conn = get_db_connection()

    try:
        employee = conn.execute(
            "SELECT id FROM employees WHERE id = ?",
            (employee_id,)
        ).fetchone()

        if employee is None:
            flash("Employee not found.", "error")
            return redirect(
                url_for("attendance", date=attendance_date)
            )

        # Insert or update attendance for the selected date
        conn.execute(
            """
            INSERT INTO attendance
                (employee_id, attendance_date, status, remarks)
            VALUES (?, ?, ?, ?)
            ON CONFLICT (employee_id, attendance_date)
            DO UPDATE SET
                status = excluded.status,
                remarks = excluded.remarks
            """,
            (
                employee_id,
                attendance_date,
                status,
                remarks
            )
        )

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()

    flash("Attendance saved successfully.", "success")

    return redirect(
        url_for("attendance", date=attendance_date)
    )


# ============================================================
# EMPLOYEE LEAVE MANAGEMENT ROUTES
# ============================================================


@app.route("/leaves", methods=["GET"])
@roles_required("admin", "hr")
def leave_management():

    conn = get_db_connection()

    try:
        employees = conn.execute(
            """
            SELECT id, name, department
            FROM employees
            ORDER BY name, id
            """
        ).fetchall()

        leave_requests = conn.execute(
            """
            SELECT
                l.id,
                l.employee_id,
                e.name AS employee_name,
                e.department,
                l.leave_type,
                l.start_date,
                l.end_date,
                l.reason,
                l.status,
                l.created_at
            FROM leave_requests AS l
            JOIN employees AS e
                ON e.id = l.employee_id
            ORDER BY l.created_at DESC, l.id DESC
            """
        ).fetchall()

    finally:
        conn.close()

    stats = {
        "total": len(leave_requests),
        "pending": sum(
            row["status"] == "Pending"
            for row in leave_requests
        ),
        "approved": sum(
            row["status"] == "Approved"
            for row in leave_requests
        ),
        "rejected": sum(
            row["status"] == "Rejected"
            for row in leave_requests
        )
    }

    return render_template(
        "leaves.html",
        employees=employees,
        leave_requests=leave_requests,
        stats=stats
    )


# ============================================================
# APPLY FOR EMPLOYEE LEAVE
# ============================================================

@app.route("/leaves/apply", methods=["POST"])
@admin_required
def apply_leave():
    employee_id_text = request.form.get("employee_id", "").strip()
    leave_type = request.form.get("leave_type", "").strip()
    start_date_text = request.form.get("start_date", "").strip()
    end_date_text = request.form.get("end_date", "").strip()
    reason = request.form.get("reason", "").strip()

    try:
        employee_id = int(employee_id_text)

        if employee_id <= 0:
            raise ValueError("Invalid employee ID")

        start = date.fromisoformat(start_date_text)
        end = date.fromisoformat(end_date_text)

    except ValueError:
        flash("Invalid employee ID or leave dates.", "error")
        return redirect(url_for("leave_management"))

    if leave_type not in {"Sick", "Casual", "Earned"}:
        flash("Please select a valid leave type.", "error")
        return redirect(url_for("leave_management"))

    if end < start:
        flash("End date cannot be before start date.", "error")
        return redirect(url_for("leave_management"))

    if len(reason) > 500:
        flash("Reason must be 500 characters or fewer.", "error")
        return redirect(url_for("leave_management"))

    conn = get_db_connection()

    try:
        employee = conn.execute(
            "SELECT id FROM employees WHERE id = ?",
            (employee_id,)
        ).fetchone()

        if employee is None:
            flash("Employee not found.", "error")
            return redirect(url_for("leave_management"))

        conn.execute(
            """
            INSERT INTO leave_requests
                (employee_id, leave_type, start_date, end_date, reason)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                employee_id,
                leave_type,
                start.isoformat(),
                end.isoformat(),
                reason
            )
        )

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()

    flash("Leave request submitted successfully.", "success")
    return redirect(url_for("leave_management"))


# ============================================================
# APPROVE OR REJECT EMPLOYEE LEAVE
# ============================================================


@app.route("/leaves/<int:leave_id>/status", methods=["POST"])
@roles_required("admin", "hr")
def update_leave_status(leave_id):

    new_status = request.form.get("status", "").strip()

    if new_status not in {"Approved", "Rejected"}:
        flash("Invalid leave approval status.", "error")
        return redirect(url_for("leave_management"))

    conn = get_db_connection()

    try:
        leave_request = conn.execute(
            "SELECT id, status FROM leave_requests WHERE id = ?",
            (leave_id,)
        ).fetchone()

        if leave_request is None:
            flash("Leave request not found.", "error")
            return redirect(url_for("leave_management"))

        if leave_request["status"] != "Pending":
            flash("Only pending leave requests can be updated.", "error")
            return redirect(url_for("leave_management"))

        # Atomic conditional update protects against concurrent approvals.
        cursor = conn.execute(
            """
            UPDATE leave_requests
            SET status = ?
            WHERE id = ? AND status = 'Pending'
            """,
            (new_status, leave_id)
        )

        if cursor.rowcount != 1:
            conn.rollback()
            flash("Leave request was already updated.", "error")
            return redirect(url_for("leave_management"))

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()

    flash(
        f"Leave request {new_status.lower()} successfully.",
        "success"
    )
    return redirect(url_for("leave_management"))


# ============================================================
# EMPLOYEE PAYROLL MANAGEMENT ROUTES
# ============================================================

@app.route("/payroll", methods=["GET"])
@admin_required
def payroll_management():
    conn = get_db_connection()
    try:
        employees = conn.execute(
            "SELECT id, name, department FROM employees ORDER BY name, id"
        ).fetchall()
        payroll_records = conn.execute("""
            SELECT p.id, p.employee_id, e.name AS employee_name,
                   p.payroll_month, p.basic_salary, p.hra,
                   p.allowances, p.deductions, p.net_salary,
                   p.payment_status
            FROM payroll_records AS p
            JOIN employees AS e ON e.id = p.employee_id
            ORDER BY p.payroll_month DESC, p.id DESC
        """).fetchall()
    finally:
        conn.close()

    stats = {
        "total_employees": len(employees),
        "total_payrolls": len(payroll_records),
        "paid": sum(row["payment_status"] == "Paid" for row in payroll_records),
        "pending": sum(row["payment_status"] == "Pending" for row in payroll_records),
    }
    return render_template(
        "payroll.html", employees=employees,
        payroll_records=payroll_records, stats=stats
    )


@app.route("/payroll/salary", methods=["POST"])
@admin_required
def save_employee_salary():
    try:
        employee_id = int(request.form.get("employee_id", ""))
        if employee_id <= 0:
            raise ValueError("Invalid employee ID.")
        salary = calculate_salary(
            request.form.get("basic_salary", ""),
            request.form.get("hra", ""),
            request.form.get("allowances", ""),
            request.form.get("deductions", ""),
        )
    except (ValueError, TypeError) as exc:
        flash(str(exc), "error")
        return redirect(url_for("payroll_management"))

    conn = get_db_connection()
    try:
        employee = conn.execute(
            "SELECT id FROM employees WHERE id = ?", (employee_id,)
        ).fetchone()
        if employee is None:
            flash("Employee not found.", "error")
            return redirect(url_for("payroll_management"))

        conn.execute("""
            INSERT INTO employee_salaries
                (employee_id, basic_salary, hra, allowances, deductions)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT (employee_id) DO UPDATE SET
                basic_salary = excluded.basic_salary,
                hra = excluded.hra,
                allowances = excluded.allowances,
                deductions = excluded.deductions
        """, (
            employee_id,
            str(salary["basic_salary"]), str(salary["hra"]),
            str(salary["allowances"]), str(salary["deductions"]),
        ))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    flash("Employee salary saved successfully.", "success")
    return redirect(url_for("payroll_management"))


@app.route("/payroll/generate", methods=["POST"])
@admin_required
def generate_payroll():
    try:
        employee_id = int(request.form.get("employee_id", ""))
        if employee_id <= 0:
            raise ValueError
    except (ValueError, TypeError):
        flash("Invalid employee ID.", "error")
        return redirect(url_for("payroll_management"))

    payroll_month = request.form.get("payroll_month", "").strip()
    try:
        if len(payroll_month) != 7 or payroll_month[4] != "-":
            raise ValueError
        year_text, month_text = payroll_month.split("-")
        if not (year_text.isascii() and year_text.isdigit()
                and month_text.isascii() and month_text.isdigit()
                and len(year_text) == 4 and len(month_text) == 2):
            raise ValueError
        date(int(year_text), int(month_text), 1)
    except ValueError:
        flash("Please select a valid payroll month (YYYY-MM).", "error")
        return redirect(url_for("payroll_management"))

    conn = get_db_connection()
    try:
        salary_record = conn.execute("""
            SELECT basic_salary, hra, allowances, deductions
            FROM employee_salaries WHERE employee_id = ?
        """, (employee_id,)).fetchone()
        if salary_record is None:
            flash("Configure this employee's salary first.", "error")
            return redirect(url_for("payroll_management"))

        existing = conn.execute("""
            SELECT id FROM payroll_records
            WHERE employee_id = ? AND payroll_month = ?
        """, (employee_id, payroll_month)).fetchone()
        if existing is not None:
            flash("Payroll already exists for this employee and month.", "error")
            return redirect(url_for("payroll_management"))

        try:
            salary = calculate_salary(
                salary_record["basic_salary"], salary_record["hra"],
                salary_record["allowances"], salary_record["deductions"],
            )
        except ValueError as exc:
            flash(str(exc), "error")
            return redirect(url_for("payroll_management"))

        # The unique database constraint also prevents concurrent duplicates.
        cursor = conn.execute("""
            INSERT INTO payroll_records
                (employee_id, payroll_month, basic_salary, hra,
                 allowances, deductions, net_salary)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (employee_id, payroll_month) DO NOTHING
        """, (
            employee_id, payroll_month,
            str(salary["basic_salary"]), str(salary["hra"]),
            str(salary["allowances"]), str(salary["deductions"]),
            str(salary["net_salary"]),
        ))
        if cursor.rowcount != 1:
            conn.rollback()
            flash("Payroll already exists for this employee and month.", "error")
            return redirect(url_for("payroll_management"))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    flash("Monthly payroll generated successfully.", "success")
    return redirect(url_for("payroll_management"))


@app.route("/payroll/<int:payroll_id>/status", methods=["POST"])
@admin_required
def update_payroll_status(payroll_id):
    if request.form.get("status", "").strip() != "Paid":
        flash("Invalid payroll payment status.", "error")
        return redirect(url_for("payroll_management"))

    conn = get_db_connection()
    try:
        cursor = conn.execute("""
            UPDATE payroll_records SET payment_status = 'Paid'
            WHERE id = ? AND payment_status = 'Pending'
        """, (payroll_id,))
        if cursor.rowcount != 1:
            conn.rollback()
            flash("Pending payroll record not found.", "error")
            return redirect(url_for("payroll_management"))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    flash("Payroll marked as paid.", "success")
    return redirect(url_for("payroll_management"))


# ============================================================
# DOWNLOAD EMPLOYEE PAYSLIP (ADMIN ONLY)
# ============================================================

@app.route("/payroll/<int:payroll_id>/payslip", methods=["GET"])
@admin_required
def download_payslip(payroll_id):
    conn = get_db_connection()
    try:
        record = conn.execute("""
            SELECT p.id, p.payroll_month, p.basic_salary, p.hra,
                   p.allowances, p.deductions, p.net_salary,
                   p.payment_status, e.name AS employee_name
            FROM payroll_records AS p
            JOIN employees AS e ON e.id = p.employee_id
            WHERE p.id = ?
        """, (payroll_id,)).fetchone()
    finally:
        conn.close()

    if record is None:
        return "Payroll record not found", 404

    payroll = dict(record)
    payroll["gross_salary"] = sum(
        (Decimal(str(payroll[field])) for field in
         ("basic_salary", "hra", "allowances")),
        Decimal("0.00")
    )
    pdf = generate_payslip_pdf(payroll)
    filename = f"payslip_{payroll_id}_{payroll['payroll_month']}.pdf"
    response = send_file(
        pdf,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=filename,
    )
    response.headers["Cache-Control"] = "private, no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


# ============================================================
# EMPLOYEE SELF-SERVICE - MY PAYSLIPS
# ============================================================

@app.route("/employee/payslips", methods=["GET"])
@employee_required
def employee_my_payslips():

    employee = g.current_employee

    conn = get_db_connection()

    try:
        payroll_records = conn.execute(
            """
            SELECT id, payroll_month,
                   basic_salary, hra,
                   allowances, deductions,
                   net_salary, payment_status,
                   created_at
            FROM payroll_records
            WHERE employee_id = ?
            ORDER BY payroll_month DESC, id DESC
            """,
            (employee["id"],)
        ).fetchall()

    finally:
        conn.close()

    stats = {
        "total": len(payroll_records),

        "paid": sum(
            record["payment_status"] == "Paid"
            for record in payroll_records
        ),

        "pending": sum(
            record["payment_status"] == "Pending"
            for record in payroll_records
        )
    }

    response = Response(
        render_template(
            "employee_my_payslips.html",
            employee=employee,
            payroll_records=payroll_records,
            stats=stats
        )
    )

    response.headers["Cache-Control"] = "private, no-store"

    return response

# ============================================================
# EMPLOYEE SELF-SERVICE - DOWNLOAD MY PAYSLIP
# ============================================================

@app.route(
    "/employee/payslips/<int:payroll_id>/download",
    methods=["GET"]
)
@employee_required
def employee_download_payslip(payroll_id):

    employee = g.current_employee

    conn = get_db_connection()

    try:
        record = conn.execute(
            """
            SELECT p.id, p.payroll_month,
                   p.basic_salary, p.hra,
                   p.allowances, p.deductions,
                   p.net_salary, p.payment_status,
                   e.name AS employee_name
            FROM payroll_records AS p
            JOIN employees AS e
                ON e.id = p.employee_id
            WHERE p.id = ?
              AND p.employee_id = ?
              AND p.payment_status = 'Paid'
            """,
            (payroll_id, employee["id"])
        ).fetchone()

    finally:
        conn.close()

    if record is None:
        return "Payslip not found or unavailable.", 404

    payroll = dict(record)

    payroll["gross_salary"] = sum(
        (
            Decimal(str(payroll[field]))
            for field in (
                "basic_salary",
                "hra",
                "allowances"
            )
        ),
        Decimal("0.00")
    )

    pdf = generate_payslip_pdf(payroll)

    filename = (
        f"payslip_{payroll_id}_"
        f"{payroll['payroll_month']}.pdf"
    )

    response = send_file(
        pdf,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=filename
    )

    response.headers["Cache-Control"] = "private, no-store"

    response.headers["X-Content-Type-Options"] = "nosniff"

    return response


# ==========================================
# ADMIN USER ACCOUNT MANAGEMENT
# ==========================================

@app.route("/admin/users")
@admin_required
def user_management():

    conn = get_db_connection()

    try:
        accounts = conn.execute("""
            SELECT a.id, a.username, a.role,
                   a.employee_id, a.is_active,
                   e.name AS employee_name
            FROM admins a
            LEFT JOIN employees e
                ON a.employee_id = e.id
            ORDER BY a.id
        """).fetchall()

        available_employees = conn.execute("""
            SELECT e.id, e.name, e.department
            FROM employees e
            WHERE NOT EXISTS (
                SELECT 1
                FROM admins a
                WHERE a.employee_id = e.id
            )
            ORDER BY e.name
        """).fetchall()

    finally:
        conn.close()

    stats = {
        "total": len(accounts),
        "admin": sum(
            a["role"] == "admin" for a in accounts
        ),
        "hr": sum(
            a["role"] == "hr" for a in accounts
        ),
        "employee": sum(
            a["role"] == "employee" for a in accounts
        ),
        "active": sum(
            a["is_active"] == 1 for a in accounts
        ),
        "inactive": sum(
            a["is_active"] == 0 for a in accounts
        )
    }

    return render_template(
        "user_management.html",
        accounts=accounts,
        available_employees=available_employees,
        stats=stats
    )


# CREATE USER ACCOUNT

@app.route("/admin/users/create", methods=["POST"])
@admin_required
def create_user_account():

    import re

    username = request.form.get(
        "username", ""
    ).strip()

    password = request.form.get("password", "")

    role = request.form.get("role", "").strip()

    employee_id = request.form.get(
        "employee_id", ""
    ).strip()

    if not re.fullmatch(
        r"[A-Za-z0-9_.-]{3,50}", username
    ):
        flash(
            "Username must contain 3-50 valid characters.",
            "error"
        )
        return redirect(url_for("user_management"))

    if not 12 <= len(password) <= 128:
        flash(
            "Password must contain 12-128 characters.",
            "error"
        )
        return redirect(url_for("user_management"))

    if role not in ("hr", "employee"):
        flash("Invalid account role.", "error")
        return redirect(url_for("user_management"))

    if role == "employee":

        try:
            employee_id = int(employee_id)

            if not 0 < employee_id <= 9223372036854775807:
                raise ValueError

        except ValueError:
            flash(
                "Select a valid employee record.",
                "error"
            )
            return redirect(url_for("user_management"))

    else:
        employee_id = None

    conn = get_db_connection()

    try:

        existing = conn.execute("""
            SELECT id FROM admins
            WHERE username = ?
        """, (username,)).fetchone()

        if existing:
            flash("Username already exists.", "error")
            return redirect(url_for("user_management"))

        if role == "employee":

            employee = conn.execute("""
                SELECT id FROM employees
                WHERE id = ?
            """, (employee_id,)).fetchone()

            if employee is None:
                flash("Employee not found.", "error")
                return redirect(url_for("user_management"))

            linked = conn.execute("""
                SELECT id FROM admins
                WHERE employee_id = ?
            """, (employee_id,)).fetchone()

            if linked:
                flash(
                    "Employee already has an account.",
                    "error"
                )
                return redirect(url_for("user_management"))

        conn.execute("""
            INSERT INTO admins (
                username,
                password_hash,
                role,
                employee_id,
                is_active,
                session_version
            )
            VALUES (?, ?, ?, ?, 1, 1)
        """, (
            username,
            generate_password_hash(password),
            role,
            employee_id
        ))

        conn.commit()

        flash(
            "User account created successfully.",
            "success"
        )

    except Exception:
        conn.rollback()
        app.logger.warning("User account creation failed.")
        flash("Unable to create user account.", "error")

    finally:
        conn.close()

    return redirect(url_for("user_management"))


# RESET USER PASSWORD

@app.route(
    "/admin/users/<int:account_id>/reset-password",
    methods=["POST"]
)
@admin_required
def reset_user_password(account_id):

    password = request.form.get("password", "")

    confirm_password = request.form.get(
        "confirm_password", ""
    )

    if not 12 <= len(password) <= 128:
        flash(
            "Password must contain 12-128 characters.",
            "error"
        )
        return redirect(url_for("user_management"))

    if password != confirm_password:
        flash("Passwords do not match.", "error")
        return redirect(url_for("user_management"))

    conn = get_db_connection()

    try:

        cursor = conn.execute("""
            UPDATE admins
            SET password_hash = ?,
                session_version = session_version + 1
            WHERE id = ?
              AND role IN ('hr', 'employee')
        """, (
            generate_password_hash(password),
            account_id
        ))

        if cursor.rowcount != 1:

            conn.rollback()

            flash(
                "Account not found or protected.",
                "error"
            )

        else:

            conn.commit()

            flash(
                "Password reset successfully. "
                "Previous sessions revoked.",
                "success"
            )

    except Exception:
        conn.rollback()
        app.logger.warning("Password reset failed.")
        flash("Unable to reset password.", "error")

    finally:
        conn.close()

    return redirect(url_for("user_management"))


# DEACTIVATE OR REACTIVATE USER

@app.route(
    "/admin/users/<int:account_id>/status",
    methods=["POST"]
)
@admin_required
def update_user_account_status(account_id):

    status = request.form.get("status", "")

    if status not in ("0", "1"):
        flash("Invalid account status.", "error")
        return redirect(url_for("user_management"))

    is_active = int(status)

    conn = get_db_connection()

    try:

        cursor = conn.execute("""
            UPDATE admins
            SET is_active = ?,
                session_version = session_version + 1
            WHERE id = ?
              AND role IN ('hr', 'employee')
              AND is_active <> ?
        """, (
            is_active,
            account_id,
            is_active
        ))

        if cursor.rowcount != 1:

            conn.rollback()

            flash(
                "Account not found, protected, "
                "or already in the requested status.",
                "error"
            )

        else:

            conn.commit()

            if is_active == 1:
                flash(
                    "Account reactivated successfully.",
                    "success"
                )
            else:
                flash(
                    "Account deactivated successfully. "
                    "Previous sessions revoked.",
                    "success"
                )

    except Exception:
        conn.rollback()
        app.logger.warning("Account status update failed.")
        flash("Unable to update account status.", "error")

    finally:
        conn.close()

    return redirect(url_for("user_management"))



# ============================================================
# INITIALIZE DATABASE
# ============================================================

# Initialize database when Flask/Gunicorn imports this module
init_db()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)