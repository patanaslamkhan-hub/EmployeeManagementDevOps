# Employee Management System — DevOps Project

A Flask-based employee management application with role-based access control, attendance, leave management, payroll, PDF payslips, automated testing and cloud deployment.

## Live application

- [Production website](https://employeemanagementdevops.onrender.com)
- [GitHub repository](https://github.com/patanaslamkhan-hub/EmployeeManagementDevOps)

## Features

| Module | Capabilities |
|---|---|
| Employee management | Create, view, update, delete, search, department filtering and CSV export |
| Attendance | Record attendance and view attendance history |
| Leave management | Submit leave requests, review and update approval status |
| Payroll | Salary configuration, monthly payroll, payment status and PDF payslips |
| User management | Create HR and employee accounts, activate/deactivate accounts and reset passwords |
| Employee self-service | View own profile, attendance, leaves and payslips |
| Security | Password hashing, RBAC, CSRF protection, login rate limiting and session revocation |

## Role-based access control

| Capability | Admin | HR | Employee |
|---|---|---|---|
| Employee directory | Full management | View, add and edit | Own profile only |
| Attendance | Manage | Manage | Own records |
| Leave requests | Manage | Review and update status | Submit and view own requests |
| Payroll administration | Yes | No | No |
| Payslips | Manage | No | Own paid payslips |
| Account administration | Yes | No | No |
| Delete employees / CSV export | Yes | No | No |

## Technology stack

| Layer | Technology |
|---|---|
| Frontend | HTML, CSS, JavaScript, Jinja2 |
| Backend | Python 3.11, Flask |
| Local database | SQLite |
| Production database | Neon PostgreSQL, Psycopg |
| Security | Flask-WTF, Werkzeug, Flask-Limiter, Redis |
| PDF generation | ReportLab |
| Testing | Pytest |
| Version control | Git, GitHub |
| CI | GitHub Actions |
| Containerization | Docker, Docker Compose |
| Production server | Gunicorn |
| Hosting | Render |

## System architecture

```mermaid
flowchart TD
    U[Admin / HR / Employee] -->|HTTPS| R[Render]
    R --> G[Gunicorn]
    G --> F[Flask application]
    F --> S[Authentication, RBAC and CSRF]
    S --> M[Employee, attendance, leave and payroll modules]
    M --> P[(Neon PostgreSQL)]
    F --> L[(Redis rate-limit storage)]
    M --> PDF[ReportLab PDF payslips]
    D[Local development] --> Q[(SQLite)]
```

## Database architecture

```mermaid
erDiagram
    EMPLOYEES ||--o{ ATTENDANCE : has
    EMPLOYEES ||--o{ LEAVE_REQUESTS : submits
    EMPLOYEES ||--o| EMPLOYEE_SALARIES : receives
    EMPLOYEES ||--o{ PAYROLL_RECORDS : has
    EMPLOYEES o|--o| ADMINS : linked_account
```

The `admins` table stores authentication accounts for all three roles. Employee accounts are linked to an employee record; administrator and HR accounts do not require that link. Payroll records preserve salary snapshots. Attendance and payroll enforce unique employee/date and employee/month combinations respectively.

## CI/CD pipeline

```mermaid
flowchart LR
    A[Developer] --> B[GitHub push or pull request]
    B --> C[GitHub Actions]
    C --> D[Flask automated tests]
    C --> E[PostgreSQL 16 integration tests]
    D --> F{Checks pass}
    E --> F
    F -->|Yes| G[Merge / deployment eligibility]
    F -->|No| H[Fix and retest]
    G --> I[Render deployment]
```

GitHub Actions runs on pushes and pull requests targeting `main`. The Flask job installs dependencies, runs `pip check` and executes Pytest. A separate job uses an isolated PostgreSQL 16 service to test database integration and migrations. Render supports deployment after successful CI checks when configured accordingly.

## Local setup (Windows PowerShell)

Prerequisites: Python 3.11 and Git. VS Code is optional.

```powershell
git clone https://github.com/patanaslamkhan-hub/EmployeeManagementDevOps.git; cd EmployeeManagementDevOps
python -m venv .venv; Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned; & .\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Create a local `.env` file with your own values:

```dotenv
SECRET_KEY=replace-with-a-long-random-secret
ADMIN_USERNAME=admin
ADMIN_PASSWORD=replace-with-a-strong-password
```

Never commit actual credentials. Leave `DATABASE_URL` unset for local SQLite development. Use a separate development database rather than production credentials for testing. Initial admin credentials seed a new account; changing the environment password does not necessarily reset an existing account.

```powershell
python app.py
```

Open http://127.0.0.1:5000.

## Automated testing

```powershell
python -m pytest -q; if ($LASTEXITCODE -eq 0) { python -m pip check }
```

The suite covers employee operations, attendance, leave, payroll, payslips, authentication, RBAC, account management and PostgreSQL integration. PostgreSQL-specific tests are normally skipped locally and run in the dedicated CI job. See GitHub Actions for the latest verified results.

## Docker support

With Docker Desktop running in Linux container mode, use the included Dockerfile:

```powershell
docker build -t employee-management .
docker run --rm -p 5000:5000 --env-file .env employee-management
```

The container requires appropriate environment configuration. Use persistent storage or a dedicated PostgreSQL database when records must survive container removal. A Docker Compose configuration is also included.

## Production configuration

Configure secrets privately in Render, including `SECRET_KEY`, `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `DATABASE_URL`, `RATELIMIT_STORAGE_URI` and `COOKIE_SECURE=true`. Use the production PostgreSQL and Redis connection settings supplied by the hosting providers. Do not expose credentials in documentation or logs.

## Security design

- Hashed passwords and server-side role checks.
- CSRF protection for state-changing forms.
- Secure production session cookies and inactivity timeout.
- Redis-backed login rate limiting.
- Account deactivation and password resets invalidate existing sessions on subsequent protected requests.
- Employee self-service enforces ownership of personal records.
- Environment-based secrets and database configuration.

## Repository structure

```text
EmployeeManagementDevOps/
├── app.py
├── payroll.py
├── payslip.py
├── templates/
├── conftest.py
├── test_*.py
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
├── .dockerignore
├── .gitignore
├── .github/workflows/ci.yml
└── README.md
```

## Future enhancements

- Audit logging and multi-factor authentication.
- Leave balance tracking and advanced analytics.
- Pagination and performance testing for larger datasets.
- Expanded PostgreSQL integration coverage and backup recovery drills.

## Author

Aslam Khan — [GitHub profile](https://github.com/patanaslamkhan-hub)
