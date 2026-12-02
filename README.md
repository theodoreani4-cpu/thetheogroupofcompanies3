
# THEO GROUP Backend

FastAPI backend for the THEO GROUP website.

## Requirements

- Python 3.10 or newer
- Visual Studio Code
- Internet connection for installing packages

## Backend features

- Customer login
- Password hashing
- Secure HTTP-only session cookies
- Session verification
- Customer logout
- Contact form submission
- SQLite database

## Folder structure

backend/
    main.py
    create_user.py
    requirements.txt
    .env.example
    .gitignore
    README.md

## Installation on Windows

Open the VS Code terminal.

### 1. Enter the backend folder

```powershell
cd backend
```

### 2. Create a virtual environment

```powershell
py -m venv .venv
```

### 3. Activate it

```powershell
.venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, use:

```powershell
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 4. Install dependencies

```powershell
py -m pip install -r requirements.txt
```

### 5. Create a customer account

```powershell
py create_user.py
```

Follow the prompts.

### 6. Start the backend

```powershell
py -m uvicorn main:app --reload --host 127.0.0.1 --port 8000
```

### 7. Open API documentation

Visit:

http://127.0.0.1:8000/docs

### 8. Open your frontend

Start VS Code Live Server using port 5500.

Visit:

http://127.0.0.1:5500

## API endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | / | API home |
| GET | /api/health | Health check |
| POST | /api/contact | Save contact message |
| POST | /api/login | Customer login |
| GET | /api/me | Check login session |
| POST | /api/logout | Log out |

## Database

The application creates:

theo_group_auth.db

The database is created automatically when the backend starts.

## Important

This is a development starter, not a production-ready corporate platform.

Before accepting real customers, add:

- CSRF protection and stricter origin validation
- Login rate limiting
- Email verification
- Password reset
- Two-factor authentication
- Role-based authorization for protected admin and staff endpoints
- Audit logs
- Database backups and migrations
- HTTPS and production configuration
