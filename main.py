from __future__ import annotations

import hashlib
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, EmailStr, Field
from pwdlib import PasswordHash
from sqlalchemy import (
    Boolean, DateTime, ForeignKey, Integer, String, Text, create_engine,
    select, func, inspect, text
)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

APP_ENV = os.getenv("APP_ENV", "development").lower()
FRONTEND_ORIGINS = [
    x.strip() for x in os.getenv(
        "FRONTEND_ORIGINS",
        "http://127.0.0.1:5500,http://localhost:5500"
    ).split(",") if x.strip()
]
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./theo_group_auth.db")
SESSION_COOKIE_NAME = "theo_group_session"
SESSION_HOURS = int(os.getenv("SESSION_HOURS", "12"))
COOKIE_SECURE = APP_ENV == "production"

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)

class Base(DeclarativeBase):
    pass

class User(Base):
    __tablename__ = "app_users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(500), nullable=False)
    role: Mapped[str] = mapped_column(String(20), default="customer", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    phone: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)

class ContactMessage(Base):
    __tablename__ = "contact_messages"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    email: Mapped[str] = mapped_column(String(255), nullable=False)
    phone: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    subject: Mapped[str] = mapped_column(String(180), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class LoginSession(Base):
    __tablename__ = "login_sessions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    user_id: Mapped[int] = mapped_column(ForeignKey("app_users.id"), nullable=False, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

class Notification(Base):
    __tablename__ = "notifications"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("app_users.id"), index=True, nullable=False)
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    is_read: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class Application(Base):
    __tablename__ = "applications"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("app_users.id"), index=True, nullable=False)
    application_type: Mapped[str] = mapped_column(String(100), nullable=False)
    details: Mapped[str] = mapped_column(Text, default="", nullable=False)
    status: Mapped[str] = mapped_column(String(40), default="submitted", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class SupportTicket(Base):
    __tablename__ = "support_tickets"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("app_users.id"), index=True, nullable=False)
    subject: Mapped[str] = mapped_column(String(180), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(40), default="open", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    actor_user_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    action: Mapped[str] = mapped_column(String(160), nullable=False)
    target: Mapped[str] = mapped_column(String(160), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    
class SubsidiaryEnquiry(Base):
    __tablename__ = "subsidiary_enquiries"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("app_users.id"), index=True, nullable=False
    )
    subsidiary_code: Mapped[str] = mapped_column(String(30), index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    email: Mapped[str] = mapped_column(String(255), nullable=False)
    organization: Mapped[Optional[str]] = mapped_column(String(180), nullable=True)
    service_type: Mapped[str] = mapped_column(String(120), nullable=False)
    budget: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    subject: Mapped[str] = mapped_column(String(180), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(40), default="received", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )
Base.metadata.create_all(bind=engine)

# Safe, narrow additive migration for the phone field used by the registration page.
with engine.begin() as conn:
    columns = {c["name"] for c in inspect(engine).get_columns("app_users")}
    if "phone" not in columns:
        conn.execute(text("ALTER TABLE app_users ADD COLUMN phone VARCHAR(40)"))

password_hasher = PasswordHash.recommended()
app = FastAPI(title="THEO GROUP API", version="1.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=FRONTEND_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "X-CSRF-Token"],
)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def require_allowed_origin(request: Request):
    origin = request.headers.get("origin")
    if origin and origin not in FRONTEND_ORIGINS:
        raise HTTPException(status_code=403, detail="Request origin is not permitted.")

def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()

def public_user(user: User):
    return {
        "id": user.id, "full_name": user.full_name, "email": user.email,
        "phone": user.phone, "role": user.role, "is_active": user.is_active
    }

def current_user(request: Request, db: Session) -> User:
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token:
        raise HTTPException(status_code=401, detail="Please sign in.")
    record = db.scalar(select(LoginSession).where(LoginSession.token_hash == token_digest(token)))
    if not record:
        raise HTTPException(status_code=401, detail="Your session is invalid. Please sign in again.")
    expiry = record.expires_at
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    if expiry <= datetime.now(timezone.utc):
        db.delete(record)
        db.commit()
        raise HTTPException(status_code=401, detail="Your session has expired. Please sign in again.")
    user = db.get(User, record.user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="This account is unavailable.")
    return user

def customer_user(request: Request, db: Session = Depends(get_db)) -> User:
    user = current_user(request, db)
    if user.role != "customer":
        raise HTTPException(status_code=403, detail="Customer access only.")
    return user

def admin_user(request: Request, db: Session = Depends(get_db)) -> User:
    user = current_user(request, db)
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Administrator access required.")
    return user

class RegisterIn(BaseModel):
    full_name: str = Field(min_length=2, max_length=120)
    email: EmailStr
    phone: str = Field(min_length=7, max_length=40)
    password: str = Field(min_length=12, max_length=128)

class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)

class ContactIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    email: EmailStr
    phone: str = Field(default="", max_length=40)
    subject: str = Field(min_length=2, max_length=180)
    message: str = Field(min_length=5, max_length=5000)

class TicketIn(BaseModel):
    subject: str = Field(min_length=3, max_length=180)
    message: str = Field(min_length=5, max_length=5000)

class ApplicationIn(BaseModel):
    application_type: str = Field(min_length=2, max_length=100)
    details: str = Field(default="", max_length=5000)
    
class SubsidiaryEnquiryIn(BaseModel):
    full_name: str = Field(min_length=2, max_length=120)
    email: EmailStr
    organization: Optional[str] = Field(default=None, max_length=180)
    service_type: str = Field(min_length=2, max_length=120)
    budget: Optional[str] = Field(default=None, max_length=100)
    subject: str = Field(min_length=2, max_length=180)
    message: str = Field(min_length=5, max_length=5000)

class SubsidiaryEnquiryIn(BaseModel):
    full_name: str = Field(min_length=2, max_length=120)
    email: EmailStr
    organization: Optional[str] = Field(default=None, max_length=180)
    service_type: str = Field(min_length=2, max_length=120)
    budget: Optional[str] = Field(default=None, max_length=100)
    subject: str = Field(min_length=2, max_length=180)
    message: str = Field(min_length=5, max_length=5000)


class EnquiryStatusIn(BaseModel):
    status: str = Field(min_length=2, max_length=40)

@app.get("/api/health")
def health():
    return {"status": "ok", "service": "THEO GROUP API"}

@app.post("/api/register", status_code=201)
def register(payload: RegisterIn, request: Request, db: Session = Depends(get_db)):
    require_allowed_origin(request)
    email = str(payload.email).strip().lower()
    if db.scalar(select(User).where(User.email == email)):
        raise HTTPException(status_code=409, detail="An account with this email already exists.")
    user = User(
        full_name=payload.full_name.strip(),
        email=email,
        phone=payload.phone.strip(),
        password_hash=password_hasher.hash(payload.password),
        role="customer",
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    db.add(AuditLog(actor_user_id=user.id, action="customer_registered", target=f"user:{user.id}"))
    db.commit()
    return {"message": "Account created. You can now sign in.", "user": public_user(user)}

@app.post("/api/login")
def login(payload: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    require_allowed_origin(request)
    user = db.scalar(select(User).where(User.email == str(payload.email).lower()))
    if not user or not user.is_active or not password_hasher.verify(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Email or password is incorrect.")
    raw = secrets.token_urlsafe(48)
    db.add(LoginSession(
        token_hash=token_digest(raw), user_id=user.id,
        expires_at=datetime.now(timezone.utc) + timedelta(hours=SESSION_HOURS)
    ))
    db.add(AuditLog(actor_user_id=user.id, action="login", target=f"user:{user.id}"))
    db.commit()
    response.set_cookie(
        SESSION_COOKIE_NAME, raw, httponly=True, secure=COOKIE_SECURE,
        samesite="lax", max_age=SESSION_HOURS * 3600, path="/"
    )
    return {"message": "Login successful.", "user": public_user(user)}

@app.get("/api/me")
def me(request: Request, db: Session = Depends(get_db)):
    return {"user": public_user(current_user(request, db))}

@app.post("/api/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    require_allowed_origin(request)
    raw = request.cookies.get(SESSION_COOKIE_NAME)
    if raw:
        record = db.scalar(select(LoginSession).where(LoginSession.token_hash == token_digest(raw)))
        if record:
            db.delete(record)
            db.commit()
    response.delete_cookie(SESSION_COOKIE_NAME, path="/", httponly=True, secure=COOKIE_SECURE, samesite="lax")
    return {"message": "You have been logged out."}

@app.post("/api/contact", status_code=201)
def contact(payload: ContactIn, request: Request, db: Session = Depends(get_db)):
    require_allowed_origin(request)
    row = ContactMessage(
        name=payload.name.strip(), email=str(payload.email).lower(),
        phone=payload.phone.strip() or None, subject=payload.subject.strip(),
        message=payload.message.strip()
    )
    db.add(row)
    db.commit()
    return {"message": "Thank you. Your message has been received."}

# SUBSIDIARY ENQUIRY API

ALLOWED_SUBSIDIARIES = {
    "PETROVEX",
    "THEONEX",
    "THEO_VANT"
}


@app.post("/api/subsidiaries/{code}/enquiries", status_code=201)
def create_subsidiary_enquiry(
    code: str,
    payload: SubsidiaryEnquiryIn,
    request: Request,
    user: User = Depends(customer_user),
    db: Session = Depends(get_db)
):
    require_allowed_origin(request)

    code = code.upper()

    if code not in ALLOWED_SUBSIDIARIES:
        raise HTTPException(
            status_code=404,
            detail="Subsidiary not found."
        )

    enquiry = SubsidiaryEnquiry(
        user_id=user.id,
        subsidiary_code=code,
        full_name=payload.full_name.strip(),
        email=str(payload.email).lower(),
        organization=payload.organization.strip() if payload.organization else None,
        service_type=payload.service_type.strip(),
        budget=payload.budget.strip() if payload.budget else None,
        subject=payload.subject.strip(),
        message=payload.message.strip(),
        status="received"
    )

    db.add(enquiry)

    db.add(AuditLog(
        actor_user_id=user.id,
        action="subsidiary_enquiry_created",
        target=f"{code}:customer:{user.id}"
    ))

    db.commit()
    db.refresh(enquiry)

    db.add(Notification(
        user_id=user.id,
        title=f"{code} enquiry received",
        message=f"Your {code} enquiry has been received."
    ))
    db.commit()

    return {
        "message": "Your enquiry has been received successfully.",
        "enquiry_id": enquiry.id,
        "subsidiary": code,
        "status": enquiry.status
    }


@app.get("/api/customer/subsidiaries/{code}/enquiries")
def customer_subsidiary_enquiries(
    code: str,
    user: User = Depends(customer_user),
    db: Session = Depends(get_db)
):
    code = code.upper()

    if code not in ALLOWED_SUBSIDIARIES:
        raise HTTPException(status_code=404, detail="Subsidiary not found.")

    rows = db.scalars(
        select(SubsidiaryEnquiry)
        .where(
            SubsidiaryEnquiry.user_id == user.id,
            SubsidiaryEnquiry.subsidiary_code == code
        )
        .order_by(SubsidiaryEnquiry.created_at.desc())
    ).all()

    return {
        "enquiries": [
            {
                "id": row.id,
                "subsidiary": row.subsidiary_code,
                "service_type": row.service_type,
                "subject": row.subject,
                "message": row.message,
                "status": row.status,
                "created_at": row.created_at.isoformat()
            }
            for row in rows
        ]
    }


@app.get("/api/admin/subsidiaries/enquiries")
def admin_subsidiary_enquiries(
    code: Optional[str] = None,
    user: User = Depends(admin_user),
    db: Session = Depends(get_db)
):
    query = select(SubsidiaryEnquiry)

    if code:
        code = code.upper()

        if code not in ALLOWED_SUBSIDIARIES:
            raise HTTPException(status_code=404, detail="Subsidiary not found.")

        query = query.where(
            SubsidiaryEnquiry.subsidiary_code == code
        )

    rows = db.scalars(
        query.order_by(SubsidiaryEnquiry.created_at.desc()).limit(500)
    ).all()

    return {
        "enquiries": [
            {
                "id": row.id,
                "user_id": row.user_id,
                "subsidiary": row.subsidiary_code,
                "full_name": row.full_name,
                "email": row.email,
                "organization": row.organization,
                "service_type": row.service_type,
                "budget": row.budget,
                "subject": row.subject,
                "message": row.message,
                "status": row.status,
                "created_at": row.created_at.isoformat()
            }
            for row in rows
        ]
    }


@app.patch("/api/admin/subsidiaries/enquiries/{enquiry_id}/status")
def admin_update_enquiry_status(
    enquiry_id: int,
    new_status: str,
    actor: User = Depends(admin_user),
    db: Session = Depends(get_db)
):
    allowed_statuses = {
        "received",
        "under_review",
        "in_progress",
        "completed",
        "declined"
    }

    new_status = new_status.strip().lower()

    if new_status not in allowed_statuses:
        raise HTTPException(status_code=400, detail="Invalid enquiry status.")

    enquiry = db.get(SubsidiaryEnquiry, enquiry_id)

    if not enquiry:
        raise HTTPException(status_code=404, detail="Enquiry not found.")

    enquiry.status = new_status

    db.add(Notification(
        user_id=enquiry.user_id,
        title=f"{enquiry.subsidiary_code} enquiry updated",
        message=f"Your enquiry status is now {new_status.replace('_', ' ')}."
    ))

    db.add(AuditLog(
        actor_user_id=actor.id,
        action="subsidiary_enquiry_status_updated",
        target=f"enquiry:{enquiry_id}:{new_status}"
    ))

    db.commit()

    return {
        "message": "Enquiry status updated.",
        "enquiry_id": enquiry.id,
        "status": enquiry.status
    }

# CUSTOMER API
@app.get("/api/customer/dashboard")
def customer_dashboard(user: User = Depends(customer_user), db: Session = Depends(get_db)):
    return {
        "user": public_user(user),
        "account_status": "Active" if user.is_active else "Inactive",
        "notification_count": db.scalar(select(func.count(Notification.id)).where(
            Notification.user_id == user.id, Notification.is_read == False
        )) or 0,
        "application_count": db.scalar(select(func.count(Application.id)).where(Application.user_id == user.id)) or 0,
        "service_count": 4
    }

@app.get("/api/customer/profile")
def customer_profile(user: User = Depends(customer_user)):
    return {"profile": public_user(user)}

@app.get("/api/customer/accounts")
def customer_accounts(user: User = Depends(customer_user)):
    # This is an application account profile, not a bank/deposit/payment account.
    return {"accounts": [], "message": "No account records have been created."}

@app.get("/api/customer/notifications")
def customer_notifications(user: User = Depends(customer_user), db: Session = Depends(get_db)):
    rows = db.scalars(select(Notification).where(Notification.user_id == user.id).order_by(Notification.created_at.desc())).all()
    return {"notifications": [
        {"id": x.id, "title": x.title, "message": x.message, "is_read": x.is_read, "created_at": x.created_at.isoformat()}
        for x in rows
    ]}

@app.get("/api/services")
def services():
    return {"services": [
        {"id": "technology", "name": "Technology and Digital Solutions", "status": "Information only"},
        {"id": "energy", "name": "Energy and Petroleum", "status": "Planned; subject to required approvals"},
        {"id": "business", "name": "Business Development", "status": "Coming soon"},
        {"id": "support", "name": "Customer Support", "status": "Available"}
    ]}

@app.get("/api/customer/applications")
def customer_applications(user: User = Depends(customer_user), db: Session = Depends(get_db)):
    rows = db.scalars(select(Application).where(Application.user_id == user.id).order_by(Application.created_at.desc())).all()
    return {"applications": [
        {"id": x.id, "application_type": x.application_type, "details": x.details, "status": x.status, "created_at": x.created_at.isoformat()}
        for x in rows
    ]}

@app.post("/api/customer/applications", status_code=201)
def create_application(payload: ApplicationIn, user: User = Depends(customer_user), db: Session = Depends(get_db)):
    row = Application(user_id=user.id, application_type=payload.application_type.strip(), details=payload.details.strip())
    db.add(row)
    db.commit()
    db.refresh(row)
    return {"message": "Application received.", "application_id": row.id}

@app.get("/api/customer/support")
def customer_support(user: User = Depends(customer_user), db: Session = Depends(get_db)):
    rows = db.scalars(select(SupportTicket).where(SupportTicket.user_id == user.id).order_by(SupportTicket.created_at.desc())).all()
    return {"tickets": [
        {"id": x.id, "subject": x.subject, "message": x.message, "status": x.status, "created_at": x.created_at.isoformat()}
        for x in rows
    ]}

@app.post("/api/customer/support", status_code=201)
def create_ticket(payload: TicketIn, user: User = Depends(customer_user), db: Session = Depends(get_db)):
    row = SupportTicket(user_id=user.id, subject=payload.subject.strip(), message=payload.message.strip())
    db.add(row)
    db.commit()
    db.refresh(row)
    return {"message": "Support request submitted.", "ticket_id": row.id}

# SUBSIDIARY ENQUIRY API

ALLOWED_SUBSIDIARIES = {"THEONEX", "PETROVEX", "THEO_VANT"}

ALLOWED_ENQUIRY_STATUSES = {
    "received",
    "under_review",
    "in_progress",
    "completed",
    "declined"
}


def validate_subsidiary(code: str):
    code = code.strip().upper()

    if code not in ALLOWED_SUBSIDIARIES:
        raise HTTPException(
            status_code=404,
            detail="Subsidiary not found."
        )

    return code


def enquiry_to_dict(enquiry: SubsidiaryEnquiry):
    return {
        "id": enquiry.id,
        "subsidiary": enquiry.subsidiary_code,
        "full_name": enquiry.full_name,
        "email": enquiry.email,
        "organization": enquiry.organization,
        "service_type": enquiry.service_type,
        "budget": enquiry.budget,
        "subject": enquiry.subject,
        "message": enquiry.message,
        "status": enquiry.status,
        "created_at": enquiry.created_at.isoformat()
    }


@app.post("/api/subsidiaries/{code}/enquiries", status_code=201)
def create_subsidiary_enquiry(
    code: str,
    payload: SubsidiaryEnquiryIn,
    request: Request,
    user: User = Depends(customer_user),
    db: Session = Depends(get_db)
):
    require_allowed_origin(request)
    subsidiary = validate_subsidiary(code)

    # Use the identity of the signed-in account.
    enquiry = SubsidiaryEnquiry(
        user_id=user.id,
        subsidiary_code=subsidiary,
        full_name=user.full_name,
        email=user.email,
        organization=payload.organization.strip() if payload.organization else None,
        service_type=payload.service_type.strip(),
        budget=payload.budget.strip() if payload.budget else None,
        subject=payload.subject.strip(),
        message=payload.message.strip(),
        status="received"
    )

    db.add(enquiry)
    db.flush()

    db.add(Notification(
        user_id=user.id,
        title=f"{subsidiary} enquiry received",
        message=f"Your enquiry has been received. Reference number: {enquiry.id}."
    ))

    db.add(AuditLog(
        actor_user_id=user.id,
        action="subsidiary_enquiry_created",
        target=f"{subsidiary}:enquiry:{enquiry.id}"
    ))

    db.commit()
    db.refresh(enquiry)

    return {
        "message": "Your enquiry has been submitted successfully.",
        "enquiry": enquiry_to_dict(enquiry)
    }


@app.get("/api/customer/subsidiaries/{code}/enquiries")
def get_customer_subsidiary_enquiries(
    code: str,
    user: User = Depends(customer_user),
    db: Session = Depends(get_db)
):
    subsidiary = validate_subsidiary(code)

    rows = db.scalars(
        select(SubsidiaryEnquiry)
        .where(
            SubsidiaryEnquiry.user_id == user.id,
            SubsidiaryEnquiry.subsidiary_code == subsidiary
        )
        .order_by(SubsidiaryEnquiry.created_at.desc())
    ).all()

    return {
        "enquiries": [enquiry_to_dict(row) for row in rows]
    }


@app.get("/api/admin/subsidiaries/{code}/enquiries")
def admin_get_subsidiary_enquiries(
    code: str,
    admin: User = Depends(admin_user),
    db: Session = Depends(get_db)
):
    subsidiary = validate_subsidiary(code)

    rows = db.scalars(
        select(SubsidiaryEnquiry)
        .where(SubsidiaryEnquiry.subsidiary_code == subsidiary)
        .order_by(SubsidiaryEnquiry.created_at.desc())
        .limit(500)
    ).all()

    return {
        "subsidiary": subsidiary,
        "total": len(rows),
        "enquiries": [enquiry_to_dict(row) for row in rows]
    }


@app.patch("/api/admin/subsidiary-enquiries/{enquiry_id}/status")
def admin_update_enquiry_status(
    enquiry_id: int,
    payload: EnquiryStatusIn,
    request: Request,
    admin: User = Depends(admin_user),
    db: Session = Depends(get_db)
):
    require_allowed_origin(request)

    new_status = payload.status.strip().lower()

    if new_status not in ALLOWED_ENQUIRY_STATUSES:
        raise HTTPException(
            status_code=400,
            detail="Invalid enquiry status."
        )

    enquiry = db.get(SubsidiaryEnquiry, enquiry_id)

    if not enquiry:
        raise HTTPException(
            status_code=404,
            detail="Enquiry not found."
        )

    enquiry.status = new_status

    db.add(Notification(
        user_id=enquiry.user_id,
        title=f"{enquiry.subsidiary_code} enquiry updated",
        message=f"Your enquiry reference {enquiry.id} is now {new_status.replace('_', ' ')}."
    ))

    db.add(AuditLog(
        actor_user_id=admin.id,
        action="subsidiary_enquiry_status_changed",
        target=f"{enquiry.subsidiary_code}:enquiry:{enquiry.id}:{new_status}"
    ))

    db.commit()
    db.refresh(enquiry)

    return {
        "message": "Enquiry status updated.",
        "enquiry": enquiry_to_dict(enquiry)
    }

# ADMIN API. Public registration can never assign the admin role.
@app.get("/api/admin/dashboard")
def admin_dashboard(user: User = Depends(admin_user), db: Session = Depends(get_db)):
    return {
        "total_users": db.scalar(select(func.count(User.id))) or 0,
        "active_users": db.scalar(select(func.count(User.id)).where(User.is_active == True)) or 0,
        "contact_messages": db.scalar(select(func.count(ContactMessage.id))) or 0,
        "applications": db.scalar(select(func.count(Application.id))) or 0,
        "support_tickets": db.scalar(select(func.count(SupportTicket.id))) or 0
    }

@app.get("/api/admin/users")
def admin_users(user: User = Depends(admin_user), db: Session = Depends(get_db)):
    rows = db.scalars(select(User).order_by(User.id.desc()).limit(500)).all()
    return {"users": [public_user(x) for x in rows]}

@app.patch("/api/admin/users/{user_id}/status")
def admin_set_user_status(user_id: int, active: bool, actor: User = Depends(admin_user), db: Session = Depends(get_db)):
    target = db.get(User, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    if target.id == actor.id and not active:
        raise HTTPException(status_code=400, detail="You cannot deactivate your own admin account.")
    target.is_active = active
    db.add(AuditLog(actor_user_id=actor.id, action="user_status_changed", target=f"user:{user_id}"))
    db.commit()
    return {"message": "User status updated.", "user": public_user(target)}

@app.get("/api/admin/reports")
def admin_reports(user: User = Depends(admin_user), db: Session = Depends(get_db)):
    return {
        "users": db.scalar(select(func.count(User.id))) or 0,
        "contacts": db.scalar(select(func.count(ContactMessage.id))) or 0,
        "applications": db.scalar(select(func.count(Application.id))) or 0,
        "support_tickets": db.scalar(select(func.count(SupportTicket.id))) or 0
    }

@app.get("/api/admin/security")
def admin_security(user: User = Depends(admin_user), db: Session = Depends(get_db)):
    return {
        "active_sessions": db.scalar(select(func.count(LoginSession.id))) or 0,
        "active_users": db.scalar(select(func.count(User.id)).where(User.is_active == True)) or 0,
        "note": "This starter does not yet provide MFA, password-reset workflows, or a full security event centre."
    }

@app.get("/api/admin/vacancies")
def admin_vacancies(user: User = Depends(admin_user)):
    return {"vacancies": [], "message": "No vacancies have been published."}

@app.get("/api/admin/governance")
def admin_governance(user: User = Depends(admin_user)):
    return {"governance": [], "message": "Publish only formally appointed directors and officers."}

@app.get("/api/admin/companies")
def admin_companies(user: User = Depends(admin_user)):
    return {"companies": [
        {"name": "THEO GROUP", "status": "Parent group information"},
        {"name": "PETROVEX", "status": "Proposed business division; required approvals must be obtained before regulated operations"},
        {"name": "THEONEX", "status": "Planned technology division"}
    ]}

@app.get("/api/admin/audit-logs")
def admin_audit_logs(user: User = Depends(admin_user), db: Session = Depends(get_db)):
    rows = db.scalars(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(500)).all()
    return {"audit_logs": [
        {"id": x.id, "actor_user_id": x.actor_user_id, "action": x.action, "target": x.target, "created_at": x.created_at.isoformat()}
        for x in rows
    ]}
