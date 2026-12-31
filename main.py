import csv
import hashlib
import hmac
import io
import os
import secrets
import time
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import List, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import Boolean, Column, DateTime, ForeignKey
from sqlalchemy import Enum as SAEnum, Integer, String, create_engine, func
from sqlalchemy.orm import Session, declarative_base, relationship
from sqlalchemy.orm import sessionmaker

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///./mfuko_kikundi.db")
engine = create_engine(DATABASE_URL)
SessionLocal = sessionmaker(bind=engine, autoflush=False)
Base = declarative_base()
SECRET = os.environ.get("APP_SECRET", "badilisha-hii-kwenye-server")

class RoleEnum(str, Enum):
    member = "member"
    treasurer = "treasurer"
    admin = "admin"

class TxStatusEnum(str, Enum):
    pending = "pending"
    approved = "approved"
    rejected = "rejected"

def hash_pin(pin):
    salt = secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", pin.encode(),
                            bytes.fromhex(salt), 200000)
    return salt + "$" + h.hex()

def check_pin(pin, stored):
    try:
        salt, h = stored.split("$")
    except ValueError:
        return False
    calc = hashlib.pbkdf2_hmac("sha256", pin.encode(),
                               bytes.fromhex(salt), 200000)
    return hmac.compare_digest(calc.hex(), h)

def make_token(member_id):
    exp = int(time.time()) + 7 * 24 * 3600
    body = str(member_id) + "." + str(exp)
    sig = hmac.new(SECRET.encode(), body.encode(),
                   hashlib.sha256).hexdigest()
    return body + "." + sig

def read_token(token):
    try:
        member_id, exp, sig = token.split(".")
        body = member_id + "." + exp
        good = hmac.new(SECRET.encode(), body.encode(),
                        hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, good):
            return None
        if int(exp) < int(time.time()):
            return None
        return int(member_id)
    except Exception:
        return None

class Group(Base):
    __tablename__ = "groups"
    id = Column(Integer, primary_key=True)
    name = Column(String, nullable=False)
    goal_amount = Column(Integer, default=0)
    created_at = Column(DateTime,
                        default=lambda: datetime.now(timezone.utc))

class Member(Base):
    __tablename__ = "members"
    id = Column(Integer, primary_key=True)
    group_id = Column(Integer, ForeignKey("groups.id"), nullable=False)
    full_name = Column(String, nullable=False)
    phone = Column(String, unique=True, nullable=False)
    role = Column(SAEnum(RoleEnum), default=RoleEnum.member)
    pin_hash = Column(String, nullable=False)

class Contribution(Base):
    __tablename__ = "contributions"
    id = Column(Integer, primary_key=True)
    group_id = Column(Integer, ForeignKey("groups.id"), nullable=False)
    member_id = Column(Integer, ForeignKey("members.id"), nullable=False)
    category = Column(String, default="Mchango wa Kawaida")
    amount = Column(Integer, nullable=False)
    tx_reference = Column(String, nullable=True)
    status = Column(SAEnum(TxStatusEnum),
                    default=TxStatusEnum.pending)
    created_at = Column(DateTime,
                        default=lambda: datetime.now(timezone.utc))
    approved_by = Column(Integer, ForeignKey("members.id"), nullable=True)
    approved_at = Column(DateTime, nullable=True)

class Expense(Base):
    __tablename__ = "expenses"
    id = Column(Integer, primary_key=True)
    group_id = Column(Integer, ForeignKey("groups.id"), nullable=False)
    title = Column(String, nullable=False)
    paid_to = Column(String, nullable=False)
    amount = Column(Integer, nullable=False)
    created_by = Column(Integer, ForeignKey("members.id"), nullable=False)
    created_at = Column(DateTime,
                        default=lambda: datetime.now(timezone.utc))

class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = Column(Integer, primary_key=True)
    group_id = Column(Integer, nullable=False)
    actor_id = Column(Integer, nullable=False)
    action = Column(String, nullable=False)
    details = Column(String, nullable=False)
    created_at = Column(DateTime,
                        default=lambda: datetime.now(timezone.utc))

class LoginAttempt(Base):
    __tablename__ = "login_attempts"
    id = Column(Integer, primary_key=True)
    phone = Column(String, index=True)
    ip = Column(String)
    user_agent = Column(String)
    success = Column(Boolean, default=False)
    reason = Column(String)
    created_at = Column(DateTime,
                        default=lambda: datetime.now(timezone.utc))

Base.metadata.create_all(bind=engine)

class GroupCreate(BaseModel):
    name: str
    goal_amount: int = 0
    admin_name: str
    admin_phone: str
    admin_pin: str = Field(min_length=4, max_length=8)

class LoginIn(BaseModel):
    phone: str
    pin: str
    website: Optional[str] = None

class MemberCreate(BaseModel):
    full_name: str
    phone: str
    role: RoleEnum = RoleEnum.member
    pin: str = Field(min_length=4, max_length=8)

class ContributionCreate(BaseModel):
    category: str = "Mchango wa Kawaida"
    amount: int = Field(gt=0)
    tx_reference: Optional[str] = None

class ExpenseCreate(BaseModel):
    title: str
    paid_to: str
    amount: int = Field(gt=0)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def get_current_member(x_token: str = Header(...),
                       db: Session = Depends(get_db)):
    if not x_token.startswith("Bearer "):
        raise HTTPException(401, "Token haipo.")
    member_id = read_token(x_token[7:])
    if member_id is None:
        raise HTTPException(401, "Token si sahihi au imeisha muda.")
    member = db.query(Member).filter(Member.id == member_id).first()
    if not member:
        raise HTTPException(401, "Mwanachama hajatambuliwa.")
    return member

def require_roles(allowed):
    def checker(actor=Depends(get_current_member)):
        if actor.role not in allowed:
            raise HTTPException(403, "Huna ruhusa ya kitendo hiki.")
        return actor
    return checker

def check_group(actor, group_id):
    if actor.group_id != group_id:
        raise HTTPException(403, "Hiki si kikundi chako.")

def log_audit(db, group_id, actor_id, action, details):
    db.add(AuditLog(group_id=group_id, actor_id=actor_id,
                    action=action, details=details))

def total(db, model, group_id, status=None, member_id=None):
    q = db.query(func.coalesce(func.sum(model.amount), 0))
    q = q.filter(model.group_id == group_id)
    if status is not None:
        q = q.filter(model.status == status)
    if member_id is not None:
        q = q.filter(model.member_id == member_id)
    return int(q.scalar())

def balance_of(db, group_id):
    approved = total(db, Contribution, group_id, TxStatusEnum.approved)
    spent = total(db, Expense, group_id)
    return approved - spent

MAX_FAILED = 5
LOCK_MINUTES = 15
BOT_WORDS = ["bot", "crawler", "spider", "scrapy", "curl",
             "python-requests", "wget", "headless", "selenium"]

def is_probably_bot(request, payload):
    if payload.website:
        return True
    ua = (request.headers.get("user-agent") or "").lower()
    if not ua:
        return True
    return any(word in ua for word in BOT_WORDS)

def record_attempt(db, phone, request, success, reason):
    ip = request.client.host if request.client else "unknown"
    ua = request.headers.get("user-agent", "")[:300]
    db.add(LoginAttempt(phone=phone, ip=ip, user_agent=ua,
                        success=success, reason=reason))
    db.commit()

def is_locked(db, phone):
    last_ok = db.query(LoginAttempt).filter(
        LoginAttempt.phone == phone,
        LoginAttempt.success == True).order_by(
        LoginAttempt.created_at.desc()).first()
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=LOCK_MINUTES)
    q = db.query(LoginAttempt).filter(
        LoginAttempt.phone == phone,
        LoginAttempt.success == False,
        LoginAttempt.created_at >= cutoff.replace(tzinfo=None))
    if last_ok:
        q = q.filter(LoginAttempt.created_at > last_ok.created_at)
    return q.count() >= MAX_FAILED

app = FastAPI(title="Mfuko wa Kikundi API", version="0.3.0")
@app.exception_handler(Exception)
async def debug_error(request, exc):
    return JSONResponse(status_code=500, content={"error": type(exc).__name__, "detail": str(exc)})

@app.post("/groups")
def create_group(payload: GroupCreate, db: Session = Depends(get_db)):
    exists = db.query(Member).filter(
        Member.phone == payload.admin_phone).first()
    if exists:
        raise HTTPException(400, "Namba tayari imesajiliwa.")
    group = Group(name=payload.name, goal_amount=payload.goal_amount)
    db.add(group)
    db.flush()
    admin = Member(group_id=group.id, full_name=payload.admin_name,
                   phone=payload.admin_phone, role=RoleEnum.admin,
                   pin_hash=hash_pin(payload.admin_pin))
    db.add(admin)
    db.flush()
    log_audit(db, group.id, admin.id, "CREATE_GROUP", group.name)
    db.commit()
    return {"group_id": group.id, "admin_id": admin.id,
            "token": make_token(admin.id)}
@app.post("/login")
def login(payload: LoginIn, request: Request,
          db: Session = Depends(get_db)):
    if is_probably_bot(request, payload):
        record_attempt(db, payload.phone, request, False, "robot")
        raise HTTPException(403, "Ombi limekataliwa.")
    if is_locked(db, payload.phone):
        record_attempt(db, payload.phone, request, False, "Amefungwa dakika 15")
        raise HTTPException(429, "Jaribu tena baada ya dakika 15.")
        member = db.query(Member).filter(
        Member.phone == payload.phone).first()
    if not member:
        record_attempt(db, payload.phone, request, False, "Namba haipo")
        raise HTTPException(401, "Namba au PIN si sahihi.")
    if not check_pin(payload.pin, member.pin_hash):
        record_attempt(db, payload.phone, request, False, "PIN imekosewa")
        raise HTTPException(401, "Namba au PIN si sahihi.")
        record_attempt(db, payload.phone, request, True, "Ameingia")
    return {"token": make_token(member.id), "member_id": member.id,
            "group_id": member.group_id, "role": member.role,
            "full_name": member.full_name}
@app.get("/login-attempts")
def login_attempts(actor=Depends(require_roles([RoleEnum.admin])),
                   db: Session = Depends(get_db)):
    members = db.query(Member).filter(
        Member.group_id == actor.group_id).all()
    phones = [m.phone for m in members]
    rows = db.query(LoginAttempt).filter(
        LoginAttempt.phone.in_(phones)).order_by(
        LoginAttempt.created_at.desc()).limit(50).all()
    result = []
    for r in rows:
        result.append({"phone": r.phone, "ip": r.ip,
                       "success": r.success, "reason": r.reason,
                       "created_at": r.created_at})
    return result

@app.post("/members")
def add_member(payload: MemberCreate,
               actor=Depends(require_roles([RoleEnum.admin])),
               db: Session = Depends(get_db)):
    exists = db.query(Member).filter(
        Member.phone == payload.phone).first()
    if exists:
        raise HTTPException(400, "Namba tayari imesajiliwa.")
    member = Member(group_id=actor.group_id,
                    full_name=payload.full_name,
                    phone=payload.phone, role=payload.role,
                    pin_hash=hash_pin(payload.pin))
    db.add(member)
    db.flush()
    log_audit(db, actor.group_id, actor.id,
              "ADD_MEMBER", member.full_name)
    db.commit()
    return {"id": member.id, "full_name": member.full_name,
            "role": member.role}

@app.post("/contributions")
def submit_contribution(payload: ContributionCreate,
                        actor=Depends(get_current_member),
                        db: Session = Depends(get_db)):
    contrib = Contribution(group_id=actor.group_id,
                           member_id=actor.id,
                           category=payload.category,
                           amount=payload.amount,
                           tx_reference=payload.tx_reference,
                           status=TxStatusEnum.pending)
    db.add(contrib)
    db.flush()
    log_audit(db, actor.group_id, actor.id,
              "SUBMIT_CONTRIBUTION", str(contrib.id))
    db.commit()
    return {"id": contrib.id, "status": contrib.status,
            "amount": contrib.amount}

def decide(contribution_id, actor, db, new_status, action):
    contrib = db.query(Contribution).filter(
        Contribution.id == contribution_id).first()
    if not contrib:
        raise HTTPException(404, "Mchango haujapatikana.")
    check_group(actor, contrib.group_id)
    if contrib.status != TxStatusEnum.pending:
        raise HTTPException(400, "Tayari umeshughulikiwa.")
    if contrib.member_id == actor.id:
        raise HTTPException(403, "Huwezi kujithibitishia.")
    contrib.status = new_status
    contrib.approved_by = actor.id
    contrib.approved_at = datetime.now(timezone.utc)
    log_audit(db, contrib.group_id, actor.id, action, str(contrib.id))
    db.commit()
    return {"id": contrib.id, "status": contrib.status}

@app.post("/contributions/{contribution_id}/approve")
def approve_contribution(
        contribution_id: int,
        actor=Depends(require_roles(
            [RoleEnum.treasurer, RoleEnum.admin])),
        db: Session = Depends(get_db)):
    return decide(contribution_id, actor, db,
                  TxStatusEnum.approved, "APPROVE")

@app.post("/contributions/{contribution_id}/reject")
def reject_contribution(
        contribution_id: int,
        actor=Depends(require_roles(
            [RoleEnum.treasurer, RoleEnum.admin])),
        db: Session = Depends(get_db)):
    return decide(contribution_id, actor, db,
                  TxStatusEnum.rejected, "REJECT")

@app.post("/expenses")
def record_expense(payload: ExpenseCreate,
                   actor=Depends(require_roles(
                       [RoleEnum.treasurer, RoleEnum.admin])),
                   db: Session = Depends(get_db)):
    if payload.amount > balance_of(db, actor.group_id):
        raise HTTPException(400, "Salio halitoshi.")
    expense = Expense(group_id=actor.group_id, title=payload.title,
                      paid_to=payload.paid_to,
                      amount=payload.amount, created_by=actor.id)
    db.add(expense)
    db.flush()
    log_audit(db, actor.group_id, actor.id,
              "RECORD_EXPENSE", expense.title)
    db.commit()
    return {"id": expense.id, "title": expense.title,
            "amount": expense.amount}

@app.get("/groups/{group_id}/dashboard")
def group_dashboard(group_id: int,
                    actor=Depends(get_current_member),
                    db: Session = Depends(get_db)):
    check_group(actor, group_id)
    group = db.query(Group).filter(Group.id == group_id).first()
    if not group:
        raise HTTPException(404, "Kikundi hakijapatikana.")
    approved = total(db, Contribution, group_id,
                     TxStatusEnum.approved)
    spent = total(db, Expense, group_id)
    mine = total(db, Contribution, group_id,
                 TxStatusEnum.approved, actor.id)
    if group.goal_amount > 0:
        progress = round(approved / group.goal_amount * 100, 2)
    else:
        progress = 0.0
    members = db.query(Member).filter(
        Member.group_id == group_id).all()
    overview = []
    for m in members:
        paid = total(db, Contribution, group_id,
                     TxStatusEnum.approved, m.id)
        overview.append({"member_id": m.id,
                         "full_name": m.full_name,
                         "role": m.role,
                         "total_contributed": paid})
    return {
        "group": {"id": group.id, "name": group.name,
                  "goal_amount": group.goal_amount},
        "summary": {"total_contributions_approved": approved,
                    "total_expenses": spent,
                    "current_balance": approved - spent,
                    "goal_progress_percent": progress},
        "my_account": {"member_id": actor.id,
                       "full_name": actor.full_name,
                       "my_approved_total": mine},
        "members_overview": overview,
    }

@app.get("/groups/{group_id}/report.csv")
def export_csv(group_id: int,
               actor=Depends(require_roles(
                   [RoleEnum.treasurer, RoleEnum.admin])),
               db: Session = Depends(get_db)):
    check_group(actor, group_id)
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Aina", "ID", "Maelezo",
                     "Kiasi", "Hali", "Tarehe"])
    contribs = db.query(Contribution).filter(
        Contribution.group_id == group_id).all()
    for c in contribs:
        writer.writerow(["Mchango", c.id, c.category,
                         c.amount, c.status.value, c.created_at])
    expenses = db.query(Expense).filter(
        Expense.group_id == group_id).all()
    for e in expenses:
        writer.writerow(["Matumizi", e.id, e.title,
                         -e.amount, "approved", e.created_at])
    output.seek(0)
    filename = "ripoti_" + str(group_id) + ".csv"
    headers = {"Content-Disposition":
               "attachment; filename=" + filename}
    return StreamingResponse(iter([output.getvalue()]),
                             media_type="text/csv",
                             headers=headers)

# ===== NYONGEZA MPYA =====
import shutil
import uuid
from fastapi import File, UploadFile
from fastapi.staticfiles import StaticFiles
from sqlalchemy import inspect, text

UPLOAD_DIR = "uploads"
os.makedirs(f"{UPLOAD_DIR}/events", exist_ok=True)
os.makedirs(f"{UPLOAD_DIR}/avatars", exist_ok=True)
app.mount("/uploads", StaticFiles(directory=UPLOAD_DIR), name="uploads")

class GroupSetting(Base):
    __tablename__ = "group_settings"
    id = Column(Integer, primary_key=True)
    group_id = Column(Integer, ForeignKey("groups.id"), nullable=False)
    key = Column(String, nullable=False)
    value = Column(String, nullable=False)

class Event(Base):
    __tablename__ = "events"
    id = Column(Integer, primary_key=True)
    group_id = Column(Integer, ForeignKey("groups.id"), nullable=False)
    title = Column(String, nullable=False)
    description = Column(String, nullable=True)
    event_type = Column(String, default="sherehe")
    event_date = Column(String, nullable=True)
    image_url = Column(String, nullable=True)
    created_by = Column(Integer, ForeignKey("members.id"), nullable=False)
    created_at = Column(DateTime,
                        default=lambda: datetime.now(timezone.utc))

GroupSetting.__table__.create(bind=engine, checkfirst=True)
Event.__table__.create(bind=engine, checkfirst=True)

_insp = inspect(engine)
_member_cols = [c["name"] for c in _insp.get_columns("members")]
if "avatar_url" not in _member_cols:
    with engine.begin() as _conn:
        _conn.execute(text(
            "ALTER TABLE members ADD COLUMN avatar_url VARCHAR"))

class EventCreate(BaseModel):
    title: str
    description: Optional[str] = None
    event_type: str = "sherehe"
    event_date: Optional[str] = None

def save_image(file, folder):
    allowed = {"image/jpeg", "image/png", "image/webp"}
    if file.content_type not in allowed:
        raise HTTPException(400, "Tumia JPEG, PNG, au WEBP pekee.")
    ext = os.path.splitext(file.filename or "")[1].lower() or ".jpg"
    filename = uuid.uuid4().hex + ext
    path = os.path.join(UPLOAD_DIR, folder, filename)
    with open(path, "wb") as buffer:
        shutil.copyfileobj(file.file, buffer)
    return f"/uploads/{folder}/{filename}"

@app.get("/groups/{group_id}/settings")
def get_settings(group_id: int, actor=Depends(get_current_member),
                 db: Session = Depends(get_db)):
    check_group(actor, group_id)
    rows = db.query(GroupSetting).filter(
        GroupSetting.group_id == group_id).all()
    return {r.key: r.value for r in rows}

@app.put("/groups/{group_id}/settings")
def update_settings(group_id: int, payload: dict,
                    actor=Depends(require_roles([RoleEnum.admin])),
                    db: Session = Depends(get_db)):
    check_group(actor, group_id)
    for key, value in payload.items():
        row = db.query(GroupSetting).filter(
            GroupSetting.group_id == group_id,
            GroupSetting.key == key).first()
        if row:
            row.value = str(value)
        else:
            db.add(GroupSetting(group_id=group_id, key=key,
                                value=str(value)))
    log_audit(db, group_id, actor.id, "UPDATE_SETTINGS",
              ",".join(payload.keys()))
    db.commit()
    rows = db.query(GroupSetting).filter(
        GroupSetting.group_id == group_id).all()
    return {r.key: r.value for r in rows}

@app.post("/events")
def create_event(payload: EventCreate,
                 actor=Depends(require_roles(
                     [RoleEnum.treasurer, RoleEnum.admin])),
                 db: Session = Depends(get_db)):
    event = Event(group_id=actor.group_id, title=payload.title,
                  description=payload.description,
                  event_type=payload.event_type,
                  event_date=payload.event_date,
                  created_by=actor.id)
    db.add(event)
    db.flush()
    log_audit(db, actor.group_id, actor.id, "CREATE_EVENT", event.title)
    db.commit()
    return {"id": event.id, "title": event.title,
            "event_type": event.event_type,
            "event_date": event.event_date,
            "image_url": event.image_url}

@app.get("/groups/{group_id}/events")
def list_events(group_id: int, actor=Depends(get_current_member),
                db: Session = Depends(get_db)):
    check_group(actor, group_id)
    rows = db.query(Event).filter(
        Event.group_id == group_id).order_by(
        Event.created_at.desc()).all()
    return [{"id": e.id, "title": e.title,
             "description": e.description,
             "event_type": e.event_type,
             "event_date": e.event_date,
             "image_url": e.image_url,
             "created_at": e.created_at} for e in rows]

@app.post("/events/{event_id}/image")
def upload_event_image(event_id: int, file: UploadFile = File(...),
                       actor=Depends(require_roles(
                           [RoleEnum.treasurer, RoleEnum.admin])),
                       db: Session = Depends(get_db)):
    event = db.query(Event).filter(Event.id == event_id).first()
    if not event:
        raise HTTPException(404, "Tukio halijapatikana.")
    check_group(actor, event.group_id)
    event.image_url = save_image(file, "events")
    db.commit()
    return {"event_id": event.id, "image_url": event.image_url}

@app.post("/users/me/avatar")
def upload_avatar(file: UploadFile = File(...),
                  actor=Depends(get_current_member),
                  db: Session = Depends(get_db)):
    with engine.begin() as conn:
        conn.execute(text(
            "UPDATE members SET avatar_url = :url WHERE id = :id"),
            {"url": save_image(file, "avatars"), "id": actor.id})
    return {"member_id": actor.id}
