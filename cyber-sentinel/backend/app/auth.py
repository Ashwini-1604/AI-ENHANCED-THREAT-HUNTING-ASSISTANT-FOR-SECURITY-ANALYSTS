"""PBKDF2 password hashing (stdlib), JWT auth, login throttling."""
import hashlib, hmac, os, re, secrets, time
from pathlib import Path
import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session
from .db import ROOT, User, get_db

_kf = ROOT / "backend" / ".secret_key"
if os.getenv("SECRET_KEY"):
    SECRET = os.environ["SECRET_KEY"]
else:
    if not _kf.exists():
        _kf.write_text(secrets.token_hex(32))
    SECRET = _kf.read_text().strip()
TOKEN_HOURS = 8
bearer = HTTPBearer(auto_error=False)
_fails: dict = {}


def hash_pw(pw: str) -> str:
    salt = secrets.token_hex(16)
    return f"pbkdf2${salt}${hashlib.pbkdf2_hmac('sha256', pw.encode(), salt.encode(), 200_000).hex()}"


def verify_pw(pw: str, stored: str) -> bool:
    try:
        _, salt, h = stored.split("$")
        return hmac.compare_digest(hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 200_000).hex(), h)
    except Exception:
        return False


def check_password_policy(pw: str):
    if len(pw) < 8 or not re.search(r"[A-Za-z]", pw) or not re.search(r"\d", pw):
        raise HTTPException(422, "Password must be at least 8 characters and contain letters and digits.")


def throttle_check(key: str):
    rec = _fails.get(key)
    if rec and rec[0] >= 5 and time.time() - rec[1] < 300:
        raise HTTPException(429, "Too many failed attempts. Try again in 5 minutes.")


def throttle_fail(key: str):
    n, t = _fails.get(key, (0, 0))
    _fails[key] = (1 if time.time() - t > 300 else n + 1, time.time())


def throttle_ok(key: str):
    _fails.pop(key, None)


def make_token(user: User) -> str:
    return jwt.encode({"sub": str(user.id), "role": user.role, "exp": int(time.time()) + TOKEN_HOURS * 3600}, SECRET, algorithm="HS256")


def current_user(cred: HTTPAuthorizationCredentials = Depends(bearer), db: Session = Depends(get_db)) -> User:
    if not cred:
        raise HTTPException(401, "Not authenticated")
    try:
        data = jwt.decode(cred.credentials, SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(401, "Session expired. Please sign in again.")
    user = db.get(User, int(data["sub"]))
    if not user:
        raise HTTPException(401, "Account no longer exists")
    return user


def admin_only(user: User = Depends(current_user)) -> User:
    if user.role != "admin":
        raise HTTPException(403, "Administrator role required")
    return user
