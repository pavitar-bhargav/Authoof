from fastapi import Header, HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.models import User

engine = create_engine("postgresql+psycopg://app_user:secret@localhost/app")
SessionLocal = sessionmaker(bind=engine, autoflush=False)
TOKENS = {
    "member-token": User(id=1, org_id=10, role="member"),
    "admin-token": User(id=2, org_id=10, role="admin"),
}


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_current_user(authorization: str = Header(...)) -> User:
    user = TOKENS.get(authorization.removeprefix("Bearer "))
    if user is None:
        raise HTTPException(status_code=401, detail="Invalid token")
    return user
