from fastapi import Depends, FastAPI, Header, HTTPException
from sqlalchemy import Column, Integer, String, create_engine, select, text
from sqlalchemy.orm import Session, declarative_base, sessionmaker

Base = declarative_base()
engine = create_engine("postgresql+psycopg://app_user:secret@localhost/app")
SessionLocal = sessionmaker(bind=engine, autoflush=False)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, nullable=False)
    role = Column(String, nullable=False)


class Note(Base):
    __tablename__ = "notes"

    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, nullable=False)
    owner_id = Column(Integer, nullable=False)
    body = Column(String, nullable=False)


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


app = FastAPI()


@app.get("/api/notes/{note_id}")
def get_note(
    note_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    # A regular (non-service-role) session sets app.org_id so the notes RLS
    # policy constrains rows to the authenticated tenant.
    db.execute(
        text("SELECT set_config('app.org_id', :org_id, true)"),
        {"org_id": str(user.org_id)},
    )
    note = db.execute(
        select(Note).where(
            Note.id == note_id,
            Note.org_id == user.org_id,
        )
    ).scalar_one_or_none()
    if note is None:
        raise HTTPException(status_code=404, detail="Note not found")
    return note
