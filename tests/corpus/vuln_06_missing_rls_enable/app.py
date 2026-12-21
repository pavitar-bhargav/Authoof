from fastapi import Depends, FastAPI, Header, HTTPException
from sqlalchemy import Column, Integer, String, create_engine, select
from sqlalchemy.orm import Session, declarative_base, sessionmaker

Base = declarative_base()
engine = create_engine("postgresql+psycopg://app_user:secret@localhost/app")
SessionLocal = sessionmaker(bind=engine, autoflush=False)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, nullable=False)
    role = Column(String, nullable=False)


class LedgerEntry(Base):
    __tablename__ = "ledger_entries"

    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, nullable=False)
    amount_cents = Column(Integer, nullable=False)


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


@app.get("/api/ledger/{entry_id}")
def get_ledger_entry(
    entry_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    entry = db.execute(
        select(LedgerEntry).where(
            LedgerEntry.id == entry_id,
            LedgerEntry.org_id == user.org_id,
        )
    ).scalar_one_or_none()
    if entry is None:
        raise HTTPException(status_code=404, detail="Ledger entry not found")
    return entry
