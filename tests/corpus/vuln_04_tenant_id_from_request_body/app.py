from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel
from sqlalchemy import Column, Integer, String, create_engine
from sqlalchemy.orm import Session, declarative_base, sessionmaker

Base = declarative_base()
engine = create_engine("postgresql+psycopg://app_user:secret@localhost/app")
SessionLocal = sessionmaker(bind=engine, autoflush=False)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, nullable=False)
    role = Column(String, nullable=False)


class Invoice(Base):
    __tablename__ = "invoices"

    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, nullable=False)
    owner_id = Column(Integer, nullable=False)
    amount_cents = Column(Integer, nullable=False)


class InvoiceCreate(BaseModel):
    org_id: int
    owner_id: int
    amount_cents: int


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


@app.post("/api/invoices")
def create_invoice(
    payload: InvoiceCreate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    # The tenant id comes from the caller-controlled body instead of user.org_id,
    # letting any member plant invoices in another tenant.
    invoice = Invoice(
        org_id=payload.org_id,
        owner_id=payload.owner_id,
        amount_cents=payload.amount_cents,
    )
    db.add(invoice)
    db.commit()
    db.refresh(invoice)
    return invoice
