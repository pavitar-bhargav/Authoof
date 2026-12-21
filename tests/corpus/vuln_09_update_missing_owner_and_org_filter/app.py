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
    status = Column(String, nullable=False)


class InvoiceUpdate(BaseModel):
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


@app.put("/api/invoices/{invoice_id}")
def update_invoice(
    invoice_id: int,
    payload: InvoiceUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    # Lookup checks neither owner_id nor org_id, so any user can mutate any invoice.
    invoice = db.query(Invoice).filter(Invoice.id == invoice_id).first()
    if invoice is None:
        raise HTTPException(status_code=404, detail="Invoice not found")
    invoice.amount_cents = payload.amount_cents
    db.commit()
    db.refresh(invoice)
    return invoice
