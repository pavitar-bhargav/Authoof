from fastapi import Depends, FastAPI, Header, HTTPException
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


class BillingReport(Base):
    __tablename__ = "billing_reports"

    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, nullable=False)
    period = Column(String, nullable=False)
    total_cents = Column(Integer, nullable=False)


TOKENS = {
    "member-token": User(id=1, org_id=10, role="member"),
    "billing-token": User(id=2, org_id=10, role="billing_manager"),
    "admin-token": User(id=3, org_id=10, role="admin"),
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


def require_any_role(allowed_roles: list[str]):
    def dependency(user: User = Depends(get_current_user)) -> User:
        if user.role not in allowed_roles:
            raise HTTPException(status_code=403, detail="Forbidden")
        return user

    return dependency


app = FastAPI()


@app.get("/api/billing/reports")
def list_billing_reports(
    db: Session = Depends(get_db),
    user: User = Depends(require_any_role(["admin", "billing_manager"])),
):
    return (
        db.query(BillingReport)
        .filter(BillingReport.org_id == user.org_id)
        .all()
    )
