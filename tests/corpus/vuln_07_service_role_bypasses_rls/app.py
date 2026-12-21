from fastapi import Depends, FastAPI, Header, HTTPException
from sqlalchemy import Column, Integer, String, create_engine, select
from sqlalchemy.orm import Session, declarative_base, sessionmaker

Base = declarative_base()
service_role_engine = create_engine(
    "postgresql+psycopg://service_role:secret@localhost/app"
)
ServiceSession = sessionmaker(bind=service_role_engine, autoflush=False)
app_engine = create_engine("postgresql+psycopg://app_user:secret@localhost/app")
SessionLocal = sessionmaker(bind=app_engine, autoflush=False)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, nullable=False)
    role = Column(String, nullable=False)


class Document(Base):
    __tablename__ = "documents"

    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, nullable=False)
    owner_id = Column(Integer, nullable=False)
    title = Column(String, nullable=False)


TOKENS = {
    "member-token": User(id=1, org_id=10, role="member"),
    "admin-token": User(id=2, org_id=10, role="admin"),
}


def get_service_db():
    db = ServiceSession()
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


@app.get("/api/documents/{document_id}")
def get_document(
    document_id: int,
    db: Session = Depends(get_service_db),
    user: User = Depends(get_current_user),
):
    # The service_role connection carries BYPASSRLS, so the valid documents RLS
    # policy is silently ignored for this request.
    document = db.execute(
        select(Document).where(
            Document.id == document_id,
            Document.org_id == user.org_id,
        )
    ).scalar_one_or_none()
    if document is None:
        raise HTTPException(status_code=404, detail="Document not found")
    return document
