from fastapi import APIRouter, Depends, FastAPI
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


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


app = FastAPI()

# No dependencies=[...] on the router and no per-route guard on its children.
admin_router = APIRouter(prefix="/api/admin")


@admin_router.get("/users")
def list_admin_users(db: Session = Depends(get_db)):
    return db.execute(select(User)).scalars().all()


app.include_router(admin_router)
