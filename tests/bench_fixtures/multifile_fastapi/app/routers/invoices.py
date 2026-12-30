from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.deps import get_current_user, get_db
from app.models import Invoice, User

router = APIRouter(prefix="/invoices")


@router.get("/{invoice_id}")
def get_invoice(
    invoice_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    return db.execute(
        select(Invoice).where(
            Invoice.id == invoice_id,
            Invoice.org_id == user.org_id,
            Invoice.owner_id == user.id,
        )
    ).all()
