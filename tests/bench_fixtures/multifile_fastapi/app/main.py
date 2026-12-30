from fastapi import Depends, FastAPI

from app.deps import get_current_user
from app.routers.invoices import router as invoices_router

app = FastAPI()
app.include_router(
    invoices_router,
    prefix="/api",
    dependencies=[Depends(get_current_user)],
)
