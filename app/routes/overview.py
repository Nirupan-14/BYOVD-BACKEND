from fastapi import APIRouter
from app.services.analytics import overview
from app.schemas.response_models import OverviewResponse

router = APIRouter()


@router.get("/overview", response_model=OverviewResponse)
def get_overview():
    return overview()
