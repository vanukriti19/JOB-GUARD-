from fastapi import APIRouter, Depends
from app.core.config import Settings, get_settings
from app.schemas.analysis import AnalysisModule

router = APIRouter(tags=["bureau-health"])


@router.get("/health")
async def health_check(settings: Settings = Depends(get_settings)) -> dict:
    """Return service status and non-sensitive integration readiness flags."""
    integrations = settings.integration_readiness()
    missing_keys = [name for name, ready in integrations.items() if not ready]
    return {
        "status": "ok",
        "service": settings.APP_NAME,
        "environment": settings.APP_ENV,
        "phase": settings.APP_PHASE,
        "integrations": integrations,
        "missing_credentials": missing_keys,
    }


@router.get("/meta/modules")
async def list_detection_modules() -> dict:
    """List supported JobGuard investigation modules and their current availability."""
    return {
        "modules": [
            {
                "id": AnalysisModule.JOB.value,
                "label": "Job Listings",
                "endpoint": "/api/analyze/job",
                "status": "active",
            },
            {
                "id": AnalysisModule.INTERNSHIP.value,
                "label": "Internships",
                "endpoint": "/api/analyze/internship",
                "status": "active",
            },
            {
                "id": AnalysisModule.EMAIL.value,
                "label": "Recruitment Emails",
                "endpoint": "/api/analyze/email",
                "status": "active",
            },
            {
                "id": AnalysisModule.MESSAGE.value,
                "label": "WhatsApp / Telegram / SMS",
                "endpoint": "/api/analyze/message",
                "status": "active",
            },
            {
                "id": AnalysisModule.URL.value,
                "label": "Suspicious URLs",
                "endpoint": "/api/analyze/url",
                "status": "active",
            },
            {
                "id": AnalysisModule.DOCUMENT.value,
                "label": "PDF & Offer Documents",
                "endpoint": "/api/analyze/document",
                "status": "active",
            },
            {
                "id": AnalysisModule.IMAGE.value,
                "label": "Screenshots & Certificates",
                "endpoint": "/api/analyze/document",
                "status": "active",
            },
            {
                "id": AnalysisModule.OFFER_LETTER.value,
                "label": "Offer & Appointment Letters",
                "endpoint": "/api/analyze/offer-letter",
                "status": "active",
            },
        ]
    }
