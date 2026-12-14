from fastapi import APIRouter, Body, Depends, HTTPException, Query, status
from pydantic import BaseModel

from app.core.auth import AuthenticatedUser, get_bearer_token, get_current_user
from app.core.config import Settings, get_settings
from app.schemas.analysis import InvestigationReport
from app.services.analysis_store import SupabaseUserAnalysisStore
from app.services.supabase_admin import SupabaseAdminService

router = APIRouter(tags=["account-and-archives"])


class DeleteAccountRequest(BaseModel):
    confirm: str


def get_supabase_admin(settings: Settings = Depends(get_settings)) -> SupabaseAdminService:
    return SupabaseAdminService(settings)


def get_analysis_store(settings: Settings = Depends(get_settings)) -> SupabaseUserAnalysisStore:
    return SupabaseUserAnalysisStore(settings)


@router.get("/account/me")
async def get_authenticated_account(
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> dict:
    """Return authenticated user identity verified by Supabase JWT."""
    return {
        "id": current_user.id,
        "email": current_user.email,
        "role": current_user.role,
    }


@router.get("/account/export")
async def export_account_data(
    current_user: AuthenticatedUser = Depends(get_current_user),
    admin: SupabaseAdminService = Depends(get_supabase_admin),
) -> dict:
    """Export all personal records owned by the authenticated user."""
    return admin.export_user_data(user_id=current_user.id, email=current_user.email)


@router.delete("/account/me")
async def delete_account_and_data(
    payload: DeleteAccountRequest = Body(...),
    current_user: AuthenticatedUser = Depends(get_current_user),
    admin: SupabaseAdminService = Depends(get_supabase_admin),
) -> dict:
    """Permanently delete user files, DB rows, and Supabase Auth account."""
    if payload.confirm != "DELETE":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit confirmation string 'DELETE' is required.",
        )
    return admin.delete_user_account(user_id=current_user.id)


@router.get("/analyses", response_model=list[InvestigationReport])
async def list_user_analyses(
    limit: int = Query(default=50, ge=1, le=200),
    current_user: AuthenticatedUser = Depends(get_current_user),
    user_jwt: str = Depends(get_bearer_token),
    store: SupabaseUserAnalysisStore = Depends(get_analysis_store),
) -> list[InvestigationReport]:
    """List private investigation analyses belonging to the authenticated user under RLS."""
    return await store.list_analyses(user_id=current_user.id, user_jwt=user_jwt, limit=limit)


@router.get("/analyses/{analysis_id}", response_model=InvestigationReport)
async def get_user_analysis(
    analysis_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
    user_jwt: str = Depends(get_bearer_token),
    store: SupabaseUserAnalysisStore = Depends(get_analysis_store),
) -> InvestigationReport:
    """Retrieve a single private analysis by UUID or case_id under RLS."""
    return await store.get_analysis(
        user_id=current_user.id,
        user_jwt=user_jwt,
        analysis_id_or_case=analysis_id,
    )


@router.delete("/analyses/{analysis_id}")
async def delete_analysis(
    analysis_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
    admin: SupabaseAdminService = Depends(get_supabase_admin),
) -> dict:
    """Delete an individual user-owned analysis and any linked private storage files."""
    return admin.delete_user_analysis(user_id=current_user.id, analysis_id=analysis_id)
