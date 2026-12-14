from fastapi import APIRouter
from app.api.routes import account, analyze, health, storage

api_router = APIRouter(prefix="/api")
api_router.include_router(health.router)
api_router.include_router(analyze.router)
api_router.include_router(account.router)
api_router.include_router(storage.router)
