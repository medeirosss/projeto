from __future__ import annotations
from app.routers.runner_router import router as runner_router

import asyncio
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from app.config import APP_PORT, FRONTEND_DIR
from app.routers.dashboard import router as dashboard_router
from app.routers.health import router as health_router
from app.routers.pages import router as pages_router
from app.routers.reports import router as reports_router
from app.routers.settings import router as settings_router
from app.routers.actions import router as actions_router
from app.routers.alerts import router as alerts_router
from app.routers.cve_intelligence import router as cve_intelligence_router
from app.routers.validations import router as validations_router
from app.routers.ai_chat import router as ai_chat_router
from app.routers.targets import router as targets_router
from app.routers.exposures import router as exposures_router
from app.routers.repositories import router as repositories_router
from app.routers.attack_simulator import router as attack_simulator_router
from app.routers.attack_campaigns import router as attack_campaigns_router
from app.routers.security_monitoring import router as security_monitoring_router
from app.services.security_monitoring_service import ensure_monitoring_schema
from app.services.security_monitoring_scheduler import run_security_monitoring_scheduler
from app.services.exposure_snapshot_service import ensure_exposure_snapshot_schema, run_exposure_snapshot_scheduler
from app.routers.attack_knowledge import router as attack_knowledge_router
from app.routers.web_assets import router as web_assets_router
from app.routers.attack_paths import router as attack_paths_router
from app.license.license_middleware import LicenseMiddleware
from app.security.auth_middleware import AuthMiddleware
from app.auth.auth_router import router as auth_router
from app.license.license_router import router as license_router
from app.license.license_scheduler import run_license_scheduler
from app.services.discovery_scheduler import run_discovery_scheduler
from app.services.attack_campaign_scheduler import run_attack_campaign_scheduler
from app.license.license_service import license_service
from app.repositories.auth_repository import ensure_local_auth_schema
from app.repositories.runner_repository import ensure_runner_schema
from app.repositories.target_repository import ensure_target_schema
from app.repositories.validation_repository import ensure_validation_schema
from app.repositories.attack_campaign_repository import ensure_attack_campaign_schema
from app.services.validation_engine_service import sync_repositories
from app.services.attack_knowledge_service import ensure_bundled_knowledge

app = FastAPI(title="Centric - UEM Backend")
app.add_middleware(AuthMiddleware)
app.add_middleware(LicenseMiddleware)
app.include_router(runner_router, prefix="/api/runners", tags=["Runner v2"])
# Legacy compatibility for older internal calls.
app.include_router(runner_router, prefix="/api/runner", tags=["Runner legacy"])


@app.on_event("startup")
async def startup_event():
    ensure_local_auth_schema()
    ensure_runner_schema()
    ensure_target_schema()
    ensure_validation_schema()
    ensure_attack_campaign_schema()
    ensure_monitoring_schema()
    ensure_exposure_snapshot_schema()
    sync_repositories()
    ensure_bundled_knowledge()
    license_service.validate()
    asyncio.create_task(run_license_scheduler())
    asyncio.create_task(run_discovery_scheduler())
    asyncio.create_task(run_attack_campaign_scheduler())
    asyncio.create_task(run_security_monitoring_scheduler())
    asyncio.create_task(run_exposure_snapshot_scheduler())


if FRONTEND_DIR.exists():
    app.mount("/assets", StaticFiles(directory=str(FRONTEND_DIR)), name="assets")

app.include_router(license_router)
app.include_router(auth_router)
app.include_router(pages_router)
app.include_router(health_router)
app.include_router(settings_router)
app.include_router(dashboard_router)
app.include_router(reports_router)
app.include_router(actions_router)
app.include_router(alerts_router)
app.include_router(cve_intelligence_router)
app.include_router(validations_router)
app.include_router(ai_chat_router)
app.include_router(targets_router)
app.include_router(exposures_router)
app.include_router(repositories_router)
app.include_router(attack_simulator_router)
app.include_router(attack_campaigns_router)
app.include_router(security_monitoring_router)
app.include_router(attack_knowledge_router)
app.include_router(web_assets_router)
app.include_router(attack_paths_router)

if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host="0.0.0.0", port=APP_PORT, reload=True)

from app.routers.soar import router as soar_router
app.include_router(soar_router)
