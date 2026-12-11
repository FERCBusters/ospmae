from __future__ import annotations

from mosp.api.routes.features import router as features_router
from mosp.api.routing import Router

from app.api.routes import (
    admin,
    dependencies,
    frameworks,
    me,
    projects,
    system,
)
from app.api.routes import project_questions as questions

router = Router()

router.include_router(system.router, tags=["system"])
router.include_router(me.router, tags=["me"])
# Optional areas are gated by the routes app.security.feature_policy names,
# and switched on and off on mosp's /v1/admin/features.
router.include_router(frameworks.router, tags=["frameworks"])
router.include_router(projects.router, tags=["projects"])
router.include_router(dependencies.router, tags=["dependencies"])
router.include_router(questions.router, tags=["questions"])
router.include_router(admin.router, tags=["admin"])
router.include_router(features_router, tags=["admin"])
