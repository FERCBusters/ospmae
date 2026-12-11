from __future__ import annotations

from mosp.api.routing import Router

router = Router()


@router.get("/v1/system/health")
def health():
    return {"ok": True}
