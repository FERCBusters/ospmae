"""Housekeeping: expired and spent rows must not accumulate without bound.

Expired sign-in states, second-factor challenges and SSO address proofs
(mosp.services.housekeeping) and audit rows past their retention
(mosp.services.audit_retention) are removed on a beat schedule, so an
attacker's floods or normal traffic cannot grow those tables forever.
Sessions, sign-in throttles and allowances live in Valkey and expire there.
Clones and scanner files that a killed scan could not remove are swept from
the worker's temporary directory.
"""

from __future__ import annotations

from celery.utils.log import get_task_logger
from mosp.core.datetime_utils import utc_now_naive
from mosp.services import audit_retention, housekeeping

from app.celery_app import celery_app
from app.core.config import settings
from app.depscan.scan import remove_stale_scan_dirs

log = get_task_logger(__name__)


@celery_app.task(name="app.tasks.maintenance.sweep_expired_rows")
def sweep_expired_rows() -> dict:
    now = utc_now_naive()
    removed = housekeeping.remove_expired(now)
    removed["audit_logs"], more = audit_retention.remove_expired(now)
    if more:
        # A large backlog is removed over the next runs, a bounded batch at a
        # time.
        log.info("Audit rows past retention remain; the next run continues")
    return removed


# Margin past a scan's hard time limit before its directories are taken as
# abandoned: the limit is enforced by replacing the process, a moment after.
_SCAN_DIR_GRACE_SECONDS = 300


@celery_app.task(name="app.tasks.maintenance.sweep_stale_scan_directories")
def sweep_stale_scan_directories() -> dict:
    """Remove clones and scanner files a killed scan left in the temporary
    directory.

    Runs in the worker, whose temporary directory the scans use. A scan killed
    outright (its hard time limit, the worker's memory limit) never reaches
    its own clean-up, and without this sweep each such clone stays in the
    container's writable layer until the container is removed.
    """
    older_than = int(settings.scan_task_time_limit_seconds) + _SCAN_DIR_GRACE_SECONDS
    removed = remove_stale_scan_dirs(older_than)
    if removed:
        log.warning("Removed %s scan directories left by killed scans", removed)
    return {"removed": removed}
