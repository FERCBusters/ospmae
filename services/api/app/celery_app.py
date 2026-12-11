from __future__ import annotations

from datetime import timedelta

from celery import Celery
from mosp import worker as mosp_worker

from app.core.config import settings


def _broker_url() -> str:
    # Compose sets OSPMAE_CELERY_BROKER_URL with the Valkey password; this
    # default only serves a local broker that needs none.
    return settings.celery_broker_url.strip() or "redis://redis:6379/0"


celery_app = Celery(
    "ospmae",
    broker=_broker_url(),
    include=[
        "app.tasks.branch_tracking",
        "app.tasks.dependency_discovery",
        "app.tasks.dependency_queue",
        "app.tasks.maintenance",
        "app.tasks.notifications",
        "app.tasks.release_feed",
    ],
)

celery_app.conf.update(
    timezone=str(getattr(settings, "celery_timezone", "UTC") or "UTC"),
    enable_utc=True,
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    worker_prefetch_multiplier=1,
    task_acks_late=False,
    # Requests hand work to the broker and return; nothing reads a task's
    # result. Keeping results would make every hand-off reach the result store
    # too, and an unreachable store held a request for about twenty seconds.
    task_ignore_result=True,
    # A hand-off from a request waits at most this long for the broker; the
    # work stays queued in the database for the beat dispatchers.
    broker_connection_timeout=3,
    # No task runs without an end. At the soft limit the task is told to
    # stop (a scan records that as its error); at the hard limit its process
    # is replaced. Scans and feed polls carry their own, longer limits.
    task_soft_time_limit=max(1, int(settings.task_time_limit_seconds) - 60),
    task_time_limit=int(settings.task_time_limit_seconds),
)


def task_limits(seconds: int) -> dict[str, int]:
    """Soft and hard limits for a task allowed ``seconds`` in all."""
    hard = max(120, int(seconds))
    return {"soft_time_limit": hard - 60, "time_limit": hard}


# Periodically dispatch queued dependency discovery jobs. The schedule and
# the tasks themselves are disabled when the dependency-scan feature is off.
# The schedule follows the deployment ceiling (OSPMAE_FEATURE_*); each task
# checks the administrator setting when it runs, so switching a feature off on
# the Administration page stops its work without restarting beat.
from mosp.services.features import deployment_allows as _feature_on

if bool(getattr(settings, "dependency_discovery_enabled", True)) and _feature_on(
    "dependency_scans"
):
    celery_app.conf.beat_schedule = {
        **(celery_app.conf.beat_schedule or {}),
        "dispatch-queued-dependency-discoveries": {
            "task": "app.tasks.dependency_queue.dispatch_queued_dependency_discoveries",
            "schedule": timedelta(minutes=1),
        },
        # Tracked branches re-scan on their own hourly-or-longer interval; a
        # five-minute check keeps each one close to its due time.
        "poll-tracked-branches": {
            "task": "app.tasks.branch_tracking.poll_tracked_branches",
            "schedule": timedelta(minutes=5),
        },
    }


# Periodically poll project release feeds and create draft versions.
if bool(getattr(settings, "release_feed_poll_enabled", True)) and _feature_on(
    "release_feed"
):
    minutes = int(getattr(settings, "release_feed_poll_minutes", 15) or 15)
    if minutes < 1:
        minutes = 15
    celery_app.conf.beat_schedule = {
        **(celery_app.conf.beat_schedule or {}),
        "poll-project-release-feeds": {
            "task": "app.tasks.release_feed.poll_release_feeds",
            "schedule": timedelta(minutes=minutes),
        },
    }


# Housekeeping: expired sign-in states, second-factor challenges, SSO e-mail
# proofs, audit rows past retention and abandoned scan directories never
# accumulate.
celery_app.conf.beat_schedule = {
    **(celery_app.conf.beat_schedule or {}),
    "sweep-expired-rows": {
        "task": "app.tasks.maintenance.sweep_expired_rows",
        "schedule": timedelta(minutes=15),
    },
    # A scan killed outright leaves its clone in the worker's temporary
    # directory, which is the container's own disk; this removes it.
    "sweep-stale-scan-directories": {
        "task": "app.tasks.maintenance.sweep_stale_scan_directories",
        "schedule": timedelta(minutes=30),
    },
}

# The e-mail outbox drains on a short beat so queued mail never waits longer
# than minutes even when an interactive kick was missed.
_celery_beat = dict(celery_app.conf.beat_schedule or {})
_celery_beat["deliver-notifications"] = {
    "task": "app.tasks.notifications.deliver_notifications",
    "schedule": timedelta(minutes=2),
}
celery_app.conf.beat_schedule = _celery_beat

# Each task's deadline, and its statement labels with OSPMAE_SQL_TRACE on.
mosp_worker.connect(celery_app, sql_trace=settings.sql_trace)
