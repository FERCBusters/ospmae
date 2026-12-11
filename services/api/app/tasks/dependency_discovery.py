from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from billiard.exceptions import SoftTimeLimitExceeded
from celery.utils.log import get_task_logger
from mosp.core import task_deadline
from mosp.core.datetime_utils import utc_now_naive
from mosp.core.task_deadline import TIME_LIMITS
from mosp.security.redaction import redact_str
from sqlalchemy import func, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.celery_app import celery_app, task_limits
from app.core.config import settings
from app.db.models import (
    DependencyPackage,
    DependencyVersion,
    DependencyVulnerability,
    ProjectVersion,
    ProjectVersionDependency,
)
from app.db.session import SessionLocal
from app.depscan.grype import scan_grype
from app.depscan.parsers import DiscoveredDependency, parse_lockfile
from app.depscan.scan import clone_repo, find_lockfiles, make_scanner_tmpdir
from app.depscan.syft import scan_syft
from app.security.repo_credentials import project_credential
from app.services.branch_tracking import is_branch_version

log = get_task_logger(__name__)


# Scanner and lockfile output is untrusted third-party content (any repo owner
# controls package names, versions and titles), so stored display fields get a
# conservative charset and length; the ID columns these derive from are
# normalized independently.
_NAME_BAD_CHARS = set("<>{}[]()\"';\\")
_VALUE_MAX_LENGTH = 255


def _clean_display_value(raw: Any, *, max_length: int = _VALUE_MAX_LENGTH) -> str:
    s = str(raw or "").strip()
    s = "".join(ch for ch in s if ord(ch) >= 32 and ord(ch) != 0x7F)
    if any(ch in _NAME_BAD_CHARS for ch in s):
        s = re.sub(r"[<>{}\[\]()\"';\\]", "", s)
    return s[:max_length]


def _plain(raw: Any, max_length: int) -> str:
    """Identifier text as stored: no control characters, cut to its column."""
    s = "".join(ch for ch in str(raw or "") if ord(ch) >= 32 and ord(ch) != 0x7F)
    return s.strip()[:max_length]


# Column widths the scanner- and lockfile-supplied identifiers are cut to.
_NAME_CHARS = 255
_ECOSYSTEM_CHARS = 32
_VERSION_CHARS = 200
_VULNERABILITY_ID_CHARS = 64
_SEVERITY_CHARS = 16
_SOURCE_FILE_CHARS = 500
_SOURCE_FILES_PER_DEPENDENCY = 50
# The most distinct dependencies one scan stores. Each is a few statements in
# one transaction, on tables every project shares.
MAX_DEPENDENCIES_PER_SCAN = 50_000


def _normalize(dep_name: str) -> str:
    return _plain(dep_name, _NAME_CHARS).lower()


def _upsert_dependency(db: Session, ecosystem: str, name: str) -> DependencyPackage:
    norm = _normalize(name)
    dep = (
        db.query(DependencyPackage)
        .filter(DependencyPackage.ecosystem == ecosystem)
        .filter(DependencyPackage.normalized_name == norm)
        .one_or_none()
    )
    if dep:
        # Only enrich an empty display name; a scan from one project must not
        # rename a package display shared with every other project.
        clean = _clean_display_value(name)
        if clean and not dep.name:
            dep.name = clean
        return dep
    dep = DependencyPackage(
        ecosystem=ecosystem,
        name=_clean_display_value(name) or norm,
        normalized_name=norm,
    )
    db.add(dep)
    db.flush()
    return dep


def _upsert_dependency_version(
    db: Session, dep: DependencyPackage, version: str
) -> DependencyVersion:
    ver = _plain(version, _VERSION_CHARS)
    dv = (
        db.query(DependencyVersion)
        .filter(DependencyVersion.dependency_id == dep.id)
        .filter(DependencyVersion.version == ver)
        .one_or_none()
    )
    if dv:
        return dv
    dv = DependencyVersion(dependency_id=dep.id, version=ver)
    db.add(dv)
    db.flush()
    return dv


def _apply_dependencies(
    db: Session,
    *,
    project_version_id: int,
    discovered: list[DiscoveredDependency],
) -> int:
    merged: dict[tuple[str, str, str], dict] = {}
    for d in discovered:
        eco = _plain(d.ecosystem, _ECOSYSTEM_CHARS).lower()
        name = _plain(d.name, _NAME_CHARS)
        ver = _plain(d.version, _VERSION_CHARS)
        if not (eco and name):
            continue
        key = (eco, _normalize(name), ver)
        slot = merged.get(key)
        if not slot:
            slot = {
                "ecosystem": eco,
                "name": name,
                "version": ver,
                "is_indirect": bool(d.is_indirect),
                "sources": set(),
            }
            merged[key] = slot
        # If any parser says "direct", treat as direct.
        if not d.is_indirect:
            slot["is_indirect"] = False
        src = _plain(d.source_file, _SOURCE_FILE_CHARS)
        if src and len(slot["sources"]) < _SOURCE_FILES_PER_DEPENDENCY:
            slot["sources"].add(src)

    if len(merged) > MAX_DEPENDENCIES_PER_SCAN:
        # Refused before anything is written: packages and versions are
        # shared rows, and what the last scan found stays in place.
        raise ValueError(
            f"The repository lists {len(merged):,} dependencies; one scan "
            f"stores at most {MAX_DEPENDENCIES_PER_SCAN:,}"
        )

    # Replace existing mappings (idempotent refresh).
    db.query(ProjectVersionDependency).filter(
        ProjectVersionDependency.project_version_id == project_version_id
    ).delete(synchronize_session=False)
    db.flush()

    count = 0
    for slot in merged.values():
        dep = _upsert_dependency(db, slot["ecosystem"], slot["name"])
        dv = _upsert_dependency_version(db, dep, slot["version"])
        link = ProjectVersionDependency(
            project_version_id=project_version_id,
            dependency_version_id=dv.id,
            source_files=sorted(slot["sources"]),
            is_indirect=bool(slot["is_indirect"]),
        )
        db.add(link)
        count += 1
    # The session does not flush on its own: the findings step that follows
    # reads these links back to know which dependency versions this project
    # version uses.
    db.flush()
    return count


def _dependency_version_ids_for_project_version(
    db: Session, *, project_version_id: int
) -> list[int]:
    rows = (
        db.query(ProjectVersionDependency.dependency_version_id)
        .filter(ProjectVersionDependency.project_version_id == project_version_id)
        .all()
    )
    return [int(r[0]) for r in rows if r[0] is not None]


def _apply_vulns(db: Session, *, findings: list, project_version_id: int) -> int:
    # Replace Grype findings for dependency versions currently linked to this
    # project version, then upsert the fresh scanner output. Vulnerabilities are
    # stored globally per dependency version, so this refresh also benefits other
    # projects that use the same package version.
    dep_version_ids = _dependency_version_ids_for_project_version(
        db, project_version_id=project_version_id
    )
    if dep_version_ids:
        db.query(DependencyVulnerability).filter(
            DependencyVulnerability.dependency_version_id.in_(dep_version_ids),
            DependencyVulnerability.scanner == "grype",
        ).delete(synchronize_session=False)
        db.flush()

    # Grype can emit duplicate matches for the same package/version/advisory when
    # several CPEs, PURLs, locations, or matchers point at the same underlying
    # finding. The database intentionally has one row per
    # dependency_version/scanner/vulnerability_id, so deduplicate within this scan
    # before pending INSERTs are flushed at commit time.
    seen: set[tuple[int, str, str]] = set()

    for f in findings:
        eco = _plain(getattr(f, "ecosystem", ""), _ECOSYSTEM_CHARS).lower()
        pkg = _clean_display_value(getattr(f, "package", ""))
        ver = _plain(getattr(f, "version", ""), 100)
        vuln_id = _plain(getattr(f, "vulnerability_id", ""), _VULNERABILITY_ID_CHARS)
        if not (eco and pkg and vuln_id):
            continue

        dep = _upsert_dependency(db, eco, pkg)
        dv = _upsert_dependency_version(db, dep, ver)
        dedupe_key = (int(dv.id), "grype", vuln_id)
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)

        severity = _clean_display_value(
            getattr(f, "severity", ""), max_length=_SEVERITY_CHARS
        )
        title = _clean_display_value(str(getattr(f, "title", "") or "")[:500])
        fixed = _plain(getattr(f, "fixed_version", ""), 100)
        references = [
            _clean_display_value(str(r or "")[:500])[:500]
            for r in (list(getattr(f, "references", []) or []))[:10]
        ]
        existing = (
            db.query(DependencyVulnerability)
            .filter(DependencyVulnerability.dependency_version_id == dv.id)
            .filter(DependencyVulnerability.scanner == "grype")
            .filter(DependencyVulnerability.vulnerability_id == vuln_id)
            .one_or_none()
        )
        if existing:
            existing.severity = severity
            existing.title = title
            existing.fixed_version = fixed
            existing.references = references
            existing.raw = {
                str(k)[:60]: str(v)[:2000]
                if isinstance(v, (str, int, float, bool))
                else None
                for k, v in list(dict(getattr(f, "raw", {}) or {}).items())[:50]
            }
        else:
            db.add(
                DependencyVulnerability(
                    dependency_version_id=dv.id,
                    scanner="grype",
                    vulnerability_id=vuln_id,
                    severity=severity,
                    title=title,
                    fixed_version=fixed,
                    references=references,
                    raw={
                        str(k)[:60]: str(v)[:2000]
                        if isinstance(v, (str, int, float, bool))
                        else None
                        for k, v in list(dict(getattr(f, "raw", {}) or {}).items())[:50]
                    },
                )
            )

    # Written before they are counted, for the same reason.
    db.flush()
    return _count_project_version_vulns(db, project_version_id=project_version_id)


def _count_project_version_vulns(db: Session, *, project_version_id: int) -> int:
    vuln_count = (
        db.query(func.count(DependencyVulnerability.id))
        .join(
            DependencyVersion,
            DependencyVersion.id == DependencyVulnerability.dependency_version_id,
        )
        .join(
            ProjectVersionDependency,
            ProjectVersionDependency.dependency_version_id == DependencyVersion.id,
        )
        .filter(ProjectVersionDependency.project_version_id == project_version_id)
        .scalar()
    )
    return int(vuln_count or 0)


_TEMP_PATH = re.compile(re.escape(tempfile.gettempdir()) + r"/[^\s'\"]*")


def _scan_error_text(exc: BaseException) -> str:
    """What is stored, and shown to the project's owners, about a failed scan.

    A refusal OSPMAE raised itself and a failed git command are kept, with
    credentials masked and the worker's own directories left out: they tell
    an owner what to correct. A stop at the time limit says so. Anything else
    (a database or scanner error) is named by its kind only; its detail, which
    can carry statements and their values, stays in the worker log.
    """
    if isinstance(exc, (SoftTimeLimitExceeded, subprocess.TimeoutExpired)):
        return "The scan ran past its time limit and was stopped"
    if isinstance(exc, (ValueError, RuntimeError)) and not isinstance(
        exc, SQLAlchemyError
    ):
        return _TEMP_PATH.sub("<scan directory>", redact_str(str(exc)))[:2000]
    return f"The scan failed ({type(exc).__name__})"


@celery_app.task(
    name="app.tasks.dependency_discovery.discover_project_version_dependencies",
    **task_limits(settings.scan_task_time_limit_seconds),
)
def discover_project_version_dependencies(project_version_id: int) -> dict:
    from mosp.services.features import enabled as is_enabled

    if not is_enabled("dependency_scans"):
        return {"skipped": True, "reason": "dependency_scans feature disabled"}
    if not bool(getattr(settings, "dependency_discovery_enabled", True)):
        return {"skipped": True, "reason": "disabled"}

    db = SessionLocal()
    repo_dir: Path | None = None
    scanner_tmp: Path | None = None
    commit: str | None = None

    try:
        pv = db.get(ProjectVersion, project_version_id)
        if not pv:
            return {"skipped": True, "reason": "not_found"}
        # A tracked branch scans the project's repository at exactly that
        # branch head; every other version resolves its ref from its label.
        branch: str | None = None
        if is_branch_version(pv.project, pv):
            branch = pv.project.tracked_branch
            url = str(pv.project.tracked_repo_url or "").strip()
        else:
            url = str(pv.link_to_source_code or "").strip()
        if not url:
            # Nothing to do.
            db.execute(
                update(ProjectVersion)
                .where(ProjectVersion.id == project_version_id)
                .values(
                    dependency_discovery_status="not_run",
                    dependency_discovery_error=None,
                    dependency_discovery_started_at=None,
                    dependency_discovery_finished_at=None,
                    dependency_last_commit=None,
                    dependency_count=0,
                )
            )
            db.commit()
            return {"skipped": True, "reason": "no_url"}

        # A scan runs only from the queued state: a scan handed to the workers
        # twice (by its caller and the beat dispatcher) runs once, and a
        # running scan is never started again.
        updated = db.execute(
            update(ProjectVersion)
            .where(ProjectVersion.id == project_version_id)
            .where(ProjectVersion.dependency_discovery_status == "queued")
            .values(
                dependency_discovery_status="running",
                dependency_discovery_started_at=utc_now_naive(),
                dependency_discovery_finished_at=None,
                dependency_discovery_error=None,
            )
        )
        if getattr(updated, "rowcount", 0) == 0:
            return {"skipped": True, "reason": "not_queued"}
        db.commit()

        repo_dir, commit = clone_repo(
            url,
            version_hint=str(getattr(pv, "version", "") or "").strip() or None,
            branch=branch,
            # A private repository's token, bound to the host it was saved for.
            credential=project_credential(pv.project),
        )
        max_bytes = int(
            getattr(settings, "dependency_discovery_max_file_bytes", 5_000_000)
            or 5_000_000
        )

        discovered: list[DiscoveredDependency] = []

        # Syft provides the complete package inventory/SBOM. Keep the existing
        # lockfile parsers as a supplemental fallback because they also flag some
        # direct dependencies that Syft reports only as package inventory.
        # The scanners' own temporary files live in a directory this scan
        # owns, so a scanner killed at its time limit leaves nothing behind.
        scanner_tmp = make_scanner_tmpdir()
        syft_items = scan_syft(repo_dir, tmpdir=scanner_tmp)
        if syft_items:
            discovered.extend(syft_items)

        for lockfile in find_lockfiles(repo_dir):
            # Rewrite absolute source_file -> relative for storage.
            items = parse_lockfile(lockfile, max_bytes=max_bytes)
            rel = str(lockfile.relative_to(repo_dir))
            discovered.extend(
                [
                    DiscoveredDependency(
                        ecosystem=x.ecosystem,
                        name=x.name,
                        version=x.version,
                        is_indirect=x.is_indirect,
                        source_file=rel,
                    )
                    for x in items
                ]
            )

        dep_count = _apply_dependencies(
            db, project_version_id=project_version_id, discovered=discovered
        )

        findings = scan_grype(repo_dir, tmpdir=scanner_tmp)
        if findings is not None:
            vuln_count = _apply_vulns(
                db, findings=findings, project_version_id=project_version_id
            )
        else:
            vuln_count = _count_project_version_vulns(
                db, project_version_id=project_version_id
            )

        db.execute(
            update(ProjectVersion)
            .where(ProjectVersion.id == project_version_id)
            .values(
                dependency_discovery_status="complete",
                dependency_discovery_finished_at=utc_now_naive(),
                dependency_last_commit=commit,
                dependency_count=dep_count,
                vulnerability_count=vuln_count,
            )
        )
        db.commit()

        return {
            "ok": True,
            "dependencies": dep_count,
            "vulnerabilities": vuln_count,
            "commit": commit,
        }
    except Exception as exc:
        log.exception("Dependency discovery failed")
        # Recorded even past the task's time limit (mosp.core.task_deadline):
        # a scan stopped there says so, and is not left running.
        try:
            with task_deadline.grace():
                db.rollback()
                db.execute(
                    update(ProjectVersion)
                    .where(ProjectVersion.id == project_version_id)
                    .values(
                        dependency_discovery_status="error",
                        dependency_discovery_finished_at=utc_now_naive(),
                        dependency_discovery_error=_scan_error_text(exc),
                    )
                )
                db.commit()
        except TIME_LIMITS:
            raise
        except Exception:
            db.rollback()
        return {"ok": False, "error": _scan_error_text(exc)}
    finally:
        if repo_dir:
            shutil.rmtree(repo_dir, ignore_errors=True)
        if scanner_tmp:
            shutil.rmtree(scanner_tmp, ignore_errors=True)
        db.close()
