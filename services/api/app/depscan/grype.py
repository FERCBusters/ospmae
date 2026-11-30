from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from celery.utils.log import get_task_logger
from mosp.core.task_deadline import TIME_LIMITS
from mosp.security.json_shape import decode_json

from app.core.config import settings
from app.depscan.ecosystems import ecosystem, purl_type
from app.depscan.scan import SCANNER_CWD, scanner_env

log = get_task_logger(__name__)


@dataclass(frozen=True)
class VulnFinding:
    ecosystem: str
    package: str
    version: str
    vulnerability_id: str
    severity: str | None
    title: str | None
    fixed_version: str | None
    references: list[str]
    raw: dict[str, Any]


def _grype_cmd() -> str:
    return str(getattr(settings, "grype_cmd", "grype") or "grype")


def grype_available() -> bool:
    return shutil.which(_grype_cmd()) is not None


def _scan_timeout_seconds() -> int:
    value = int(getattr(settings, "grype_timeout_seconds", 300) or 300)
    return max(30, value)


def _fixed_version(value: Any) -> str | None:
    if not isinstance(value, dict):
        return None
    versions = value.get("versions")
    if isinstance(versions, list):
        fixed = ", ".join(str(v).strip() for v in versions if str(v or "").strip())
        if fixed:
            return fixed
    return None


def _references(vulnerability: dict[str, Any]) -> list[str]:
    refs: list[str] = []
    for key in ("urls", "references"):
        raw = vulnerability.get(key)
        if isinstance(raw, list):
            for item in raw:
                if isinstance(item, str):
                    val = item.strip()
                elif isinstance(item, dict):
                    val = str(item.get("url") or item.get("href") or "").strip()
                else:
                    val = ""
                if val and val not in refs:
                    refs.append(val)
    data_source = str(vulnerability.get("dataSource") or "").strip()
    if data_source and data_source not in refs:
        refs.append(data_source)
    return refs


def scan_grype(
    repo_root: Path, *, tmpdir: Path | None = None
) -> list[VulnFinding] | None:
    """Run Grype against a cloned repository and return normalized findings.

    Syft populates OSPMAE's dependency inventory. Grype refreshes vulnerability
    metadata for matching package versions. If Grype is disabled or unavailable,
    dependency discovery remains a best-effort operation and this returns no
    findings. With ``tmpdir`` Grype keeps its temporary files (the archives it
    unpacks, a vulnerability database download) there.
    """

    if not bool(getattr(settings, "grype_enabled", False)):
        return None
    if not grype_available():
        log.warning("Grype scanning is enabled but %s is not available", _grype_cmd())
        return None

    cmd = [
        _grype_cmd(),
        f"dir:{repo_root}",
        "--quiet",
        "--output",
        "json",
    ]
    proc = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
        timeout=_scan_timeout_seconds(),
        env=scanner_env(tmpdir),
        cwd=SCANNER_CWD,
    )
    if proc.returncode != 0:
        log.warning(
            "Grype scan failed with return code %s: %s",
            proc.returncode,
            (proc.stderr or proc.stdout or "").strip()[:2000],
        )
        return None

    try:
        data = decode_json(proc.stdout or "{}")
    except TIME_LIMITS:
        raise
    except Exception:
        log.warning("Grype returned non-JSON output")
        return None

    matches = data.get("matches") if isinstance(data, dict) else None
    if not isinstance(matches, list):
        return []

    out: list[VulnFinding] = []
    for match in matches:
        if not isinstance(match, dict):
            continue
        artifact = match.get("artifact")
        vulnerability = match.get("vulnerability")
        if not isinstance(artifact, dict) or not isinstance(vulnerability, dict):
            continue

        eco = ecosystem(
            artifact.get("type"), purl_type(str(artifact.get("purl") or ""))
        )
        if not eco:
            continue

        pkg = str(artifact.get("name") or "").strip()
        ver = str(artifact.get("version") or "").strip()
        vid = str(vulnerability.get("id") or "").strip()
        if not (pkg and vid):
            continue

        title = str(
            vulnerability.get("description")
            or vulnerability.get("namespace")
            or vulnerability.get("id")
            or ""
        ).strip()

        out.append(
            VulnFinding(
                ecosystem=eco,
                package=pkg,
                version=ver,
                vulnerability_id=vid,
                severity=str(vulnerability.get("severity") or "") or None,
                title=title or None,
                fixed_version=_fixed_version(vulnerability.get("fix")),
                references=_references(vulnerability),
                raw=match,
            )
        )
    return out
