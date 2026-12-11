from __future__ import annotations

import re
import time
import uuid
import xml.etree.ElementTree as ET
import zlib
from datetime import datetime
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx2 as httpx
from celery.utils.log import get_task_logger
from mosp.core.datetime_utils import (
    parse_iso_datetime_or_none,
    to_utc_naive,
    utc_now_naive,
)
from mosp.core.task_deadline import TIME_LIMITS
from mosp.security.xml import parse_untrusted_xml
from sqlalchemy import func, true
from sqlalchemy.exc import IntegrityError

from app.celery_app import celery_app, task_limits
from app.core.config import settings
from app.db.models import (
    Project,
    ProjectOwnerGroup,
    ProjectVersion,
    ProjectVersionFrameworkNode,
    User,
    user_groups,
)
from app.db.session import SessionLocal
from app.depscan.scan import repository_url_for_release_link
from app.security.outbound import public_client
from app.security.regex_shape import (
    MAX_IGNORE_PATTERNS,
    SEARCH_SECONDS,
    compile_supplied_pattern,
    search_within,
)
from app.security.url_safety import validate_public_https_url
from app.services.entity_changelog import (
    project_version_changelog_state,
    record_entity_changelog,
)
from app.services.mailer import send_project_version_draft_email
from app.services.notification_recipients import notification_emails_for_users
from app.services.project_notifications import (
    notify_subscribers_published,
    public_project_url,
)
from app.services.scan_queue import (
    launch_dependency_scan,
    mark_scan_queued,
    queue_latest_version_scan,
)
from app.services.versioning import (
    is_semantically_lower,
    is_semantically_newer,
    parse_semanticish_version,
    set_latest_version,
)

log = get_task_logger(__name__)

# Ignore patterns search at most this much of each feed entry's text.
_MATCH_WINDOW_CHARS = 1024

# One feed, redirects included, is given this long in all, so a host that
# answers a few bytes at a time cannot hold a worker; each read waits at most
# _READ_SECONDS.
FEED_FETCH_SECONDS = 60

# The most releases one first import of a feed creates.
DISCOVERY_MAX_ENTRIES = 50
_READ_SECONDS = 20


def _safe_fetch_feed(
    client: httpx.Client, url: str, headers: dict[str, str]
) -> tuple[httpx.Response, bytes | None, str]:
    """Fetch a release feed safely.

    - Fetches public HTTPS addresses only; the client (public_client) connects
      to the addresses each URL was validated against.
    - Disables automatic redirects; follows a small chain, validating each hop.
    - Streams the response and enforces a maximum size and a total time.

    Returns (response, content_bytes_or_None, final_url).
    """
    max_bytes = int(getattr(settings, "release_feed_max_bytes", 2_000_000) or 2_000_000)
    max_redirects = int(getattr(settings, "release_feed_max_redirects", 3) or 3)
    deadline = time.monotonic() + FEED_FETCH_SECONDS

    current = validate_public_https_url(url)

    for _hop in range(max_redirects + 1):
        if time.monotonic() > deadline:
            raise ValueError("Release feed took too long")
        with client.stream(
            "GET", current, headers=headers, follow_redirects=False
        ) as resp:
            if resp.status_code in {301, 302, 303, 307, 308}:
                loc = (resp.headers.get("location") or "").strip()
                if not loc:
                    return resp, None, current
                current = validate_public_https_url(urljoin(current, loc))
                continue

            if resp.status_code in {304}:
                return resp, None, current

            if resp.status_code != 200:
                return resp, None, current

            # The size limit is on the decoded feed, and is applied while
            # decoding: a small compressed answer cannot expand past it.
            inflate = _feed_inflater(resp.headers.get("content-encoding"))
            buf = bytearray()
            for chunk in resp.iter_raw():
                if time.monotonic() > deadline:
                    raise ValueError("Release feed took too long")
                if not chunk:
                    continue
                if inflate is None:
                    buf.extend(chunk)
                else:
                    data = chunk
                    while data:
                        buf.extend(inflate.decompress(data, max_bytes + 1 - len(buf)))
                        if len(buf) > max_bytes:
                            break
                        data = inflate.unconsumed_tail
                if len(buf) > max_bytes:
                    raise ValueError("Release feed response too large")
            return resp, bytes(buf), current

    raise ValueError("Too many redirects while fetching release feed")


def _feed_inflater(content_encoding: str | None):
    """A bounded decoder for the encodings a feed fetch asks for, or None for
    an answer sent as it is. Any other encoding is refused."""
    encoding = (content_encoding or "").strip().lower()
    if encoding in ("", "identity"):
        return None
    if encoding in ("gzip", "x-gzip", "deflate"):
        # 47: read a gzip or a zlib header, whichever the answer carries.
        return zlib.decompressobj(47)
    raise ValueError("Release feed uses an unsupported content encoding")


# Validators replayed as request headers on the next poll.
_VALIDATOR_CHARS = 255


def _feed_validator(value: str | None) -> str | None:
    """An ETag or Last-Modified value fit to store and send back: printable
    ASCII within the column, or nothing."""
    text = (value or "").strip()
    if not text or len(text) > _VALIDATOR_CHARS:
        return None
    if not all(32 <= ord(ch) < 127 for ch in text):
        return None
    return text


def _localname(tag: str) -> str:
    return tag.split("}")[-1] if "}" in tag else tag


def _text_first(el: ET.Element | None, names: list[str]) -> str | None:
    if el is None:
        return None
    for child in list(el):
        if _localname(child.tag) in names:
            txt = (child.text or "").strip()
            if txt:
                return txt
    return None


def _find_children(el: ET.Element, name: str) -> list[ET.Element]:
    return [c for c in list(el) if _localname(c.tag) == name]


def _parse_datetime(value: str | None) -> datetime | None:
    """A feed entry's date, Atom's ISO 8601 or RSS's RFC 822, as naive UTC."""
    text = (value or "").strip()
    if not text:
        return None
    parsed = parse_iso_datetime_or_none(text)
    if parsed is not None:
        return parsed
    try:
        return to_utc_naive(parsedate_to_datetime(text))
    except (TypeError, ValueError):
        return None


def _parse_feed_entries(xml_data: bytes) -> list[dict[str, Any]]:
    """Parse a minimal subset of RSS/Atom feeds.

    Input is raw XML bytes (size-limited by the fetcher).

    Returns list of entries, each with keys: id, title, link, published_dt.
    """

    # Feeds have no use for a document type declaration or a processing
    # instruction, so any is refused, in whatever encoding (mosp.security.xml).
    root = parse_untrusted_xml(
        xml_data,
        strict=True,
        max_bytes=max(int(settings.release_feed_max_bytes), 1),
    )
    root_name = _localname(root.tag).lower()

    entries: list[dict[str, Any]] = []

    if root_name == "feed":
        # Atom
        for entry in _find_children(root, "entry"):
            entry_id = _text_first(entry, ["id"]) or ""
            title = _text_first(entry, ["title"]) or ""
            published_raw = _text_first(entry, ["published", "updated"]) or ""
            published_dt = _parse_datetime(published_raw)

            link = ""
            for link_el in _find_children(entry, "link"):
                href = (link_el.attrib.get("href") or "").strip()
                rel = (link_el.attrib.get("rel") or "").strip().lower()
                if href and (not rel or rel == "alternate"):
                    link = href
                    break
            if not link:
                # Fallback to text content
                link = _text_first(entry, ["link"]) or ""

            key = (entry_id or link or title).strip()
            if not key:
                continue
            entries.append(
                {
                    "id": key,
                    "title": title.strip() or key,
                    "link": link.strip() or None,
                    "published_dt": published_dt,
                }
            )
    else:
        # RSS: <rss><channel><item>...
        channel = None
        for child in list(root):
            if _localname(child.tag) == "channel":
                channel = child
                break
        if channel is not None:
            for item in _find_children(channel, "item"):
                guid = _text_first(item, ["guid"]) or ""
                title = _text_first(item, ["title"]) or ""
                link = _text_first(item, ["link"]) or ""
                pub_raw = _text_first(item, ["pubDate", "date"]) or ""
                published_dt = _parse_datetime(pub_raw)
                key = (guid or link or title).strip()
                if not key:
                    continue
                entries.append(
                    {
                        "id": key,
                        "title": title.strip() or key,
                        "link": link.strip() or None,
                        "published_dt": published_dt,
                    }
                )

    # Sort oldest -> newest so we can process in order.
    def sort_key(e: dict[str, Any]):
        dt = e.get("published_dt")
        if isinstance(dt, datetime):
            return dt
        return datetime.min

    entries.sort(key=sort_key)
    return entries


def _guess_version_from_entry(title: str, link: str | None) -> str | None:
    t = (title or "").strip()
    if not t:
        return None

    # GitHub releases Atom entries often look like: "Release v1.2.3 · owner/repo"
    lowered = t.lower()
    if lowered.startswith("release "):
        rest = t[len("release ") :].strip()
        # strip "· owner/repo" suffix
        if "·" in rest:
            rest = rest.split("·", 1)[0].strip()
        if rest:
            return rest

    # Try deriving from link like .../releases/tag/v1.2.3
    if link:
        try:
            p = urlparse(link)
            parts = [x for x in p.path.split("/") if x]
            for i in range(len(parts) - 1):
                if parts[i] == "tag" and i + 1 < len(parts):
                    return parts[i + 1]
        except TIME_LIMITS:
            raise
        except Exception:
            pass

    return t


def _normalised_release_ignore_patterns(project: Project) -> list[dict[str, Any]]:
    raw_patterns = getattr(project, "release_rss_ignore_patterns", None) or []
    if not isinstance(raw_patterns, list):
        return []

    patterns: list[dict[str, Any]] = []
    # Rules saved before the limit existed are read up to it.
    for raw in raw_patterns[:MAX_IGNORE_PATTERNS]:
        if isinstance(raw, str):
            text = raw.strip()
            if not text:
                continue
            if text.lower().startswith("regex:"):
                patterns.append({"match_type": "regex", "pattern": text[6:].strip()})
            elif text.lower().startswith("contains:"):
                patterns.append({"match_type": "contains", "pattern": text[9:].strip()})
            else:
                patterns.append({"match_type": "contains", "pattern": text})
            continue

        if not isinstance(raw, dict):
            continue
        pattern = str(raw.get("pattern") or "").strip()
        if not pattern:
            continue
        match_type = (
            str(raw.get("match_type") or raw.get("type") or "contains").strip().lower()
        )
        if match_type in {"simple", "string", "substring"}:
            match_type = "contains"
        if match_type in {"regexp", "regular_expression"}:
            match_type = "regex"
        if match_type not in {"contains", "regex"}:
            continue
        patterns.append(
            {
                "match_type": match_type,
                "pattern": pattern,
                "case_sensitive": bool(raw.get("case_sensitive", False)),
            }
        )
    return patterns


# Matching time one project's rules may use in one poll or first import,
# beyond which its remaining entries are taken without consulting them.
MATCH_BUDGET_SECONDS = 5.0


class MatchBudget:
    """What one project's ignore rules have cost in this run.

    A rule that reaches its deadline is not tried again in the run, and when
    the deadlines add up to the budget no further rule is: the per-search
    limit is then not multiplied by the number of rules and entries.
    """

    def __init__(self, seconds: float = MATCH_BUDGET_SECONDS) -> None:
        self.left = float(seconds)
        self.dropped: set[tuple[str, int]] = set()

    @property
    def spent(self) -> bool:
        return self.left <= 0

    def stopped(self, pattern: str, flags: int, seconds: float) -> None:
        self.dropped.add((pattern, flags))
        self.left -= seconds


def _release_feed_entry_is_ignored(
    project: Project,
    entry: dict[str, Any],
    version_name: str,
    budget: MatchBudget | None = None,
) -> bool:
    budget = budget if budget is not None else MatchBudget()
    patterns = _normalised_release_ignore_patterns(project)
    if not patterns:
        return False

    candidates = [
        version_name,
        str(entry.get("title") or ""),
        str(entry.get("link") or ""),
        str(entry.get("id") or ""),
    ]
    # Feed text is upstream-controlled; patterns read a bounded window of it.
    candidates = [c[:_MATCH_WINDOW_CHARS] for c in candidates if c]

    for rule in patterns:
        pattern = str(rule.get("pattern") or "").strip()
        if not pattern:
            continue
        match_type = str(rule.get("match_type") or "contains").strip().lower()
        case_sensitive = bool(rule.get("case_sensitive", False))

        if match_type == "regex":
            flags = 0 if case_sensitive else re.IGNORECASE
            if budget.spent or (pattern, flags) in budget.dropped:
                continue
            try:
                # Patterns saved before the shape checks existed are checked
                # again here; one that fails is skipped, never run.
                compiled = compile_supplied_pattern(pattern, flags)
            except (re.error, ValueError):
                log.warning(
                    "Skipping invalid release-feed ignore regex for project_id=%s",
                    project.id,
                )
                continue
            for candidate in candidates:
                found = search_within(compiled, candidate)
                if found is None:
                    # The shape check passed the pattern, yet it ran past its
                    # allowance on this text: the rule is skipped, so one
                    # project's rule cannot hold the worker.
                    budget.stopped(pattern, flags, SEARCH_SECONDS)
                    log.warning(
                        "Release-feed ignore regex stopped at its time limit "
                        "for project_id=%s%s",
                        project.id,
                        "; its rules are set aside for the rest of this run"
                        if budget.spent
                        else "",
                    )
                    break
                if found:
                    return True
            continue

        needle = pattern if case_sensitive else pattern.lower()
        for candidate in candidates:
            haystack = candidate if case_sensitive else candidate.lower()
            if needle in haystack:
                return True

    return False


def _source_code_url_for_entry(
    project: Project, link: str | None, inheritance_source: ProjectVersion | None
) -> str | None:
    """Where a feed entry's source lives.

    The entry's own release link names the repository; failing that the
    feed's address does; failing that the version the entry inherits from.
    An inherited link is the last resort so an older tag's address is never
    preferred over the release's own.
    """

    from_entry = repository_url_for_release_link(link)
    from_feed = repository_url_for_release_link(project.release_rss_feed_url)
    inherited = (
        (inheritance_source.link_to_source_code or "").strip() or None
        if inheritance_source is not None
        else None
    )
    if getattr(project, "repo_private", False):
        # A private project lives in the one repository its access token is
        # for. What a feed entry links to is the feed's to choose, so it
        # never names the repository: every release is in the project's own.
        return getattr(project, "repo_token_repository", None) or None
    return from_entry or from_feed or inherited


def _owner_emails(db, project: Project) -> list[str]:
    """Return canonical primary notification addresses for project owners."""

    users: dict[uuid.UUID, User] = {}

    if project.created_by_user_id:
        owner = (
            db.query(User)
            .filter(User.id == project.created_by_user_id)
            .filter(User.is_active.is_(True))
            .one_or_none()
        )
        if owner:
            users[owner.id] = owner

    owner_group_ids = {
        gid
        for (gid,) in db.query(ProjectOwnerGroup.group_id)
        .filter(ProjectOwnerGroup.project_id == project.id)
        .all()
        if gid is not None
    }

    if owner_group_ids:
        group_users = (
            db.query(User)
            .join(user_groups, user_groups.c.user_id == User.id)
            .filter(user_groups.c.group_id.in_(sorted(owner_group_ids)))
            .filter(User.is_active.is_(True))
            .all()
        )
        users.update({user.id: user for user in group_users})

    return notification_emails_for_users(db, users=list(users.values()))


def _latest_published_version(db, project_id: int) -> ProjectVersion | None:
    return (
        db.query(ProjectVersion)
        .filter(ProjectVersion.project_id == project_id)
        .filter(ProjectVersion.is_draft.is_(False))
        .order_by(
            ProjectVersion.is_latest.desc(),
            ProjectVersion.release_date.desc().nullslast(),
            ProjectVersion.updated_at.desc(),
            ProjectVersion.created_at.desc(),
        )
        .first()
    )


def _is_semantically_lower_than_current_latest(
    db, project_id: int, candidate_version: str
) -> bool:
    latest = _latest_published_version(db, project_id)
    if not latest:
        return False

    lower = is_semantically_lower(candidate_version, getattr(latest, "version", None))
    return lower is True


def _newest_release_to_promote(
    created: list[ProjectVersion], current_latest: ProjectVersion | None
) -> ProjectVersion | None:
    """The release an automatically publishing project makes its Latest.

    The greatest semantic version among those just published, or the feed's
    newest entry when none of them parses. It takes the marker from the
    current Latest only when it is semantically newer, the rule a maintainer's
    own publication follows: a label that cannot be compared stays published
    and leaves the marker where it is.
    """

    parseable = [
        (key, version)
        for version in created
        if (key := parse_semanticish_version(version.version)) is not None
    ]
    candidate = (
        max(parseable, key=lambda pair: pair[0])[1] if parseable else created[-1]
    )
    if current_latest is None:
        return candidate
    if is_semantically_newer(candidate.version, current_latest.version) is True:
        return candidate
    return None


# The longest version label the catalogue stores, as the API's own limit.
_VERSION_LABEL_CHARS = 64


def _usable_version_label(version_name: str) -> bool:
    """Whether a label taken from a feed can name a version: within the stored
    length and free of control characters. An entry whose label is not is
    passed over, as an entry with no title is."""
    return len(version_name) <= _VERSION_LABEL_CHARS and version_name.isprintable()


def _mark_feed_checked(db, project_id: int) -> None:
    """Record that a project's feed was looked at, on its own, after a poll
    of it failed: the next poll starts with the projects waiting longest."""
    try:
        db.query(Project).filter(Project.id == project_id).update(
            {Project.release_rss_last_checked_at: utc_now_naive()},
            synchronize_session=False,
        )
        db.commit()
    except TIME_LIMITS:
        raise
    except Exception:
        db.rollback()
        log.exception("Could not record the feed check for project_id=%s", project_id)


def _best_version_for_capability_inheritance(
    db, project_id: int, *, published_only: bool = False
) -> ProjectVersion | None:
    """Pick a sensible version to inherit capability mappings from.

    We prefer inheriting from a version that already has capability selections.
    In practice, the best default is usually the most-recently updated published
    version.

    Preference order:
      1) Non-draft versions that have capability mappings.
      2) Any non-draft version.
      3) Draft versions that have capability mappings.
      4) Any version.

    Within each bucket, prefer is_latest, then most recently updated.

    A version that will be published takes nothing from a draft
    (``published_only``): a draft's mappings and source link are its owners'
    alone until they publish it.
    """

    q = (
        db.query(
            ProjectVersion,
            func.count(ProjectVersionFrameworkNode.id).label("cap_count"),
        )
        .outerjoin(
            ProjectVersionFrameworkNode,
            ProjectVersionFrameworkNode.project_version_id == ProjectVersion.id,
        )
        .filter(ProjectVersion.project_id == project_id)
        .filter(ProjectVersion.is_draft.is_(False) if published_only else true())
        .group_by(ProjectVersion.id)
        .order_by(
            ProjectVersion.is_draft.asc(),
            func.count(ProjectVersionFrameworkNode.id).desc(),
            ProjectVersion.is_latest.desc(),
            ProjectVersion.updated_at.desc(),
            ProjectVersion.created_at.desc(),
        )
    )

    row = q.first()
    return row[0] if row else None


@celery_app.task(
    name="app.tasks.release_feed.poll_release_feeds",
    **task_limits(settings.feed_task_time_limit_seconds),
)
def poll_release_feeds(limit_projects: int = 50) -> dict[str, Any]:
    """Poll configured release feeds and add the new releases they announce.

    A new release is staged as a draft for a maintainer to publish. A project
    that publishes automatically (release_auto_publish) has it published at
    once: the newest becomes Latest when it is newer than the current one,
    gets its dependency scan, and subscribers hear of it.
    """

    if not bool(getattr(settings, "release_feed_poll_enabled", True)):
        return {"enabled": False, "checked": 0, "created": 0, "ignored": 0}

    from mosp.services.features import enabled as is_enabled

    if not is_enabled("release_feed"):
        return {"enabled": False, "checked": 0, "created": 0, "ignored": 0}

    db = SessionLocal()
    checked = 0
    created = 0
    ignored = 0

    try:
        # A project tracking a branch has no releases to follow.
        projects = (
            db.query(Project)
            .filter(Project.release_rss_feed_url.isnot(None))
            .filter(Project.track_branch.is_(False))
            # Longest unchecked first: every project is reached in turn,
            # whichever ones were edited or polled most recently.
            .order_by(
                Project.release_rss_last_checked_at.asc().nulls_first(),
                Project.id.asc(),
            )
            .limit(int(limit_projects or 50))
            .all()
        )

        with public_client(timeout=_READ_SECONDS) as client:
            for project in projects:
                # One project's feed never stops the poll for the others:
                # whatever its content raises is logged and left behind.
                # Read now: after a rollback the row is loaded again, and a
                # project deleted meanwhile would raise from the handler.
                project_id = int(project.id)
                try:
                    url = str(project.release_rss_feed_url or "").strip()
                    if not url:
                        # A blank address still takes its turn, or it would
                        # head every cycle's list.
                        _mark_feed_checked(db, project_id)
                        continue

                    checked += 1
                    headers = {}
                    if project.release_rss_last_etag:
                        headers["If-None-Match"] = str(project.release_rss_last_etag)
                    if project.release_rss_last_modified:
                        headers["If-Modified-Since"] = str(
                            project.release_rss_last_modified
                        )

                    try:
                        resp, content, final_url = _safe_fetch_feed(
                            client, url, headers
                        )
                    except TIME_LIMITS:
                        raise
                    except Exception:
                        log.exception("Release feed fetch failed")
                        project.release_rss_last_checked_at = utc_now_naive()
                        db.add(project)
                        db.commit()
                        continue

                    project.release_rss_last_checked_at = utc_now_naive()
                    if resp.status_code == 304:
                        db.add(project)
                        db.commit()
                        continue

                    if resp.status_code != 200:
                        log.warning(
                            "Release feed HTTP %s for project_id=%s",
                            resp.status_code,
                            project.id,
                        )
                        db.add(project)
                        db.commit()
                        continue

                    etag = _feed_validator(resp.headers.get("etag"))
                    last_mod = _feed_validator(resp.headers.get("last-modified"))
                    if etag:
                        project.release_rss_last_etag = etag
                    if last_mod:
                        project.release_rss_last_modified = last_mod

                    if not content or not content.strip():
                        db.add(project)
                        db.commit()
                        continue

                    try:
                        entries = _parse_feed_entries(content)
                    except TIME_LIMITS:
                        raise
                    except Exception:
                        log.exception(
                            "Failed to parse release feed for project_id=%s", project.id
                        )
                        db.add(project)
                        db.commit()
                        continue

                    if not entries:
                        db.add(project)
                        db.commit()
                        continue

                    last_seen_id = (
                        str(project.release_rss_last_entry_id or "").strip() or None
                    )
                    newest_id = str(entries[-1].get("id") or "").strip() or None

                    # Determine which entries are new.
                    new_entries: list[dict[str, Any]] = []
                    if last_seen_id:
                        idx = next(
                            (
                                i
                                for i, e in enumerate(entries)
                                if str(e.get("id") or "").strip() == last_seen_id
                            ),
                            None,
                        )
                        if idx is None:
                            # Feed rotated/truncated; only consider newest.
                            new_entries = [entries[-1]]
                        else:
                            new_entries = entries[idx + 1 :]
                    else:
                        # First run: only consider newest entry, and only if it isn't already present.
                        new_entries = [entries[-1]]

                    # One feed poll must not stampede the catalogue: a hostile or
                    # noisy feed cannot fan out thousands of versions and mails in
                    # one cycle.
                    new_entries = new_entries[-10:]

                    # Record newest entry id so we don't keep reprocessing.
                    if newest_id:
                        project.release_rss_last_entry_id = newest_id

                    # New entries become drafts, or published versions for a
                    # project that publishes automatically.
                    auto_publish = project.release_auto_publish
                    latest_before = (
                        _latest_published_version(db, project.id)
                        if auto_publish
                        else None
                    )
                    created_versions: list[ProjectVersion] = []

                    # Find a sensible inheritance source for capability mappings (and optionally
                    # link_to_source_code). Prefer the most-recently updated published version
                    # that already has capability selections.
                    inheritance_source = _best_version_for_capability_inheritance(
                        db, project.id, published_only=auto_publish
                    )

                    budget = MatchBudget()
                    for entry in new_entries:
                        title = str(entry.get("title") or "").strip()
                        link = entry.get("link")
                        version_name = _guess_version_from_entry(title, link)
                        if not version_name or not _usable_version_label(version_name):
                            continue

                        if _release_feed_entry_is_ignored(
                            project, entry, version_name, budget
                        ):
                            ignored += 1
                            log.info(
                                "Ignoring release-feed entry for project_id=%s version=%s due to configured ignore pattern",
                                project.id,
                                version_name,
                            )
                            continue

                        exists = (
                            db.query(ProjectVersion.id)
                            .filter(ProjectVersion.project_id == project.id)
                            .filter(ProjectVersion.version == version_name)
                            .one_or_none()
                        )
                        if exists:
                            continue

                        if _is_semantically_lower_than_current_latest(
                            db, project.id, version_name
                        ):
                            log.info(
                                "Skipping release-feed draft for project_id=%s version=%s because it is lower than the current latest published version",
                                project.id,
                                version_name,
                            )
                            continue

                        release_dt = entry.get("published_dt")

                        link_to_source = _source_code_url_for_entry(
                            project, link, inheritance_source
                        )

                        notes = None
                        if link:
                            notes = f"Auto-imported from release feed: {link}"

                        pv = ProjectVersion(
                            project_id=project.id,
                            version=version_name,
                            release_date=release_dt,
                            status=None,
                            link_to_source_code=link_to_source,
                            notes=notes,
                            is_latest=False,
                            is_draft=not auto_publish,
                        )

                        db.add(pv)
                        db.flush()

                        # Inherit capability mappings from the previous version so maintainers
                        # don't need to re-select the same capabilities on every draft.
                        #
                        # NOTE: we intentionally copy *exactly* the node links; maintainers can
                        # still edit them on the draft before publishing.
                        if inheritance_source:
                            inherited_capability_ids = (
                                db.query(ProjectVersionFrameworkNode.framework_node_id)
                                .filter(
                                    ProjectVersionFrameworkNode.project_version_id
                                    == inheritance_source.id
                                )
                                .all()
                            )
                            for (framework_node_id,) in inherited_capability_ids:
                                db.add(
                                    ProjectVersionFrameworkNode(
                                        project_version_id=pv.id,
                                        framework_node_id=framework_node_id,
                                    )
                                )

                        db.flush()
                        db.refresh(pv)
                        record_entity_changelog(
                            db,
                            entity_type="project_version",
                            entity_id=pv.id,
                            action="created",
                            before=None,
                            after=project_version_changelog_state(db, pv),
                            user=None,
                            request_method="TASK",
                            request_path="release_feed.poll_release_feeds",
                        )

                        # Once we've created at least one draft, use the newest draft as the
                        # inheritance source for subsequent new entries in the same run. This
                        # keeps capability selection consistent when multiple new releases are
                        # created from one poll.
                        inheritance_source = pv

                        created_versions.append(pv)
                        created += 1

                    scan_id = None
                    if auto_publish and created_versions:
                        promoted = _newest_release_to_promote(
                            created_versions, latest_before
                        )
                        if promoted is not None:
                            set_latest_version(db, project.id, promoted.id)
                            db.flush()
                        scan_id = queue_latest_version_scan(db, project.id)

                    try:
                        db.add(project)
                        db.commit()
                    except IntegrityError:
                        db.rollback()
                        log.exception(
                            "Integrity error while creating release feed versions"
                        )
                        _mark_feed_checked(db, project_id)
                        continue

                    if scan_id is not None:
                        launch_dependency_scan(scan_id)

                    if auto_publish:
                        # Published releases go to subscribers, the way a
                        # maintainer's publication does; there is no draft for
                        # the owners to review.
                        for pv in created_versions:
                            try:
                                notify_subscribers_published(
                                    db, project=project, version=pv
                                )
                            except TIME_LIMITS:
                                raise
                            except Exception:
                                db.rollback()
                                log.exception(
                                    "Release notification failed for project_id=%s version=%s",
                                    project.id,
                                    pv.version,
                                )
                    elif created_versions:
                        # NOTE: email sending is intentionally best-effort, but we log when
                        # it is skipped or fails so operators can diagnose issues.
                        if not (
                            str(getattr(settings, "smtp_host", "") or "").strip()
                            and str(
                                getattr(settings, "smtp_from_email", "") or ""
                            ).strip()
                        ):
                            log.info(
                                "SMTP not configured; skipping draft release notifications for project_id=%s",
                                project.id,
                            )
                        else:
                            recipients = _owner_emails(db, project)
                            if not recipients:
                                log.info(
                                    "No owner emails found; skipping draft release notifications for project_id=%s",
                                    project.id,
                                )
                            else:
                                url_for_email = public_project_url(project.id)
                                for pv in created_versions:
                                    for email in recipients:
                                        try:
                                            send_project_version_draft_email(
                                                db=db,
                                                to_email=email,
                                                project_name=project.display_name,
                                                version=pv.version,
                                                project_url=url_for_email,
                                                source="release feed",
                                            )
                                            db.commit()
                                            log.info(
                                                "Draft release notification queued to %s for project_id=%s version=%s",
                                                email,
                                                project.id,
                                                pv.version,
                                            )
                                        except TIME_LIMITS:
                                            raise
                                        except Exception:
                                            log.exception(
                                                "Draft release notification failed to %s for project_id=%s version=%s",
                                                email,
                                                project.id,
                                                pv.version,
                                            )
                except TIME_LIMITS:
                    raise
                except Exception:
                    db.rollback()
                    log.exception(
                        "Release feed poll failed for project_id=%s", project_id
                    )
                    _mark_feed_checked(db, project_id)

        try:
            from app.tasks.notifications import kick_delivery

            kick_delivery()
        except TIME_LIMITS:
            raise
        except Exception:
            log.exception("Failed to kick notification delivery after feed poll")

        return {
            "enabled": True,
            "checked": checked,
            "created": created,
            "ignored": ignored,
        }
    finally:
        db.close()


@celery_app.task(
    name="app.tasks.release_feed.discover_project_release_feed",
    **task_limits(settings.feed_task_time_limit_seconds),
)
def discover_project_release_feed(project_id: int) -> dict[str, Any]:
    """Initial release discovery for a fresh or newly feed-enabled project.

    A poll in steady state only examines the newest entry and stages it as a
    draft for maintainer review. On first discovery the maintainer has told
    the catalogue nothing yet: the task imports every entry the feed carries
    as published (non-draft) versions, marks the newest one `is_latest`, and
    enqueues dependency discovery for that latest release. This is what makes
    a new project show its real, current state without manual version entry.
    """

    from mosp.services.features import enabled as is_enabled

    if not is_enabled("release_feed"):
        return {"enabled": False, "reason": "release_feed feature disabled"}

    db = SessionLocal()
    created = 0
    skipped = 0
    ignored = 0
    try:
        project = db.query(Project).filter(Project.id == int(project_id)).one_or_none()
        if project is None or not str(project.release_rss_feed_url or "").strip():
            return {"enabled": True, "checked": 0, "created": 0, "reason": "no feed"}
        if project.track_branch:
            return {
                "enabled": True,
                "checked": 0,
                "created": 0,
                "reason": "project tracks a branch",
            }

        url = str(project.release_rss_feed_url or "").strip()
        with public_client(timeout=_READ_SECONDS) as client:
            resp, content, final_url = _safe_fetch_feed(client, url, {})

        if resp.status_code != 200 or not content:
            project.release_rss_last_checked_at = utc_now_naive()
            db.add(project)
            db.commit()
            return {
                "enabled": True,
                "checked": 1,
                "created": 0,
                "status_code": int(resp.status_code or 0),
            }

        etag = _feed_validator(resp.headers.get("etag"))
        last_mod = _feed_validator(resp.headers.get("last-modified"))
        if etag:
            project.release_rss_last_etag = etag
        if last_mod:
            project.release_rss_last_modified = last_mod

        try:
            entries = _parse_feed_entries(content)
        except TIME_LIMITS:
            raise
        except Exception:
            log.exception("Discovery feed parse failed for project_id=%s", project_id)
            db.add(project)
            db.commit()
            return {"enabled": True, "checked": 1, "created": 0, "error": "parse"}

        if not entries:
            project.release_rss_last_checked_at = utc_now_naive()
            db.add(project)
            db.commit()
            return {"enabled": True, "checked": 1, "created": 0, "reason": "empty"}

        # Oldest first so the inheritance chain builds naturally; the newest
        # entry ends as the versions list's last row and becomes is_latest.
        entries = list(
            sorted(
                entries,
                key=lambda e: (
                    e.get("published_dt") or datetime.min.replace(tzinfo=None)
                ),
            )
        )

        # A first import takes the newest releases, not a feed's whole length.
        entries = entries[-DISCOVERY_MAX_ENTRIES:]

        # Discovery publishes what it imports.
        inheritance_source = _best_version_for_capability_inheritance(
            db, project.id, published_only=True
        )
        newest_id = str(entries[-1].get("id") or "").strip() or None
        newest_version: ProjectVersion | None = None

        budget = MatchBudget()
        for entry in entries:
            title = str(entry.get("title") or "").strip()
            link = entry.get("link")
            version_name = _guess_version_from_entry(title, link)
            if not version_name or not _usable_version_label(version_name):
                continue

            if _release_feed_entry_is_ignored(project, entry, version_name, budget):
                ignored += 1
                continue

            link_to_source = _source_code_url_for_entry(
                project, link, inheritance_source
            )

            existing = (
                db.query(ProjectVersion)
                .filter(ProjectVersion.project_id == project.id)
                .filter(ProjectVersion.version == version_name)
                .one_or_none()
            )
            if existing is not None:
                # A release imported before its repository could be derived
                # (its host was not yet allowed, say) gains its source here,
                # so running discovery again repairs it.
                if link_to_source and not (existing.link_to_source_code or "").strip():
                    existing.link_to_source_code = link_to_source
                skipped += 1
                continue

            notes = None
            if link:
                notes = f"Auto-imported from release feed: {link}"

            pv = ProjectVersion(
                project_id=project.id,
                version=version_name,
                release_date=entry.get("published_dt"),
                status=None,
                link_to_source_code=link_to_source,
                notes=notes,
                is_latest=False,
                is_draft=False,
            )
            db.add(pv)
            db.flush()

            if inheritance_source:
                inherited_capability_ids = (
                    db.query(ProjectVersionFrameworkNode.framework_node_id)
                    .filter(
                        ProjectVersionFrameworkNode.project_version_id
                        == inheritance_source.id
                    )
                    .all()
                )
                for (framework_node_id,) in inherited_capability_ids:
                    db.add(
                        ProjectVersionFrameworkNode(
                            project_version_id=pv.id,
                            framework_node_id=framework_node_id,
                        )
                    )

            db.flush()
            db.refresh(pv)
            record_entity_changelog(
                db,
                entity_type="project_version",
                entity_id=pv.id,
                action="created",
                before=None,
                after=project_version_changelog_state(db, pv),
                user=None,
                request_method="TASK",
                request_path="release_feed.discover_project_release_feed",
            )
            inheritance_source = pv
            newest_version = pv
            created += 1

        if newest_id:
            project.release_rss_last_entry_id = newest_id
        project.release_rss_last_checked_at = utc_now_naive()
        db.add(project)
        db.commit()

        scanned_version_id = None
        if newest_version is not None and is_enabled("dependency_scans"):
            # Promote the newest discovered release to the project's latest
            # and enqueue the scan it needs; earlier releases are archived
            # history. It only applies when the entry carries a source link.
            latest = _best_automatic_latest_version_db(db, project.id) or newest_version
            _promote_latest(db, project.id, latest.id)
            if latest and str(latest.link_to_source_code or "").strip():
                # Queued first, so the beat dispatcher hands it over if the
                # broker refuses it now.
                mark_scan_queued(latest)
                db.commit()
                launch_dependency_scan(latest.id)
                scanned_version_id = latest.id
        elif newest_version is not None:
            latest = _best_automatic_latest_version_db(db, project.id) or newest_version
            _promote_latest(db, project.id, latest.id)
        else:
            # Nothing new, but a release that has just gained its source link
            # may be the Latest one, still waiting for its first scan.
            scanned_version_id = queue_latest_version_scan(db, project.id)
            if scanned_version_id is not None:
                db.commit()
                launch_dependency_scan(scanned_version_id)

        return {
            "enabled": True,
            "checked": 1,
            "created": created,
            "skipped": skipped,
            "ignored": ignored,
            "latest_version_id": scanned_version_id,
        }
    finally:
        db.close()


def _best_automatic_latest_version_db(db, project_id: int) -> ProjectVersion | None:
    """The published release the catalogue would call the project's latest.

    Mirrors the route-level promotion order: a semantically greater version
    wins over publication recency alone.
    """
    from app.services.versioning import parse_semanticish_version

    versions = (
        db.query(ProjectVersion)
        .filter(ProjectVersion.project_id == project_id)
        .filter(ProjectVersion.is_draft.is_(False))
        .all()
    )
    if not versions:
        return None

    known: list[tuple[Any, ProjectVersion]] = []
    for version in versions:
        key = parse_semanticish_version(version.version)
        if key is not None:
            known.append((key, version))
    if known:
        return max(known, key=lambda pair: pair[0])[1]
    return max(versions, key=lambda v: (v.release_date or v.created_at, v.id))


def _promote_latest(db, project_id: int, latest_version_id: int) -> None:
    from app.services.versioning import set_latest_version

    set_latest_version(db, project_id, latest_version_id)
    db.commit()
