"""Deterministic, idempotent, atomic 12-month audit archival and automated retention service.

Guarantees:
- Minimum retention period is ALWAYS >= 365 days (read from authoritative PlatformSetting + optional app override).
- Uses UTC calendar-day archive windows with unique window_key (prevents duplicate archives).
- Serializes concurrent retention workers with PostgreSQL advisory locks (pg_try_advisory_lock).
- Streams records in bounded keyset batches (BATCH_SIZE = 1000) into temp files (mode 0600),
  fsyncs, verifies gzip readability + SHA-256 checksum, then atomically os.replace()s.
- NEVER deletes original audit records (append-only triggers remain intact).
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
from uuid import uuid4

from fastapi import HTTPException
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.core.audit import redact_sensitive
from app.models.central import Application, PlatformAuditArchive, PlatformAuditLog, PlatformSetting
from app.models.tenant import AuditArchive, AuditEvent


MIN_RETENTION_DAYS = 365
BATCH_SIZE = 1000
_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def get_archive_root() -> Path:
    return Path(os.getenv("AUDIT_ARCHIVE_DIR", "./data/audit_archives")).resolve()


def parse_retention_days(raw: str | int | None) -> int:
    if raw is None:
        return MIN_RETENTION_DAYS
    if isinstance(raw, int):
        return max(MIN_RETENTION_DAYS, raw)
    text_val = str(raw).strip().lower()
    m = re.search(r"(\d+)", text_val)
    if not m:
        return MIN_RETENTION_DAYS
    n = int(m.group(1))
    if "year" in text_val:
        n *= 365
    elif "month" in text_val:
        n *= 30
    return max(MIN_RETENTION_DAYS, n)


def effective_retention_days(central: Session | None, app: Application | None = None) -> int:
    """Read authoritative retention config from PlatformSetting and optional app config; never < 365 days."""
    days = MIN_RETENTION_DAYS
    if central is not None:
        row = central.scalar(select(PlatformSetting).where(PlatformSetting.key == "platform"))
        if row and isinstance(row.value, dict):
            days = max(days, parse_retention_days(row.value.get("auditRetention")))
    if app is not None and isinstance(app.config, dict):
        app_raw = app.config.get("auditRetentionDays") or app.config.get("auditRetention")
        if app_raw is not None:
            days = max(days, parse_retention_days(app_raw))
    return days


def safe_archive_subdir(scope_name: str) -> Path:
    if not _SAFE_SEGMENT_RE.fullmatch(scope_name):
        raise HTTPException(status_code=400, detail="Invalid archive scope identifier")
    root = get_archive_root()
    target = (root / scope_name).resolve()
    if root not in target.parents:
        raise HTTPException(status_code=400, detail="Invalid archive path")
    target.mkdir(parents=True, exist_ok=True)
    return target


def cleanup_stale_tmp_files(directory: Path, max_age_seconds: int = 3600) -> int:
    """Remove abandoned incomplete .tmp.* archive files left by crashed workers."""
    removed = 0
    now_ts = datetime.now(timezone.utc).timestamp()
    for path in directory.glob("*.tmp.*"):
        try:
            if now_ts - path.stat().st_mtime >= max_age_seconds:
                path.unlink(missing_ok=True)
                removed += 1
        except OSError:
            pass
    return removed


def _lock_key(scope: str) -> int:
    digest = hashlib.sha256(f"nexyom-retention:{scope}".encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


def _acquire_advisory_lock(db: Session, scope: str):
    """Acquire a PostgreSQL advisory lock on a dedicated connection so db.commit() never detaches the lock owner."""
    try:
        bind = db.get_bind()
        if bind is None or bind.dialect.name != "postgresql":
            return True, None
        lock_conn = bind.connect()
        try:
            got = bool(lock_conn.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": _lock_key(scope)}).scalar())
            lock_conn.commit()
            if not got:
                lock_conn.close()
                return False, None
            return True, lock_conn
        except Exception:
            lock_conn.close()
            return False, None
    except Exception:
        return False, None


def _release_advisory_lock(lock_conn, scope: str) -> None:
    if lock_conn is None:
        return
    try:
        lock_conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": _lock_key(scope)})
        lock_conn.commit()
    except Exception:
        pass
    finally:
        try:
            lock_conn.close()
        except Exception:
            pass


def _verify_existing_archive_file(path: Path, expected_sha256: str | None, expected_count: int | None) -> bool:
    """Verify an existing archive file exists, matches its SHA-256 digest, and has readable gzip lines."""
    if not path or not path.is_file() or not expected_sha256:
        return False
    try:
        h = hashlib.sha256()
        with open(path, "rb") as rf:
            while chunk := rf.read(65536):
                h.update(chunk)
        if h.hexdigest() != expected_sha256:
            return False
        lines = 0
        with gzip.open(path, "rb") as gz_check:
            for _ in gz_check:
                lines += 1
        if expected_count is not None and lines != expected_count:
            return False
        return True
    except Exception:
        return False


def _write_verified_archive_file(target_dir: Path, filename: str, row_iter) -> tuple[Path, str, int, int, datetime | None, datetime | None, Path | None]:
    """Stream JSONL rows in bounded batches into a 0600 temp file, verify gzip+SHA256, preserve prior file as backup, and atomically replace."""
    tmp_path = target_dir / f"{filename}.tmp.{os.getpid()}.{uuid4().hex[:8]}"
    final_path = (target_dir / filename).resolve()
    backup_path: Path | None = None
    if target_dir.resolve() not in final_path.parents:
        raise HTTPException(status_code=400, detail="Invalid archive file path")

    count = 0
    first_ts: datetime | None = None
    last_ts: datetime | None = None
    fd = os.open(str(tmp_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, "wb") as raw_fh:
            with gzip.GzipFile(fileobj=raw_fh, mode="wb", mtime=0) as gz:
                for rec_time, rec_dict in row_iter:
                    line = (json.dumps(rec_dict, sort_keys=True, default=str) + "\n").encode("utf-8")
                    gz.write(line)
                    count += 1
                    if first_ts is None or rec_time < first_ts:
                        first_ts = rec_time
                    if last_ts is None or rec_time > last_ts:
                        last_ts = rec_time
            raw_fh.flush()
            os.fsync(raw_fh.fileno())

        if count == 0:
            tmp_path.unlink(missing_ok=True)
            return final_path, "", 0, 0, None, None, None

        # Verify persisted gzip stream + compute authoritative SHA-256 BEFORE touching any existing archive.
        h = hashlib.sha256()
        total_bytes = 0
        with open(tmp_path, "rb") as rf:
            while chunk := rf.read(65536):
                h.update(chunk)
                total_bytes += len(chunk)
        digest = h.hexdigest()

        verified_lines = 0
        with gzip.open(tmp_path, "rb") as gz_check:
            for _ in gz_check:
                verified_lines += 1
        if verified_lines != count:
            raise RuntimeError("Archive integrity verification failed (line count mismatch)")

        if final_path.is_file():
            backup_path = target_dir / f"{filename}.prev.{os.getpid()}.{uuid4().hex[:8]}"
            os.replace(str(final_path), str(backup_path))
        os.replace(str(tmp_path), str(final_path))
        return final_path, digest, count, total_bytes, first_ts, last_ts, backup_path
    except Exception:
        tmp_path.unlink(missing_ok=True)
        if backup_path is not None and backup_path.is_file() and not final_path.is_file():
            try:
                os.replace(str(backup_path), str(final_path))
            except Exception:
                pass
        raise


def _finalize_archive_swap(final_path: Path, backup_path: Path | None, *, committed: bool) -> None:
    """Drop backup on DB commit success, or restore prior verified archive on DB commit failure."""
    if committed:
        if backup_path is not None:
            backup_path.unlink(missing_ok=True)
        return
    if backup_path is not None and backup_path.is_file():
        os.replace(str(backup_path), str(final_path))
    else:
        final_path.unlink(missing_ok=True)


def _tenant_day_row_iter(db: Session, win_start: datetime, win_end: datetime):
    last_time: datetime | None = None
    last_id: str | None = None
    while True:
        stmt = select(AuditEvent).where(AuditEvent.time >= win_start, AuditEvent.time < win_end)
        if last_time is not None and last_id is not None:
            stmt = stmt.where((AuditEvent.time > last_time) | ((AuditEvent.time == last_time) & (AuditEvent.id > last_id)))
        batch = db.scalars(stmt.order_by(AuditEvent.time.asc(), AuditEvent.id.asc()).limit(BATCH_SIZE)).all()
        if not batch:
            break
        for r in batch:
            r_time = r.time if r.time.tzinfo else r.time.replace(tzinfo=timezone.utc)
            yield r_time, {
                "id": r.id,
                "time": r_time.isoformat(),
                "actor": r.actor,
                "subject": getattr(r, "subject", None),
                "tenantKey": getattr(r, "tenant_key", None),
                "policyId": getattr(r, "policy_id", None),
                "category": getattr(r, "category", "General"),
                "action": r.action,
                "target": r.target,
                "result": r.result,
                "source": r.source,
                "durationMs": getattr(r, "duration_ms", None),
                "ipAddress": getattr(r, "ip_address", None),
                "metadata": redact_sensitive(r.metadata_json or {}),
            }
        last_time = batch[-1].time
        last_id = batch[-1].id


def _central_day_row_iter(central: Session, win_start: datetime, win_end: datetime):
    last_time: datetime | None = None
    last_id: str | None = None
    while True:
        stmt = select(PlatformAuditLog).where(PlatformAuditLog.time >= win_start, PlatformAuditLog.time < win_end)
        if last_time is not None and last_id is not None:
            stmt = stmt.where((PlatformAuditLog.time > last_time) | ((PlatformAuditLog.time == last_time) & (PlatformAuditLog.id > last_id)))
        batch = central.scalars(stmt.order_by(PlatformAuditLog.time.asc(), PlatformAuditLog.id.asc()).limit(BATCH_SIZE)).all()
        if not batch:
            break
        for r in batch:
            r_time = r.time if r.time.tzinfo else r.time.replace(tzinfo=timezone.utc)
            yield r_time, {
                "id": r.id,
                "time": r_time.isoformat(),
                "actor": r.actor_subject,
                "action": r.action,
                "target": r.target,
                "result": r.result,
                "metadata": redact_sensitive(r.metadata_json or {}),
            }
        last_time = batch[-1].time
        last_id = batch[-1].id


def archive_tenant_audit_events(
    db: Session,
    app_id: str,
    *,
    retention_days: int,
    actor_subject: str,
    force_all: bool = False,
) -> dict:
    """Deterministically archive tenant audit_events older than retention_days into UTC day windows."""
    if not force_all and retention_days < MIN_RETENTION_DAYS:
        raise HTTPException(status_code=422, detail=f"Audit retention must be at least {MIN_RETENTION_DAYS} days (12 months)")

    scope = f"tenant:{app_id}"
    acquired, lock_conn = _acquire_advisory_lock(db, scope)
    if not acquired:
        return {"skipped": True, "reason": "Retention worker already running for this application", "archived": 0, "archives": []}

    try:
        app_dir = safe_archive_subdir(app_id)
        cleanup_stale_tmp_files(app_dir, max_age_seconds=3600)
        now = datetime.now(timezone.utc)
        cutoff = now if force_all else (now - timedelta(days=retention_days))

        stmt = select(AuditEvent.time).where(AuditEvent.time < cutoff).order_by(AuditEvent.time.asc())
        first_old = db.scalar(stmt.limit(1))
        if first_old is None:
            return {"archived": 0, "skippedWindows": 0, "cutoff": cutoff.isoformat(), "archives": [], "verified": True}

        # Collect distinct UTC calendar days strictly older than cutoff.
        days_seen: set[str] = set()
        last_t: datetime | None = None
        last_id: str | None = None
        while True:
            q = select(AuditEvent.id, AuditEvent.time).where(AuditEvent.time < cutoff)
            if last_t is not None and last_id is not None:
                q = q.where((AuditEvent.time > last_t) | ((AuditEvent.time == last_t) & (AuditEvent.id > last_id)))
            rows = db.execute(q.order_by(AuditEvent.time.asc(), AuditEvent.id.asc()).limit(BATCH_SIZE)).all()
            if not rows:
                break
            for rid, rtime in rows:
                rt = rtime if rtime.tzinfo else rtime.replace(tzinfo=timezone.utc)
                days_seen.add(rt.strftime("%Y-%m-%d"))
            last_id, last_t = rows[-1][0], rows[-1][1]

        created_archives: list[dict] = []
        skipped_windows = 0
        total_archived = 0
        for day_str in sorted(days_seen):
            win_start = datetime.strptime(day_str, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            win_end = min(win_start + timedelta(days=1), cutoff)
            if win_end <= win_start:
                continue
            wkey = f"tenant-reset:{app_id}:{day_str}" if force_all else f"tenant:{app_id}:{day_str}"
            existing = db.scalar(select(AuditArchive).where(AuditArchive.window_key == wkey))
            if existing and existing.status == "Archived" and existing.storage_location:
                eligible_count = db.scalar(
                    select(func.count()).select_from(AuditEvent).where(AuditEvent.time >= win_start, AuditEvent.time < win_end)
                ) or 0
                if existing.record_count == eligible_count and _verify_existing_archive_file(
                    Path(existing.storage_location), existing.sha256_checksum, existing.record_count
                ):
                    skipped_windows += 1
                    continue

            fname = f"audit-{'reset-' if force_all else ''}{day_str}.jsonl.gz"
            final_path, digest, count, total_bytes, first_ts, last_ts, backup_path = _write_verified_archive_file(
                app_dir, fname, _tenant_day_row_iter(db, win_start, win_end)
            )
            if count == 0:
                continue

            archive = existing or AuditArchive(window_key=wkey)
            archive.window_start = first_ts or win_start
            archive.window_end = last_ts or win_end
            archive.record_count = count
            archive.sha256_checksum = digest
            archive.storage_location = str(final_path)
            archive.archived_by = actor_subject
            archive.status = "Archived"
            db.add(archive)
            db.add(AuditEvent(
                actor=actor_subject,
                action="audit:retention-archive",
                target=fname,
                result="Allowed",
                source="Retention Archiver",
                category="Compliance",
                metadata_json={"windowKey": wkey, "recordCount": count, "sha256": digest, "bytes": total_bytes, "retentionDays": retention_days},
            ))
            try:
                db.commit()
            except Exception:
                db.rollback()
                _finalize_archive_swap(final_path, backup_path, committed=False)
                raise
            _finalize_archive_swap(final_path, backup_path, committed=True)
            total_archived += count
            created_archives.append({
                "archiveId": archive.id,
                "windowKey": wkey,
                "recordCount": count,
                "bytes": total_bytes,
                "checksum": digest,
                "storageLocation": str(final_path),
                "verified": True,
            })

        return {
            "archived": total_archived,
            "skippedWindows": skipped_windows,
            "cutoff": cutoff.isoformat(),
            "retentionDays": retention_days,
            "checksum": created_archives[-1]["checksum"] if created_archives else None,
            "archiveId": created_archives[-1]["archiveId"] if created_archives else None,
            "storageLocation": created_archives[-1]["storageLocation"] if created_archives else None,
            "archives": created_archives,
            "verified": True,
        }
    finally:
        _release_advisory_lock(lock_conn, scope)


def archive_central_audit_logs(central: Session, *, retention_days: int, actor_subject: str) -> dict:
    """Deterministically archive central platform_audit_logs older than retention_days."""
    if retention_days < MIN_RETENTION_DAYS:
        raise HTTPException(status_code=422, detail=f"Audit retention must be at least {MIN_RETENTION_DAYS} days (12 months)")

    scope = "central:platform"
    acquired, lock_conn = _acquire_advisory_lock(central, scope)
    if not acquired:
        return {"skipped": True, "reason": "Central retention worker already running", "archived": 0, "archives": []}

    try:
        c_dir = safe_archive_subdir("central")
        cleanup_stale_tmp_files(c_dir, max_age_seconds=3600)
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(days=retention_days)

        days_seen: set[str] = set()
        last_t: datetime | None = None
        last_id: str | None = None
        while True:
            q = select(PlatformAuditLog.id, PlatformAuditLog.time).where(PlatformAuditLog.time < cutoff)
            if last_t is not None and last_id is not None:
                q = q.where((PlatformAuditLog.time > last_t) | ((PlatformAuditLog.time == last_t) & (PlatformAuditLog.id > last_id)))
            rows = central.execute(q.order_by(PlatformAuditLog.time.asc(), PlatformAuditLog.id.asc()).limit(BATCH_SIZE)).all()
            if not rows:
                break
            for _rid, rtime in rows:
                rt = rtime if rtime.tzinfo else rtime.replace(tzinfo=timezone.utc)
                days_seen.add(rt.strftime("%Y-%m-%d"))
            last_id, last_t = rows[-1][0], rows[-1][1]

        created_archives: list[dict] = []
        skipped_windows = 0
        total_archived = 0
        for day_str in sorted(days_seen):
            win_start = datetime.strptime(day_str, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            win_end = min(win_start + timedelta(days=1), cutoff)
            if win_end <= win_start:
                continue
            wkey = f"central:{day_str}"
            existing = central.scalar(select(PlatformAuditArchive).where(PlatformAuditArchive.window_key == wkey))
            if existing and existing.status == "Archived" and existing.storage_location:
                eligible_count = central.scalar(
                    select(func.count()).select_from(PlatformAuditLog).where(PlatformAuditLog.time >= win_start, PlatformAuditLog.time < win_end)
                ) or 0
                if existing.record_count == eligible_count and _verify_existing_archive_file(
                    Path(existing.storage_location), existing.sha256_checksum, existing.record_count
                ):
                    skipped_windows += 1
                    continue

            fname = f"platform-audit-{day_str}.jsonl.gz"
            final_path, digest, count, total_bytes, first_ts, last_ts, backup_path = _write_verified_archive_file(
                c_dir, fname, _central_day_row_iter(central, win_start, win_end)
            )
            if count == 0:
                continue

            archive = existing or PlatformAuditArchive(window_key=wkey)
            archive.window_start = first_ts or win_start
            archive.window_end = last_ts or win_end
            archive.record_count = count
            archive.sha256_checksum = digest
            archive.storage_location = str(final_path)
            archive.archived_by = actor_subject
            archive.status = "Archived"
            central.add(archive)
            central.add(PlatformAuditLog(
                actor_subject=actor_subject,
                action="audit:retention-archive-central",
                target=fname,
                result="Allowed",
                metadata_json={"windowKey": wkey, "recordCount": count, "sha256": digest, "bytes": total_bytes, "retentionDays": retention_days},
            ))
            try:
                central.commit()
            except Exception:
                central.rollback()
                _finalize_archive_swap(final_path, backup_path, committed=False)
                raise
            _finalize_archive_swap(final_path, backup_path, committed=True)
            total_archived += count
            created_archives.append({
                "archiveId": archive.id,
                "windowKey": wkey,
                "recordCount": count,
                "bytes": total_bytes,
                "checksum": digest,
                "storageLocation": str(final_path),
                "verified": True,
            })

        return {"archived": total_archived, "skippedWindows": skipped_windows, "cutoff": cutoff.isoformat(), "archives": created_archives, "verified": True}
    finally:
        _release_advisory_lock(lock_conn, scope)


def record_retention_status(central: Session, *, status: str, archived: int, error: str | None = None) -> None:
    row = central.scalar(select(PlatformSetting).where(PlatformSetting.key == "audit_retention_status"))
    now_iso = datetime.now(timezone.utc).isoformat()
    prev = dict(row.value) if (row and isinstance(row.value, dict)) else {}
    updated = {
        **prev,
        "lastRunAt": now_iso,
        "lastStatus": status,
        "lastArchivedCount": archived,
        "lastError": (error or "")[:500] or None,
    }
    if status == "Success":
        updated["lastSuccessAt"] = now_iso
    if not row:
        row = PlatformSetting(key="audit_retention_status", value=updated)
        central.add(row)
    else:
        row.value = updated
    central.commit()


def verify_archive_file(storage_location: str, expected_checksum: str) -> bytes:
    """Read an archive strictly inside AUDIT_ARCHIVE_DIR and verify its SHA-256 checksum."""
    root = get_archive_root()
    fpath = Path(storage_location).resolve()
    if root not in fpath.parents:
        raise HTTPException(status_code=403, detail="Archive path is outside permitted storage root")
    if not fpath.is_file():
        raise HTTPException(status_code=404, detail="Archive file missing from storage")
    raw = fpath.read_bytes()
    actual = hashlib.sha256(raw).hexdigest()
    if actual != expected_checksum:
        raise HTTPException(status_code=500, detail="Archive checksum mismatch — possible tampering detected")
    return raw
