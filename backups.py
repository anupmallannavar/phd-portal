# Engine E2 – Database Management Systems (Appu): online backup, restore and integrity check (NFR5).
"""NFR-5: online backup and restore of the SQLite database and the media folder."""
import sqlite3
import zipfile
from datetime import datetime
from pathlib import Path

from django.conf import settings
from django.db import connection

KEEP = 7


def backup_dir():
    path = Path(settings.BACKUP_DIR)
    path.mkdir(parents=True, exist_ok=True)
    return path


def _check_sqlite():
    if connection.vendor != "sqlite":
        raise RuntimeError("backup_data / restore_data only support the SQLite database.")


def _stamp(directory, prefix):
    stamp = datetime.now().strftime("%Y%m%d-%H%M")
    if (directory / ("%sdb-%s.sqlite3" % (prefix, stamp))).exists():
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    return stamp


def _zip_media(target):
    media = Path(settings.MEDIA_ROOT)
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as zf:
        if media.exists():
            for path in sorted(media.rglob("*")):
                if path.is_file():
                    zf.write(path, path.relative_to(media).as_posix())


def prune(prefix="", keep=KEEP):
    """Keep the newest `keep` database and media backups with this prefix; returns removed paths."""
    directory, removed = backup_dir(), []
    for pattern in ("%sdb-*.sqlite3" % prefix, "%smedia-*.zip" % prefix):
        files = sorted((p for p in directory.glob(pattern) if prefix or not p.name.startswith("pre-restore-")),
                       key=lambda p: (p.stat().st_mtime, p.name), reverse=True)
        for old in files[keep:]:
            old.unlink()
            removed.append(old)
    return removed


def create_backup(prefix=""):
    """Write <prefix>db-YYYYMMDD-HHMM.sqlite3 and <prefix>media-YYYYMMDD-HHMM.zip; returns (db_path, media_path)."""
    _check_sqlite()
    directory = backup_dir()
    stamp = _stamp(directory, prefix)
    db_path = directory / ("%sdb-%s.sqlite3" % (prefix, stamp))
    media_path = directory / ("%smedia-%s.zip" % (prefix, stamp))
    connection.ensure_connection()
    target = sqlite3.connect(db_path)
    try:
        connection.connection.backup(target)  # SQLite online backup: consistent while the server runs
    finally:
        target.close()
    _zip_media(media_path)
    prune(prefix)
    return db_path, media_path


def integrity(conn):
    return conn.execute("PRAGMA integrity_check").fetchone()[0]


def verify_backup_file(path):
    """Raise ValueError unless `path` is an intact SQLite database of this project."""
    if not Path(path).is_file():
        raise ValueError("Backup file not found: %s" % path)
    try:
        conn = sqlite3.connect("file:%s?mode=ro" % Path(path).resolve(), uri=True)
        try:
            result = integrity(conn)
            has_tables = conn.execute(
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='scholars_scholar'").fetchone()[0]
        finally:
            conn.close()
    except sqlite3.DatabaseError as e:
        raise ValueError("%s is not a valid SQLite database (%s)." % (path, e))
    if result != "ok":
        raise ValueError("%s failed the integrity check: %s" % (path, result))
    if not has_tables:
        raise ValueError("%s does not look like a backup of this portal." % path)


def _safe_members(zf):
    for name in zf.namelist():
        p = Path(name)
        if p.is_absolute() or ".." in p.parts:
            raise ValueError("Unsafe path in media archive: %s" % name)
    return zf.namelist()


def restore(db_file, media_file=None):
    """Replace the live database (and media) with the given backup; returns the integrity check result."""
    _check_sqlite()
    verify_backup_file(db_file)
    if media_file:
        with zipfile.ZipFile(media_file) as zf:
            _safe_members(zf)
    source = sqlite3.connect(db_file)
    try:
        connection.ensure_connection()
        source.backup(connection.connection)
    finally:
        source.close()
    if media_file:
        media = Path(settings.MEDIA_ROOT)
        if media.exists():
            for path in sorted(media.rglob("*"), reverse=True):
                path.unlink() if path.is_file() or path.is_symlink() else path.rmdir()
        media.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(media_file) as zf:
            zf.extractall(media, members=_safe_members(zf))
    return integrity(connection.connection)


def human_size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return "%d %s" % (n, unit) if unit == "B" else "%.1f %s" % (n, unit)
        n /= 1024
