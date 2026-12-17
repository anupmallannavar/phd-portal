# Engine E2 – Database Management Systems (Appu): restore command (NFR5).
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError

from scholars.audit import log_event
from scholars.backups import create_backup, restore, verify_backup_file
from scholars.models import Application, AuditLog, Message, ProgressUpdate, Scholar


class Command(BaseCommand):
    help = "Restore the database (and optionally media/) from a backup made by backup_data."

    def add_arguments(self, parser):
        parser.add_argument("--db", required=True, help="Database backup file (backups/db-....sqlite3)")
        parser.add_argument("--media", help="Media backup file (backups/media-....zip)")
        parser.add_argument("--yes", action="store_true", help="Confirm that the current data will be replaced")

    def handle(self, *args, **options):
        db_file, media_file = options["db"], options["media"]
        if not options["yes"]:
            raise CommandError("This replaces ALL current data with %s. Run again with --yes to confirm." % db_file)
        if media_file and not Path(media_file).is_file():
            raise CommandError("Media backup not found: %s" % media_file)
        try:
            verify_backup_file(db_file)
        except ValueError as e:
            raise CommandError(str(e))

        safety_db, safety_media = create_backup(prefix="pre-restore-")
        self.stdout.write("Safety backup of the current state: %s, %s" % (safety_db, safety_media))
        try:
            result = restore(db_file, media_file)
        except (ValueError, RuntimeError) as e:
            raise CommandError("%s (the safety backup above holds the previous state)" % e)

        self.stdout.write("Restored %s%s" % (db_file, " and %s" % media_file if media_file else ""))
        self.stdout.write("Integrity check: %s" % result)
        for model in (Scholar, ProgressUpdate, Application, Message, AuditLog):
            self.stdout.write("  %-15s %d" % (model.__name__, model.objects.count()))
        log_event("backup.restore", Path(db_file).name + (", %s" % Path(media_file).name if media_file else ""))
        if result != "ok":
            raise CommandError("Integrity check failed: %s" % result)
