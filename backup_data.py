# Engine E2 – Database Management Systems (Appu): backup command (NFR5).
from django.core.management.base import BaseCommand, CommandError

from scholars.audit import log_event
from scholars.backups import KEEP, create_backup, human_size


class Command(BaseCommand):
    help = "Back up the SQLite database (online, safe while the server runs) and media/ into backups/; keeps the newest 7."

    def handle(self, *args, **options):
        try:
            db_path, media_path = create_backup()
        except RuntimeError as e:
            raise CommandError(str(e))
        for path in (db_path, media_path):
            self.stdout.write("%s  %s" % (path, human_size(path.stat().st_size)))
        self.stdout.write("Backup complete (keeping the newest %d of each)." % KEEP)
        log_event("backup.create", "%s, %s" % (db_path.name, media_path.name))
