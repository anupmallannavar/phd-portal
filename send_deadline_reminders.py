# Engine E5 – Design & Analysis of Algorithms (Anup): reminder job (FR13).
from django.core.management.base import BaseCommand

from scholars.reminders import send_deadline_reminders, summary


class Command(BaseCommand):
    help = "Email scholars about pending deadlines due within 7 days (at most once every 24 hours per deadline)."

    def handle(self, *args, **options):
        self.stdout.write(summary(send_deadline_reminders()))
