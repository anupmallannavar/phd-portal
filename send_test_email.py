# Engine E3 – Cryptography & Network Security (Appu): checks the email settings.
from django.core.management.base import BaseCommand, CommandError

from scholars.notify import build_email, format_ist


class Command(BaseCommand):
    help = "Sends one test email straight away and says whether it worked."

    def add_arguments(self, parser):
        parser.add_argument("address")

    def handle(self, *args, **options):
        message = build_email(options["address"], "PhD Portal test email", "test_message", {"when": format_ist()})
        try:
            message.send()
        except Exception as error:
            raise CommandError("Not sent: %s. Check the EMAIL_ settings in .env." % type(error).__name__)
        self.stdout.write("Sent to %s." % options["address"])
