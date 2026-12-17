# Engine E3 – Cryptography & Network Security (Appu): checks the SMS settings.
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from scholars.sms import send_sms


class Command(BaseCommand):
    help = "Sends one test SMS through SMS_BACKEND and says whether it worked."

    def add_arguments(self, parser):
        parser.add_argument("number")

    def handle(self, *args, **options):
        if not send_sms(options["number"], "KLE PhD Portal: test message. Your SMS settings work."):
            raise CommandError("Not sent. Check SMS_BACKEND and the TWILIO_ settings in .env.")
        self.stdout.write("Handed to the %s backend for %s." % (settings.SMS_BACKEND, options["number"]))
