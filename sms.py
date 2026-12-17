# Engine E3 – Cryptography & Network Security (Appu): pluggable SMS delivery for one-time links and codes.
"""send_sms(number, text) uses settings.SMS_BACKEND: "console" prints to the terminal, "twilio" sends for real."""
import logging

import requests
from django.conf import settings

logger = logging.getLogger(__name__)

TWILIO_URL = "https://api.twilio.com/2010-04-01/Accounts/%s/Messages.json"


def _international(number):
    return number if number.startswith("+") else settings.SMS_COUNTRY_CODE + number


def _console(number, text):
    print("[SMS to %s] %s" % (number, text), flush=True)
    return True


def _twilio(number, text):
    sid, token, sender = settings.TWILIO_ACCOUNT_SID, settings.TWILIO_AUTH_TOKEN, settings.TWILIO_FROM
    if not (sid and token and sender):
        logger.error("SMS not sent: set TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN and TWILIO_FROM.")
        return False
    try:
        response = requests.post(TWILIO_URL % sid, auth=(sid, token), timeout=10,
                                 data={"To": _international(number), "From": sender, "Body": text})
    except requests.RequestException as error:
        logger.error("SMS not sent: %s", type(error).__name__)
        return False
    if not response.ok:
        logger.error("SMS not sent: Twilio answered %s.", response.status_code)
        return False
    return True


BACKENDS = {"console": _console, "twilio": _twilio}


def send_sms(number, text):
    """True if the message was handed over. Failures are logged, never raised, and the text is never logged."""
    backend = BACKENDS.get(settings.SMS_BACKEND)
    if backend is None:
        logger.error('SMS not sent: unknown SMS_BACKEND "%s".', settings.SMS_BACKEND)
        return False
    return backend(number, text)
