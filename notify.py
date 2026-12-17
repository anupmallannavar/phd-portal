# Engine E3 – Cryptography & Network Security (Appu): security email and background delivery.
"""Builds the HTML and plain-text security emails, and sends mail and SMS without holding up the page."""
import logging
import threading
from zoneinfo import ZoneInfo

from django.conf import settings
from django.contrib.auth.models import User
from django.core.mail import EmailMultiAlternatives
from django.template.loader import render_to_string
from django.utils import timezone

from . import sms

logger = logging.getLogger(__name__)

IST = ZoneInfo("Asia/Kolkata")


def format_ist(moment=None):
    return timezone.localtime(moment or timezone.now(), IST).strftime("%d %b %Y, %H:%M IST")


def _run(send):
    try:
        send()
    except Exception as error:  # a delivery problem must never break sign-in; addresses and links stay out of the log
        logger.error("Delivery failed: %s", type(error).__name__)


def deliver(send):
    """Runs send() on a background thread. send must not touch the database, so build the message first."""
    if settings.DELIVERY_IN_BACKGROUND:
        threading.Thread(target=_run, args=(send,)).start()
    else:
        _run(send)


def build_email(to, subject, template, context):
    """templates/scholars/email/<template>.txt and .html make the two versions of one message."""
    context = dict(context, subject=subject)
    message = EmailMultiAlternatives(subject, render_to_string("scholars/email/%s.txt" % template, context),
                                     None, [to])
    message.attach_alternative(render_to_string("scholars/email/%s.html" % template, context), "text/html")
    return message


SMS_RESET_TEXT = "KLE PhD Portal: reset your password: %s (valid 20 min). Ignore if not you."
LOCK_SUBJECT = "Security alert: sign-in blocked on your PhD Portal account"


def send_lock_alerts(account, college, campus, role, ip, device, reset_url):
    """One alert for one lock event: the account owner, and the other admins of the account's college. Never a password."""
    when = format_ist()
    send_email(account.email, LOCK_SUBJECT, "lock_owner", {
        "when": when, "campus": campus, "role": role, "ip": ip or "unknown", "device": device, "reset_url": reset_url,
    })
    summary = "Sign-in to %s (%s) was blocked for 15 minutes after 5 failed attempts at %s from %s, %s." % (
        account.username, role, when, ip or "an unknown address", device)
    admins = User.objects.filter(profile__role="admin", profile__college=college, is_active=True).exclude(
        pk=account.pk).exclude(email="").values_list("email", flat=True)
    for address in admins:  # separately, so admins don't see each other's addresses
        send_email(address, "Security alert: sign-in blocked at %s" % campus, "lock_admin",
                   {"summary": summary, "campus": campus})


def send_reset_link(user, channel, link, short_link):
    """Email, or SMS with the short link. If an SMS can't be handed over, the email goes out instead."""
    email = build_email(user.email, "Reset your PhD Portal password", "reset_link", {"link": link}) if user.email else None
    if channel != "sms":
        if email:
            deliver(email.send)
        return
    number, text = user.profile.mobile, SMS_RESET_TEXT % short_link

    def send():
        if not sms.send_sms(number, text) and email:
            email.send()
    deliver(send)


def send_two_step_code(user, code):
    send_email(user.email, "Your PhD Portal sign-in code", "two_step_code", {"code": code})


def send_new_device(user, device, ip, reset_url):
    send_email(user.email, "New sign-in to your account", "new_device", {
        "when": format_ist(), "device": device, "ip": ip or "unknown", "reset_url": reset_url,
    })


def send_password_changed(user, device, ip):
    send_email(user.email, "Your password was changed", "password_changed", {
        "when": format_ist(), "device": device, "ip": ip or "unknown",
    })


def send_email(to, subject, template, context):
    """Sends one security email in the background. Nothing happens if the account has no address."""
    if to:
        message = build_email(to, subject, template, context)
        deliver(message.send)
