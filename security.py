# Engine E3 – Cryptography & Network Security (Appu): lockout, OTP limits, signed tokens, Aadhaar HMAC.
"""Rate limits and lockouts (login, OTP, messaging), password-reset tokens and Aadhaar hashing."""
import hashlib
import hmac
import ipaddress
import math
import re
import secrets
from datetime import timedelta

from django.conf import settings
from django.contrib.auth.models import User
from django.contrib.auth.tokens import PasswordResetTokenGenerator
from django.core import signing
from django.db.models import F
from django.utils import timezone
from django.utils.crypto import salted_hmac
from django.utils.http import base36_to_int

from .models import AuditLog, Broadcast, LoginAttempt, Profile, ResetRequest, TwoStepCode

LOGIN_MAX_FAILURES = 5
LOGIN_WINDOW = timedelta(minutes=15)  # failures counted in this window; the lock lasts as long
KEEP_SIGNED_IN = timedelta(days=14)

# First match wins: Edge and Opera also say Chrome, Chrome also says Safari, Android also says Linux, an iPhone also says Mac.
BROWSERS = ((r"Edg(e|A|iOS)?/", "Edge"), (r"OPR/|Opera", "Opera"), (r"SamsungBrowser", "Samsung Internet"),
            (r"Firefox/|FxiOS", "Firefox"), (r"Chrome/|CriOS", "Chrome"), (r"Safari/", "Safari"))
SYSTEMS = ((r"iPhone", "iPhone"), (r"iPad", "iPad"), (r"Android", "Android"), (r"Windows", "Windows"),
           (r"CrOS", "ChromeOS"), (r"Macintosh|Mac OS X", "Mac"), (r"Linux", "Linux"))

NEW_DEVICE_HISTORY = 5

OTP_MAX_ATTEMPTS = 5
OTP_RESEND_COOLDOWN = timedelta(seconds=60)
OTP_MAX_SENDS_PER_HOUR = 6  # the first OTP plus 5 resends

TWO_STEP_LIFETIME = timedelta(minutes=5)
TWO_STEP_MAX_TRIES = 5
TWO_STEP_SESSION_LIFETIME = timedelta(minutes=15)  # how long the password step stays good
TRUSTED_DEVICE_COOKIE = "trusted_device"
TRUSTED_DEVICE_DAYS = 30
TRUSTED_DEVICE_SALT = "scholars.security.trusted_device"

RESET_LINK_LIFETIME = timedelta(minutes=20)
RESET_LIMIT = 3
RESET_LIMIT_WINDOW = timedelta(days=30)
RESET_REQUESTS_PER_USER_PER_HOUR = 3
RESET_REQUESTS_PER_IP_PER_HOUR = 10
RESET_SHORT_CODE_BYTES = 8

MESSAGES_PER_10_MIN = 30
BROADCASTS_PER_HOUR = 3


def minutes_left(until, now):
    return max(1, math.ceil((until - now).total_seconds() / 60))


def plural(n, word):
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


def client_ip(request):
    """The visitor's address. X-Forwarded-For can be forged, so only the hops of our own proxies are trusted."""
    hops = settings.TRUSTED_PROXY_HOPS
    forwarded = [part.strip() for part in request.META.get("HTTP_X_FORWARDED_FOR", "").split(",") if part.strip()]
    candidate = forwarded[-hops] if hops and len(forwarded) >= hops else request.META.get("REMOTE_ADDR")
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def find_account(identifier, college=None, role=None):
    """The account for a typed username or email, or None. An email shared by several accounts needs the campus and role."""
    if not identifier:  # an empty email would match every account that has none
        return None
    exact = User.objects.filter(username=identifier).first()
    if exact:
        return exact
    for matches in (User.objects.filter(username__iexact=identifier), User.objects.filter(email__iexact=identifier)):
        found = list(matches[:2])
        if len(found) == 1:
            return found[0]
    if college:
        found = list(User.objects.filter(email__iexact=identifier, profile__college=college, profile__role=role)[:2])
        if len(found) == 1:
            return found[0]
    return None


def login_key(identifier, account=None):
    """What failures are counted under: the account however it was typed, otherwise the typed text."""
    return (account.username if account else identifier).lower()[:150]


def describe_device(user_agent):
    """A User-Agent in simple words, for example "Chrome on Windows"."""
    user_agent = user_agent or ""
    browser = next((name for pattern, name in BROWSERS if re.search(pattern, user_agent)), "")
    system = next((name for pattern, name in SYSTEMS if re.search(pattern, user_agent)), "")
    return "%s on %s" % (browser or "Unknown browser", system or "an unknown device")


def login_lock_seconds(username, now=None):
    """Seconds left on the lock for this username (0 = not locked), counted from the 5th failure.

    Failures before a success don't count, and tries during a lock aren't recorded, so a lock can't be extended.
    """
    now = now or timezone.now()
    failures = LoginAttempt.objects.filter(username=username, success=False, created_at__gte=now - LOGIN_WINDOW)
    last_success = (LoginAttempt.objects.filter(username=username, success=True)
                    .order_by("-created_at").values_list("created_at", flat=True).first())
    if last_success:
        failures = failures.filter(created_at__gt=last_success)
    times = list(failures.order_by("-created_at").values_list("created_at", flat=True)[:LOGIN_MAX_FAILURES])
    if len(times) < LOGIN_MAX_FAILURES:
        return 0
    return max(1, math.ceil((times[0] + LOGIN_WINDOW - now).total_seconds()))


def login_lock_details(seconds):
    """What the page shows: live seconds for the countdown, and words for anyone without JavaScript."""
    return {"seconds": seconds, "words": plural(math.ceil(seconds / 60), "minute")}


def record_login(username, ip, success, device=""):
    LoginAttempt.objects.create(username=username, ip=ip, success=success, device=device)


def is_new_device(key, device):
    """True if this browser and system isn't among the last 5 sign-ins. With no history there's nothing to compare."""
    recent = (LoginAttempt.objects.filter(username=key, success=True).exclude(device="")
              .order_by("-created_at", "-id").values_list("device", flat=True)[:NEW_DEVICE_HISTORY])
    recent = list(recent)
    return bool(recent) and device not in recent


def otp_send_block(application, now=None):
    """A message if another OTP may not be sent yet, else ""."""
    now = now or timezone.now()
    if application.otp_created and now - application.otp_created < OTP_RESEND_COOLDOWN:
        wait = OTP_RESEND_COOLDOWN - (now - application.otp_created)
        return "Please wait %s before asking for a new OTP." % plural(math.ceil(wait.total_seconds()), "second")
    window_open = application.otp_window_start and now - application.otp_window_start < timedelta(hours=1)
    if window_open and application.otp_sends >= OTP_MAX_SENDS_PER_HOUR:
        return "Too many OTP requests. Try again in %s." % plural(
            minutes_left(application.otp_window_start + timedelta(hours=1), now), "minute")
    return ""


def message_limit_error(user, now=None):
    now = now or timezone.now()
    sent = AuditLog.objects.filter(user=user, action="message.send",
                                   created_at__gte=now - timedelta(minutes=10)).count()
    if sent >= MESSAGES_PER_10_MIN:
        return "You have sent %d messages in the last 10 minutes. Please wait a little before sending more." % sent
    return ""


def broadcast_limit_error(user, now=None):
    now = now or timezone.now()
    sent = Broadcast.objects.filter(sender=user, created_at__gte=now - timedelta(hours=1)).count()
    if sent >= BROADCASTS_PER_HOUR:
        return "You can send at most %d broadcasts per hour. Please try again later." % BROADCASTS_PER_HOUR
    return ""


class PasswordResetLinkGenerator(PasswordResetTokenGenerator):
    """Reset-link tokens: own salt (activation tokens don't work here) and valid for 20 minutes.

    Like Django's tokens they are an HMAC over the password hash and last login, so a link stops working once it has
    been used or the person has signed in.
    """
    key_salt = "scholars.security.PasswordResetLinkGenerator"
    timeout = int(RESET_LINK_LIFETIME.total_seconds())

    def check_token(self, user, token):
        if not super().check_token(user, token):
            return False
        try:
            issued = base36_to_int(token.split("-")[0])
        except ValueError:
            return False
        return self._num_seconds(self._now()) - issued <= self.timeout


password_reset_tokens = PasswordResetLinkGenerator()


def _sha256(text):
    return hashlib.sha256(text.encode()).hexdigest()


def reset_request_allowed(user, ip, now=None):
    """At most 3 link requests per user and 10 per address per hour. Beyond that they are ignored without a word."""
    now = now or timezone.now()
    since = now - timedelta(hours=1)
    if ip and ResetRequest.objects.filter(ip=ip, created_at__gte=since).count() >= RESET_REQUESTS_PER_IP_PER_HOUR:
        return False
    return not (user and ResetRequest.objects.filter(user=user, created_at__gte=since).count()
                >= RESET_REQUESTS_PER_USER_PER_HOUR)


def create_reset_request(user, channel, ip):
    """Returns (row, token, short code). The short code exists only for SMS, and only its hash is stored."""
    token = password_reset_tokens.make_token(user)
    code = secrets.token_urlsafe(RESET_SHORT_CODE_BYTES) if channel == "sms" else ""
    row = ResetRequest.objects.create(
        user=user, channel=channel, ip=ip, token_hash=_sha256(token),
        short_code_hash=_sha256(code) if code else "", short_token=token if code else "",
    )
    return row, token, code


def live_reset_request(user, token, now=None):
    """The unused request behind a link that hasn't expired, or None. Both the signature and the row must agree."""
    now = now or timezone.now()
    if not (user and password_reset_tokens.check_token(user, token)):
        return None
    return ResetRequest.objects.filter(user=user, token_hash=_sha256(token), used_at__isnull=True,
                                       created_at__gte=now - RESET_LINK_LIFETIME).first()


def short_code_request(code, now=None):
    now = now or timezone.now()
    return ResetRequest.objects.filter(short_code_hash=_sha256(code), used_at__isnull=True,
                                       created_at__gte=now - RESET_LINK_LIFETIME).exclude(short_token="").first()


def reset_limit_reached(user, now=None):
    """3 successful resets in any rolling 30 days. An admin can clear the count."""
    now = now or timezone.now()
    resets = ResetRequest.objects.filter(user=user, used_at__gte=now - RESET_LIMIT_WINDOW)
    cleared = Profile.objects.filter(user=user).values_list("reset_limit_cleared_at", flat=True).first()
    if cleared:
        resets = resets.filter(used_at__gt=cleared)
    return resets.count() >= RESET_LIMIT


def clear_login_failures(user):
    """Ends any lock. Who was locked and from where stays in the audit log."""
    LoginAttempt.objects.filter(username=login_key("", user), success=False).delete()


def needs_two_step(user, profile):
    return settings.ADMIN_TWO_STEP and profile.role == "admin"


def _two_step_hash(user, code):
    return salted_hmac("scholars.security.two_step", "%s:%s" % (user.pk, code), algorithm="sha256").hexdigest()


def two_step_wait_seconds(user, now=None):
    """Seconds until another code may be sent (0 = now)."""
    now = now or timezone.now()
    row = TwoStepCode.objects.filter(user=user).first()
    return max(0, math.ceil((row.sent_at + OTP_RESEND_COOLDOWN - now).total_seconds())) if row else 0


def new_two_step_code(user, now=None):
    """A fresh 6-digit code replacing the last one, or None while the 60-second wait is running."""
    if two_step_wait_seconds(user, now):
        return None
    code = "%06d" % secrets.randbelow(1000000)
    TwoStepCode.objects.update_or_create(user=user, defaults={
        "code_hash": _two_step_hash(user, code), "sent_at": now or timezone.now(), "attempts": 0,
    })
    return code


def check_two_step_code(user, code, now=None):
    """"ok", "wrong", "expired" or "spent" (5 wrong tries). A correct code works once."""
    now = now or timezone.now()
    row = TwoStepCode.objects.filter(user=user).first()
    if not row or now - row.sent_at > TWO_STEP_LIFETIME:
        return "expired"
    if row.attempts >= TWO_STEP_MAX_TRIES:
        return "spent"
    if secrets.compare_digest(row.code_hash, _two_step_hash(user, code)):
        row.delete()
        return "ok"
    TwoStepCode.objects.filter(pk=row.pk).update(attempts=F("attempts") + 1)
    return "wrong"


def _device_fingerprint(user):
    """Changes with the password, so a reset also ends every trusted device."""
    return salted_hmac("scholars.security.trusted_device", user.password, algorithm="sha256").hexdigest()


def trusted_device_cookie(user):
    return signing.dumps({"u": user.pk, "f": _device_fingerprint(user)}, salt=TRUSTED_DEVICE_SALT)


def is_trusted_device(request, user):
    value = request.COOKIES.get(TRUSTED_DEVICE_COOKIE)
    if not value:
        return False
    try:
        data = signing.loads(value, salt=TRUSTED_DEVICE_SALT, max_age=TRUSTED_DEVICE_DAYS * 24 * 3600)
    except signing.BadSignature:
        return False
    return data.get("u") == user.pk and secrets.compare_digest(str(data.get("f")), _device_fingerprint(user))


def mask_email(address):
    name, _, domain = address.partition("@")
    return "%s***@%s" % (name[:1], domain)


def aadhaar_hash(number, key=None):
    """HMAC-SHA256 of a 12-digit Aadhaar number with settings.AADHAAR_HMAC_KEY."""
    key = key if key is not None else settings.AADHAAR_HMAC_KEY
    return hmac.new(key.encode(), number.encode(), hashlib.sha256).hexdigest()


def aadhaar_masked(last4):
    return "XXXX-XXXX-%s" % (last4 or "????")
