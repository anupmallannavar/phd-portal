# Engine E1 – Web Technologies (Ashok): cookie consent. No analytics or tracking cookies exist in this project.
"""Reads and writes the cookie_consent and last_campus cookies; every consent rule lives here."""
from django.conf import settings
from django.utils import timezone

CONSENT_COOKIE = "cookie_consent"
LAST_CAMPUS_COOKIE = "last_campus"
MAX_AGE = 180 * 24 * 60 * 60  # 180 days
ESSENTIAL = "essential"
PREFERENCES = "preferences"
ESSENTIAL_ONLY = {ESSENTIAL}
ALL_CATEGORIES = {ESSENTIAL, PREFERENCES}


def _set(response, name, value):
    response.set_cookie(name, value, max_age=MAX_AGE, samesite="Lax", httponly=True,
                        secure=settings.SESSION_COOKIE_SECURE)  # Secure whenever the site runs on HTTPS


def read_consent(request):
    """{"categories": set, "date": "YYYY-MM-DD"} from the cookie, or None if there is no valid choice yet."""
    choice, _, saved_on = request.COOKIES.get(CONSENT_COOKIE, "").partition("|")
    categories = set(choice.split(","))
    if ESSENTIAL not in categories or not categories <= ALL_CATEGORIES:
        return None
    return {"categories": categories, "date": saved_on}


def allows_preferences(request):
    consent = read_consent(request)
    return bool(consent and PREFERENCES in consent["categories"])


def parse_choice(post):
    """The categories chosen in a consent form, or None if the request is not valid."""
    consent = post.get("consent", "")
    if consent == "save":  # the settings form: its checkbox decides
        return ALL_CATEGORIES if post.get(PREFERENCES) else ESSENTIAL_ONLY
    categories = set(consent.split(","))
    return categories if ESSENTIAL in categories and categories <= ALL_CATEGORIES else None


def save_consent(request, response, categories):
    choice = ",".join(c for c in (ESSENTIAL, PREFERENCES) if c in categories)
    _set(response, CONSENT_COOKIE, "%s|%s" % (choice, timezone.localdate().isoformat()))
    if PREFERENCES not in categories and LAST_CAMPUS_COOKIE in request.COOKIES:
        response.delete_cookie(LAST_CAMPUS_COOKIE, samesite="Lax")


def last_campus_id(request):
    """The remembered campus id, only while preferences are allowed."""
    value = request.COOKIES.get(LAST_CAMPUS_COOKIE, "")
    return int(value) if value.isdigit() and allows_preferences(request) else None


def forget_campus_if_not_allowed(request, response):
    if LAST_CAMPUS_COOKIE in request.COOKIES and not allows_preferences(request):
        response.delete_cookie(LAST_CAMPUS_COOKIE, samesite="Lax")


def remember_campus(request, response, college):
    if allows_preferences(request):
        _set(response, LAST_CAMPUS_COOKIE, str(college.id))
    else:
        forget_campus_if_not_allowed(request, response)
