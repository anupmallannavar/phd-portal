# Engine E4 – Data Structures & Algorithms (Anup): messaging rules and set-based recipient resolution.
"""Who may message whom (FR-10, FR-12) and message body rules. Every messaging view goes through here."""
from django.contrib.auth.models import User
from django.db.models import Q

from .models import Message, Scholar

MAX_BODY = 2000


def _profile(user):
    return getattr(user, "profile", None) if user else None


def is_candidate(user):
    """A student-role user with no Scholar record (an applicant): outside messaging."""
    profile = _profile(user)
    return bool(profile and profile.role == "student" and not Scholar.objects.filter(user=user).exists())


def can_message(sender, recipient):
    """
    - admin -> any active portal user of the same college (not candidates)
    - supervisor <-> their own scholars; supervisor -> admins of the college
    - scholar -> their supervisor, and replies to an admin who has messaged them
    - everything else (scholar <-> scholar, cross-college, candidates, inactive users) is blocked
    """
    if not sender or not recipient or sender.pk == recipient.pk:
        return False
    if not (sender.is_active and recipient.is_active):
        return False
    sp, rp = _profile(sender), _profile(recipient)
    if not sp or not rp or sp.college_id != rp.college_id:
        return False
    if is_candidate(sender) or is_candidate(recipient):
        return False
    if sp.role == "admin":
        return True
    if rp.role == "admin":
        if sp.role == "supervisor":
            return True
        return Message.objects.filter(sender=recipient, recipient=sender).exists()
    if sp.role == "supervisor" and rp.role == "student":
        return Scholar.objects.filter(user=recipient, supervisor=sender).exists()
    if sp.role == "student" and rp.role == "supervisor":
        return Scholar.objects.filter(user=sender, supervisor=recipient).exists()
    return False


def allowed_recipients(user):
    """Users `user` may start a conversation with (same rules as can_message)."""
    profile = _profile(user)
    if not profile or not user.is_active or is_candidate(user):
        return User.objects.none()
    same_college = User.objects.filter(is_active=True, profile__college=profile.college).exclude(pk=user.pk)
    if profile.role == "admin":
        users = same_college.exclude(profile__role="student", scholar__isnull=True)
    elif profile.role == "supervisor":
        users = same_college.filter(Q(profile__role="admin") | Q(scholar__supervisor=user))
    else:
        # a scholar: their supervisor (User.scholars is the supervisor side) and admins who wrote to them
        users = same_college.filter(
            Q(scholars__user=user) | Q(profile__role="admin", sent_messages__recipient=user)
        )
    return users.select_related("profile").distinct().order_by("profile__role", "first_name", "username")


def clean_body(text):
    """Returns (body, error)."""
    body = (text or "").strip()
    if not body:
        return body, "Write a message first."
    if len(body) > MAX_BODY:
        return body, "Messages can be at most %d characters (yours has %d)." % (MAX_BODY, len(body))
    return body, ""


def unique_recipients(users):
    """Set-based recipient resolution: a dict keyed by user id keeps each person once, O(n)."""
    return list({user.pk: user for user in users}.values())
