# Engine E5 – Design & Analysis of Algorithms (Anup): greedy reminder window (FR13).
"""FR-13: email + in-portal reminders for deadlines due within 7 days, at most once per 24 h."""
import logging
from datetime import timedelta

from django.core.mail import send_mail
from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from .models import Deadline, Message

logger = logging.getLogger(__name__)

WINDOW_DAYS = 7
REPEAT_AFTER = timedelta(hours=24)


def _not_recently_reminded(now):
    return Q(last_reminded_at__isnull=True) | Q(last_reminded_at__lte=now - REPEAT_AFTER)


def send_deadline_reminders(college=None, now=None):
    """Remind scholars of pending deadlines due today..today+7. Returns counts; safe to run repeatedly."""
    now = now or timezone.now()
    today = timezone.localdate(now)
    deadlines = (
        Deadline.objects.filter(is_done=False, due_date__gte=today, due_date__lte=today + timedelta(days=WINDOW_DAYS),
                                scholar__user__is_active=True)
        .filter(_not_recently_reminded(now))
        .select_related("scholar__user", "scholar__supervisor")
        .order_by("due_date", "id")
    )
    if college is not None:
        deadlines = deadlines.filter(scholar__user__profile__college=college)

    counts = {"reminders": 0, "emails": 0, "messages": 0, "no_email": 0, "failed": 0}
    for deadline in deadlines:
        scholar = deadline.scholar
        user, supervisor = scholar.user, scholar.supervisor
        days_left = (deadline.due_date - today).days
        when = "today" if days_left == 0 else "in %d day%s" % (days_left, "" if days_left == 1 else "s")
        text = 'Reminder: "%s" is due on %s (%s).' % (deadline.title, deadline.due_date.strftime("%d %b %Y"), when)
        portal_message = None
        with transaction.atomic():
            # Claim the deadline first so two overlapping runs cannot both remind it
            claimed = Deadline.objects.filter(pk=deadline.pk).filter(_not_recently_reminded(now)).update(
                last_reminded_at=now)
            if not claimed:
                continue
            if supervisor and supervisor.is_active:
                portal_message = Message.objects.create(sender=supervisor, recipient=user, body=text)

        # The email goes out after the commit, never while holding the database write lock
        if user.email:
            try:
                send_mail("Deadline reminder: %s" % deadline.title,
                          "Hello %s,\n\n%s\n\nLog in to the portal to see all your deadlines.\n"
                          % (user.get_full_name() or user.username, text),
                          None, [user.email])
            except Exception:
                logger.exception("Deadline reminder email failed (deadline %s); will retry next run", deadline.pk)
                with transaction.atomic():
                    Deadline.objects.filter(pk=deadline.pk, last_reminded_at=now).update(last_reminded_at=None)
                    if portal_message:
                        portal_message.delete()
                counts["failed"] += 1
                continue
            counts["emails"] += 1
        else:
            counts["no_email"] += 1
        if portal_message:
            counts["messages"] += 1
        counts["reminders"] += 1
    return counts


def _plural(n, word):
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


def summary(counts):
    text = "%s sent" % _plural(counts["reminders"], "reminder")
    if counts["reminders"]:
        text += " (%s, %s" % (_plural(counts["emails"], "email"), _plural(counts["messages"], "portal message"))
        if counts["no_email"]:
            text += ", %d with no email address" % counts["no_email"]
        text += ")"
    if counts.get("failed"):
        text += "; %s failed and will be retried" % _plural(counts["failed"], "email")
    return text
