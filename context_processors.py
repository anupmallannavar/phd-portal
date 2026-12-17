# Engine E4 – Data Structures & Algorithms (Anup): unread count for the header badge.
from .models import Application, Message, Scholar


def unread_messages(request):
    """Unread count for the header badge: one COUNT query on logged-in pages only."""
    user = getattr(request, "user", None)
    if not (user and user.is_authenticated):
        return {}
    return {"unread_messages": Message.objects.filter(recipient=user, is_read=False).count()}


def navigation(request):
    """What the navbar needs: the kind of user (admin, supervisor, scholar, candidate) and their labels."""
    user = getattr(request, "user", None)
    if not (user and user.is_authenticated):
        return {}
    profile = getattr(user, "profile", None)
    if not profile:
        return {"nav": {"kind": "none", "role": "No portal role", "campus": "",
                        "name": user.get_full_name() or user.username}}
    kind = profile.role
    if kind == "student":
        kind = "scholar" if Scholar.objects.filter(user=user).exists() else "candidate"
    nav = {"kind": kind, "role": kind.title(), "campus": profile.college.label,
           "name": user.get_full_name() or user.username}
    if kind == "admin":
        nav["awaiting_review"] = Application.objects.filter(college=profile.college, status="submitted").count()
    return {"nav": nav}
