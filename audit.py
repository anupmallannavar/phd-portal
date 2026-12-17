# Engine E2 – Database Management Systems (Appu): append-only audit log (NFR7).
from .models import AuditLog


def log_action(user, action, obj, details=""):
    """Record that `user` did `action` on `obj`, in the acting user's college."""
    profile = getattr(user, "profile", None)
    return AuditLog.objects.create(
        user=user, college=profile.college if profile else None, action=action,
        target_type=obj._meta.model_name, target_id=obj.pk, details=details,
    )


def log_event(action, details="", user=None, college=None, target=None):
    """Record a system or security event that may have no acting user or target object."""
    return AuditLog.objects.create(
        user=user, college=college, action=action,
        target_type=target._meta.model_name if target is not None else "",
        target_id=target.pk if target is not None else None, details=details,
    )
