# Engine E3 – Cryptography & Network Security (Appu): role-based access control.
from functools import wraps

from django.contrib.auth.decorators import login_required
from django.shortcuts import render


def forbidden(request, message):
    """A 403 page rendered with base.html (instead of a bare text response)."""
    return render(request, "403.html", {"message": message}, status=403)


def role_required(*roles, message="You are not allowed to open this page."):
    """Require a logged-in user whose Profile.role is one of `roles`; otherwise 403."""
    def decorator(view):
        @login_required
        @wraps(view)
        def wrapper(request, *args, **kwargs):
            profile = getattr(request.user, "profile", None)
            if not profile or profile.role not in roles:
                return forbidden(request, message)
            return view(request, *args, **kwargs)
        return wrapper
    return decorator
