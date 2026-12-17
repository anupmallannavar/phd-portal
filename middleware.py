# Engine E3 – Cryptography & Network Security (Appu): forced change of temporary passwords.
from django.conf import settings
from django.shortcuts import redirect
from django.urls import reverse


class ForcePasswordChangeMiddleware:
    """While Profile.must_change_password is set, every page except change-password and logout redirects there."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated:
            profile = getattr(user, "profile", None)
            if profile and profile.must_change_password:
                allowed = (reverse("password_change"), reverse("logout"))
                if request.path not in allowed and not request.path.startswith(settings.STATIC_URL):
                    return redirect("password_change")
        return self.get_response(request)
