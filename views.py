# Engine E1 – Web Technologies (Ashok): MVT views, session + CSRF forms, AJAX polling endpoints.
import csv
import json
import re
import secrets
from datetime import date, datetime, timedelta
from decimal import Decimal

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import authenticate, login, logout, update_session_auth_hash
from django.contrib.auth.forms import PasswordChangeForm, SetPasswordForm
from django.contrib.auth.password_validation import validate_password
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User
from django.contrib.auth.tokens import default_token_generator
from django.core.exceptions import ValidationError
from django.core.mail import send_mail
from django.core.paginator import Paginator
from django.core.validators import validate_email
from django.db import IntegrityError, transaction
from django.db.models import Case, Count, F, Max, Prefetch, Q, When
from django.http import FileResponse, Http404, HttpResponse, HttpResponseBadRequest, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.dateformat import format as format_date
from django.utils.encoding import force_bytes
from django.utils.text import slugify
from django.utils.http import url_has_allowed_host_and_scheme, urlsafe_base64_decode, urlsafe_base64_encode
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_POST

from .audit import log_action, log_event
from .campus import LOGO_PATH, campus_order, campus_page_context, login_page_context, photo_available, photo_key
from .cookies import (
    allows_preferences, forget_campus_if_not_allowed, last_campus_id, parse_choice, read_consent, remember_campus,
    save_consent,
)
from . import sms
from .messaging import allowed_recipients, can_message, clean_body, is_candidate, unique_recipients
from .notify import (
    deliver, send_lock_alerts, send_new_device, send_password_changed, send_reset_link, send_two_step_code,
)
from .reminders import send_deadline_reminders, summary as reminder_summary
from .search import application_user_ids, scholar_user_ids
from .security import (
    KEEP_SIGNED_IN, LOGIN_WINDOW, OTP_MAX_ATTEMPTS, aadhaar_hash, clear_login_failures, client_ip,
    TRUSTED_DEVICE_COOKIE, TRUSTED_DEVICE_DAYS, TWO_STEP_SESSION_LIFETIME, check_two_step_code, create_reset_request,
    describe_device, find_account, is_new_device, is_trusted_device, live_reset_request, login_key, mask_email, needs_two_step,
    new_two_step_code, reset_limit_reached, reset_request_allowed, short_code_request, trusted_device_cookie,
    two_step_wait_seconds, aadhaar_masked, broadcast_limit_error, password_reset_tokens, login_lock_details, login_lock_seconds, message_limit_error,
    otp_send_block, record_login,
)
from .decorators import forbidden, role_required
from .utils import STATUS_LABELS, deadline_status
from .workflow import can_move_application, check_stage_move, stage_options
from .forms import (
    active_supervisors,
    AcademicForm, ApproveForm, BroadcastForm, DeadlineForm, DeclarationForm, ScholarEditForm, SupervisorForm, ExaminationForm, ExemptionForm, PaymentForm, PersonalForm,
    ProfessionalForm, RejectForm,
)
from .models import (
    Application, ApplicationReview, AuditLog, Broadcast, CampusPhoto, College, Deadline, Message, Declaration, ExaminationDetails, ExemptionDetails, PersonalDetails,
    Payment, ProfessionalDetails, Profile, ProgressUpdate, ResetRequest, Scholar, UploadedDocument,
)

# ---------------------------------------------------------------
# College and role selection, login, logout
# ---------------------------------------------------------------

def _front_context(request):
    """What the dark first-page layout needs (first page and /cookies/)."""
    consent = read_consent(request)
    return {
        "year": timezone.localdate().year,
        "logo": LOGO_PATH if photo_available(LOGO_PATH) else "",
        "consent": consent,
        "preferences_allowed": allows_preferences(request),
    }


def choose_college(request):
    last_campus = last_campus_id(request)
    cards = [
        {"label": c.label, "url": reverse("campus_page", args=[c.id]), "key": photo_key(c.photo),
         "photo": c.photo if photo_available(c.photo) else "", "last_visited": c.id == last_campus}
        for c in sorted(College.objects.all(), key=campus_order)
    ]
    context = _front_context(request)
    response = render(request, "scholars/college.html", dict(
        context, cards=cards, show_banner=context["consent"] is None,
    ))
    forget_campus_if_not_allowed(request, response)
    return response


def cookie_policy(request):
    return render(request, "scholars/cookies.html", _front_context(request))


@require_POST
def cookie_consent(request):
    """Saves the visitor's cookie choice. JavaScript gets JSON; plain form posts are redirected back."""
    categories = parse_choice(request.POST)
    if categories is None:
        return HttpResponseBadRequest("Unknown cookie choice.")
    if request.headers.get("X-Requested-With") == "fetch":
        response = JsonResponse({"preferences": "preferences" in categories})
    else:
        target = request.POST.get("next", "")
        if not url_has_allowed_host_and_scheme(target, allowed_hosts={request.get_host()},
                                               require_https=request.is_secure()):
            target = reverse("choose_college")
        messages.success(request, "Your cookie choices have been saved.")
        response = redirect(target)
    save_consent(request, response, categories)
    return response


def campus_page(request, college_id):
    college = get_object_or_404(
        College.objects.select_related("campus_profile").prefetch_related("photos"), pk=college_id
    )
    context = _front_context(request)
    response = render(request, "scholars/campus_page.html", dict(
        context, **campus_page_context(college), show_banner=context["consent"] is None,
    ))
    remember_campus(request, response, college)
    return response


def campus_photo(request, photo_id):
    """Campus photos are public, unlike the rest of the private media folder."""
    photo = get_object_or_404(CampusPhoto, pk=photo_id)
    response = FileResponse(photo.image.open("rb"))
    response["Cache-Control"] = "public, max-age=86400"
    return response


def choose_role(request, college_id):
    """The old role-choice URL: the choice now lives on the campus page."""
    return redirect("campus_page", college_id=college_id)


def old_login_url(request, college_id, role):
    return redirect("login", college_id=college_id, role=role)


LOGIN_ERROR = "Incorrect username or password"
TWO_STEP_SESSION = "two_step_pending"


def _lock_started(request, account, college, role_title, ip):
    """One audit entry and one set of alerts per lock. Unknown usernames get the same page but no email."""
    device = describe_device(request.META.get("HTTP_USER_AGENT"))
    profile = getattr(account, "profile", None) if account else None
    home = profile.college if profile else college  # the account's own admins, whichever campus was tried
    if account and AuditLog.objects.filter(action="login.locked", target_type="user", target_id=account.pk,
                                           created_at__gte=timezone.now() - LOGIN_WINDOW).exists():
        return
    who = account.username if account else "unknown username"  # typed text can be a mistyped password
    log_event("login.locked", "%s, tried as %s at %s, ip %s, %s" % (who, role_title, college.label, ip, device),
              college=home, target=account)
    if account:
        send_lock_alerts(account, home, college.label, role_title, ip, device,
                         request.build_absolute_uri(reverse("password_forgot")))


def _finish_login(request, user, keep_signed_in):
    """The one place a portal sign-in completes. A success also ends the failure count."""
    key, ip = login_key("", user), client_ip(request)
    device = describe_device(request.META.get("HTTP_USER_AGENT"))
    new_device = is_new_device(key, device) and not is_trusted_device(request, user)
    previous_at = user.last_login  # login() overwrites it
    record_login(key, ip, success=True, device=device)
    login(request, user)
    # Unticked: the cookie ends with the browser, and the 30-minute idle limit still applies.
    # Ticked: a fixed 14 days from now, however often the session is used.
    request.session.set_expiry(KEEP_SIGNED_IN if keep_signed_in else 0)
    profile = user.profile
    Profile.objects.filter(pk=profile.pk).update(
        previous_login_at=previous_at, previous_login_device=profile.last_login_device,
        last_login_ip=ip, last_login_device=device,
    )
    if new_device:
        send_new_device(user, device, ip, request.build_absolute_uri(reverse("password_forgot")))
    return redirect("dashboard")


def _start_two_step(request, user, keep_signed_in, college, role, context):
    """The password was right, but nobody is signed in until the emailed code is right too."""
    if not user.email:
        log_event("login.two_step_no_email", user.username, college=college, target=user)
        return render(request, "scholars/login.html", dict(
            context, error="This admin account has no email address, so a sign-in code can't be sent. Ask your "
                           "system administrator to add one in the Django admin site, then try again."))
    request.session.cycle_key()
    request.session[TWO_STEP_SESSION] = {
        "user": user.pk, "password": user.get_session_auth_hash(), "keep": keep_signed_in,
        "college": college.pk, "role": role, "started": timezone.now().isoformat(),
    }
    code = new_two_step_code(user)
    if code:
        send_two_step_code(user, code)
    return redirect("two_step")


def _pending_two_step(request):
    """(pending session data, user) while the password step is still good, otherwise (None, None)."""
    pending = request.session.get(TWO_STEP_SESSION)
    if not pending:
        return None, None
    user = User.objects.filter(pk=pending["user"], is_active=True).first()
    started = datetime.fromisoformat(pending["started"])
    if not user or timezone.now() - started > TWO_STEP_SESSION_LIFETIME \
            or not secrets.compare_digest(pending["password"], user.get_session_auth_hash()):
        del request.session[TWO_STEP_SESSION]
        return None, None
    return pending, user


@sensitive_post_parameters("code")
@never_cache
def two_step(request):
    pending, user = _pending_two_step(request)
    if not pending:
        messages.info(request, "Your sign-in has expired. Please sign in again.")
        return redirect("choose_college")
    college = get_object_or_404(College, pk=pending["college"])
    context = dict(_front_context(request), **login_page_context(college, pending["role"]),
                   masked_email=mask_email(user.email), error="", notice="", wait=two_step_wait_seconds(user))
    key, ip = login_key("", user), client_ip(request)
    locked = login_lock_seconds(key)  # a lock from wrong codes or passwords stops this page too
    if locked:
        del request.session[TWO_STEP_SESSION]
        return render(request, "scholars/two_step.html", dict(context, lock=login_lock_details(locked)))
    if request.method == "POST":
        if "resend" in request.POST:
            code = new_two_step_code(user)
            if code:
                send_two_step_code(user, code)
                context["notice"] = "We've sent a new code."
            else:
                context["error"] = "Please wait a little before asking for another code."
            context["wait"] = two_step_wait_seconds(user)
            return render(request, "scholars/two_step.html", context)
        trust = bool(request.POST.get("trust_device"))
        result = check_two_step_code(user, request.POST.get("code", "").strip())
        if result == "ok":
            del request.session[TWO_STEP_SESSION]
            response = _finish_login(request, user, pending["keep"])
            if trust:
                response.set_cookie(TRUSTED_DEVICE_COOKIE, trusted_device_cookie(user), httponly=True, samesite="Lax",
                                    max_age=TRUSTED_DEVICE_DAYS * 24 * 3600, secure=settings.SESSION_COOKIE_SECURE)
            return response
        if result == "wrong":
            record_login(key, ip, success=False)
            locked = login_lock_seconds(key)
            if locked:
                del request.session[TWO_STEP_SESSION]
                _lock_started(request, user, college, context["role_title"], ip)
                return render(request, "scholars/two_step.html", dict(context, lock=login_lock_details(locked)))
        context["error"] = {"wrong": "That code isn't right.", "expired": "That code has expired. Ask for a new one.",
                            "spent": "Too many wrong codes. Ask for a new one."}[result]
    return render(request, "scholars/two_step.html", context)


@sensitive_post_parameters("password")
@never_cache
def login_view(request, college_id, role):
    college = get_object_or_404(College, pk=college_id)
    if role not in dict(Profile.ROLES):
        return redirect("choose_college")
    context = dict(_front_context(request), **login_page_context(college, role), error="", typed="", keep_signed_in=False)
    if request.method == "POST":
        identifier = request.POST.get("username", "").strip()
        password = request.POST.get("password", "")
        keep_signed_in = bool(request.POST.get("keep_signed_in"))
        context.update(typed=identifier, keep_signed_in=keep_signed_in)
        account = find_account(identifier, college, role)
        key, ip = login_key(identifier, account), client_ip(request)
        locked = login_lock_seconds(key)
        if locked:
            return render(request, "scholars/login.html", dict(context, lock=login_lock_details(locked)))
        # Always runs the password hasher, even for an unknown name, so timing doesn't reveal which names exist
        user = authenticate(request, username=account.username if account else identifier, password=password)
        profile = getattr(user, "profile", None) if user else None
        if profile and profile.role == role and profile.college_id == college.id:
            if needs_two_step(user, profile) and not is_trusted_device(request, user):
                return _start_two_step(request, user, keep_signed_in, college, role, context)
            return _finish_login(request, user, keep_signed_in)
        record_login(key, ip, success=False)
        locked = login_lock_seconds(key)
        if locked:
            _lock_started(request, account, college, context["role_title"], ip)
            return render(request, "scholars/login.html", dict(context, lock=login_lock_details(locked)))

        # Only someone who gave the right password learns that the account is waiting or disabled
        error = LOGIN_ERROR
        if account and not account.is_active and account.check_password(password):
            if Application.objects.filter(user=account).exists():
                error = "Your account is not activated yet. Use the activation link sent to your email."
            else:
                error = "Account is disabled, contact admin."
        context["error"] = error
    return render(request, "scholars/login.html", context)


@require_POST
def logout_view(request):
    logout(request)
    messages.info(request, "You have signed out.")
    return redirect("choose_college")


# ---------------------------------------------------------------
# Dashboards
# ---------------------------------------------------------------

@login_required
def dashboard(request):
    profile = getattr(request.user, "profile", None)

    today = timezone.localdate()
    if profile and profile.role == "supervisor":
        rows = _scholar_rows(Scholar.objects.filter(supervisor=request.user), today)
        return render(request, "scholars/supervisor_dashboard.html", {
            "profile": profile, "rows": rows,
            "overdue_count": sum(r["overdue"] for r in rows), "soon_count": sum(r["soon"] for r in rows),
        })

    if profile and profile.role == "student":
        scholar = Scholar.objects.filter(user=request.user).select_related("supervisor", "application").first()
        application = getattr(request.user, "application", None)
        deadlines = list(scholar.deadlines.all()) if scholar else []
        return render(request, "scholars/student_dashboard.html", {
            "profile": profile,
            "scholar": scholar,
            "pending": _pending_with_status(deadlines, today),
            "done": [d for d in deadlines if d.is_done],
            "updates": scholar.updates.select_related("updated_by") if scholar else [],
            "application": application,
            "review": application.reviews.first() if application else None,
        })

    if not profile or profile.role != "admin":
        ctx = {
            "title": "No portal role",
            "text": "This account has no portal role assigned.",
        }
        if request.user.is_superuser:
            ctx.update({"link": reverse("admin:index"), "link_text": "Go to the admin panel"})
        return render(request, "scholars/message.html", ctx)

    stage = request.GET.get("stage", "")
    due = request.GET.get("due", "")
    query = request.GET.get("q", "").strip()
    all_rows = _scholar_rows(Scholar.objects.filter(user__profile__college=profile.college), today)
    stage_counts = {key: 0 for key, _ in Scholar.STAGES}
    for r in all_rows:
        stage_counts[r["scholar"].stage] = stage_counts.get(r["scholar"].stage, 0) + 1

    return render(request, "scholars/admin_dashboard.html", {
        "awaiting_review": Application.objects.filter(college=profile.college, status="submitted").count(),
        "profile": profile, "rows": _filter_rows(all_rows, stage, due, query),
        "stages": Scholar.STAGES, "current_stage": stage, "current_due": due, "query": query,
        "stage_cards": [(key, label, stage_counts[key]) for key, label in Scholar.STAGES],
        "overdue_count": sum(r["overdue"] for r in all_rows),
        "soon_count": sum(r["soon"] for r in all_rows),
        "filter_label": dict(Scholar.STAGES).get(stage) or {"overdue": "Overdue deadlines",
                                                             "soon": "Due within 7 days"}.get(due, ""),
    })


@role_required("admin", message="Only the admin can export reports.")
def export_scholars(request):
    """CSV of the admin dashboard table, with the same stage / due filters."""
    profile = request.user.profile
    today = timezone.localdate()
    stage, due = request.GET.get("stage", ""), request.GET.get("due", "")
    rows = _filter_rows(_scholar_rows(Scholar.objects.filter(user__profile__college=profile.college), today),
                        stage, due, request.GET.get("q", "").strip())

    response = HttpResponse(content_type="text/csv; charset=utf-8")
    response["Content-Disposition"] = 'attachment; filename="%s-scholars-%s.csv"' % (
        slugify(profile.college.name), today.strftime("%Y%m%d"))
    response.write("\ufeff")  # BOM so Excel reads UTF-8 correctly
    writer = csv.writer(response)
    writer.writerow(["Registration no.", "Name", "Supervisor", "Semester", "Stage", "Next deadline", "Status"])
    for r in rows:
        s, nxt = r["scholar"], r["next"]
        writer.writerow([
            s.registration_number, _user_name(s.user), _user_name(s.supervisor) if s.supervisor else "",
            s.current_semester, s.get_stage_display(),
            "%s (%s)" % (nxt.title, nxt.due_date.isoformat()) if nxt else "", r["label"],
        ])
    filters = ", ".join(f for f in (dict(Scholar.STAGES).get(stage, ""), due if due in ("overdue", "soon") else "") if f)
    log_action(request.user, "report.export", profile.college,
               "Scholars CSV, %d rows%s" % (len(rows), "; filter: %s" % filters if filters else ""))
    return response


def _scholar_rows(scholars, today):
    """One row per scholar with the next pending deadline and deadline counts (fixed number of queries)."""
    scholars = scholars.select_related("user", "supervisor").prefetch_related(
        Prefetch("deadlines", queryset=Deadline.objects.filter(is_done=False), to_attr="pending_deadlines")
    )
    rows = []
    for s in scholars:
        states = [deadline_status(d.due_date, today) for d in s.pending_deadlines]
        state = states[0] if states else ""
        rows.append({
            "scholar": s, "next": s.pending_deadlines[0] if states else None,
            "state": state, "label": STATUS_LABELS.get(state, ""),
            "overdue": states.count("overdue"), "soon": states.count("soon"),
        })
    return rows


def _pending_with_status(deadlines, today):
    """(deadline, state, label) for each pending deadline."""
    result = []
    for d in deadlines:
        if not d.is_done:
            state = deadline_status(d.due_date, today)
            result.append((d, state, STATUS_LABELS[state]))
    return result


def _filter_rows(rows, stage, due, query=""):
    if stage:
        rows = [r for r in rows if r["scholar"].stage == stage]
    if due in ("overdue", "soon"):
        rows = [r for r in rows if r[due]]
    if query:
        matches = scholar_user_ids(query)  # hash-set membership: O(1) per row
        rows = [r for r in rows if r["scholar"].user_id in matches]
    return rows


# ---------------------------------------------------------------
# Progress update (supervisor and admin)
# ---------------------------------------------------------------

def _user_name(user):
    return (user.get_full_name() or user.username) if user else "-"


def _scholar_name(scholar):
    return "%s (%s)" % (_user_name(scholar.user), scholar.registration_number)


SCHOLAR_FORBIDDEN = "You are not allowed to update this scholar."


def _scholar_for(request, scholar_id):
    """The scholar if the user is its supervisor or a same-college admin, else None (-> 403)."""
    profile = request.user.profile
    scholar = get_object_or_404(Scholar.objects.select_related("user", "supervisor", "application"), pk=scholar_id)
    if profile.role == "supervisor":
        allowed = scholar.supervisor_id == request.user.id
    else:
        allowed = Profile.objects.filter(user=scholar.user, college=profile.college).exists()
    return scholar if allowed else None


def _deadline_desc(deadline):
    return "%s (due %s)" % (deadline.title, deadline.due_date.strftime("%d %b %Y"))


@role_required("supervisor", "admin", message=SCHOLAR_FORBIDDEN)
def update_stage(request, scholar_id):
    """Scholar detail page: details, stage update, deadlines and history."""
    profile = request.user.profile
    scholar = _scholar_for(request, scholar_id)
    if not scholar:
        return forbidden(request, SCHOLAR_FORBIDDEN)

    error, typed_remark = "", ""
    deadline_form = DeadlineForm()
    if request.method == "POST":
        action = request.POST.get("action", "stage")
        if action == "add_deadline":
            deadline_form = DeadlineForm(request.POST)
            if deadline_form.is_valid():
                with transaction.atomic():
                    deadline = deadline_form.save(commit=False)
                    deadline.scholar = scholar
                    deadline.created_by = request.user
                    deadline.save()
                    log_action(request.user, "deadline.create", deadline,
                               "%s for %s" % (_deadline_desc(deadline), _scholar_name(scholar)))
                messages.success(request, "Deadline added.")
                return redirect("update_stage", scholar_id=scholar.id)
        else:
            stage = request.POST.get("stage", "")
            remark = request.POST.get("remark", "").strip()
            typed_remark = remark
            labels = dict(Scholar.STAGES)
            with transaction.atomic():
                locked = Scholar.objects.select_for_update().select_related("user").get(pk=scholar.pk)
                old_stage = locked.stage
                error = check_stage_move(locked.stage, stage, remark, labels)
                if not error:
                    old = locked.get_stage_display()
                    locked.stage = stage
                    locked.save(update_fields=["stage"])
                    ProgressUpdate.objects.create(
                        scholar=locked, stage=stage, remark=remark, updated_by=request.user
                    )
                    log_action(request.user, "stage.update", locked, "%s: %s → %s%s" % (
                        _scholar_name(locked), old, locked.get_stage_display(),
                        "; remark: %s" % remark if remark else ""))
            if not error:
                messages.success(request, "Stage updated to %s." % labels[stage]
                                 if stage != old_stage else "Progress note saved.")
                return redirect("update_stage", scholar_id=scholar.id)
            scholar.refresh_from_db(fields=["stage"])

    today = timezone.localdate()
    deadlines = list(scholar.deadlines.select_related("done_by"))
    pending = _pending_with_status(deadlines, today)
    return render(request, "scholars/update_stage.html", {
        "profile": profile,
        "scholar": scholar,
        "stage_options": stage_options(scholar.stage, dict(Scholar.STAGES)),
        "typed_remark": typed_remark,
        "updates": scholar.updates.select_related("updated_by"),
        "error": error,
        "deadline_form": deadline_form,
        "pending": pending,
        "done": [d for d in deadlines if d.is_done],
        "is_admin": profile.role == "admin",
    })


def _scholar_deadline(request, scholar_id, deadline_id):
    scholar = _scholar_for(request, scholar_id)
    if not scholar:
        return None, None
    return scholar, get_object_or_404(Deadline, pk=deadline_id, scholar=scholar)


@require_POST
@role_required("supervisor", "admin", message=SCHOLAR_FORBIDDEN)
def deadline_done(request, scholar_id, deadline_id):
    scholar, deadline = _scholar_deadline(request, scholar_id, deadline_id)
    if not scholar:
        return forbidden(request, SCHOLAR_FORBIDDEN)
    done = request.POST.get("done") != "0"
    if deadline.is_done != done:
        with transaction.atomic():
            deadline.is_done = done
            deadline.done_at = timezone.now() if done else None
            deadline.done_by = request.user if done else None
            deadline.save(update_fields=["is_done", "done_at", "done_by"])
            log_action(request.user, "deadline.done" if done else "deadline.undo", deadline,
                       "%s for %s" % (_deadline_desc(deadline), _scholar_name(scholar)))
        messages.success(request, "Deadline marked done." if done else "Deadline moved back to pending.")
    return redirect("update_stage", scholar_id=scholar.id)


@role_required("supervisor", "admin", message=SCHOLAR_FORBIDDEN)
def deadline_edit(request, scholar_id, deadline_id):
    scholar, deadline = _scholar_deadline(request, scholar_id, deadline_id)
    if not scholar:
        return forbidden(request, SCHOLAR_FORBIDDEN)
    if deadline.is_done:
        return redirect("update_stage", scholar_id=scholar.id)
    old_title, old_due = deadline.title, deadline.due_date
    form = DeadlineForm(request.POST or None, instance=deadline)
    if request.method == "POST" and form.is_valid():
        changes = []
        if form.cleaned_data["title"] != old_title:
            changes.append("title: %s → %s" % (old_title, form.cleaned_data["title"]))
        if form.cleaned_data["due_date"] != old_due:
            changes.append("due: %s → %s" % (old_due.strftime("%d %b %Y"),
                                             form.cleaned_data["due_date"].strftime("%d %b %Y")))
        if changes:
            with transaction.atomic():
                form.save()
                log_action(request.user, "deadline.edit", deadline,
                           "%s: %s" % (_scholar_name(scholar), "; ".join(changes)))
            messages.success(request, "Deadline updated.")
        else:
            messages.info(request, "No changes to save.")
        return redirect("update_stage", scholar_id=scholar.id)
    return render(request, "scholars/deadline_form.html", {"scholar": scholar, "deadline": deadline, "form": form})


@role_required("admin", message="Only the admin can delete deadlines.")
def deadline_delete(request, scholar_id, deadline_id):
    scholar, deadline = _scholar_deadline(request, scholar_id, deadline_id)
    if not scholar:
        return forbidden(request, SCHOLAR_FORBIDDEN)
    if request.method == "POST":
        with transaction.atomic():
            log_action(request.user, "deadline.delete", deadline,
                       "%s for %s" % (_deadline_desc(deadline), _scholar_name(scholar)))
            deadline.delete()
        messages.success(request, "Deadline deleted.")
        return redirect("update_stage", scholar_id=scholar.id)
    return render(request, "scholars/deadline_delete.html", {"scholar": scholar, "deadline": deadline})


def _short(value):
    text = "-" if value in (None, "") else str(value)
    return text if len(text) <= 60 else text[:57] + "..."


def _mask_mobile(number):
    return "******%s" % number[-4:] if number else ""


def _changes(pairs):
    """'label: old → new' for each (label, old, new) that differs."""
    return ["%s: %s → %s" % (label, _short(old), _short(new)) for label, old, new in pairs if old != new]


@role_required("admin", message="Only the admin can edit scholar records.")
def scholar_edit(request, scholar_id):
    scholar = _scholar_for(request, scholar_id)
    if not scholar:
        return forbidden(request, SCHOLAR_FORBIDDEN)
    user = scholar.user
    college = request.user.profile.college
    initial = {
        "first_name": user.first_name, "last_name": user.last_name, "email": user.email,
        "registration_number": scholar.registration_number, "current_semester": scholar.current_semester,
        "research_topic": scholar.research_topic, "supervisor": scholar.supervisor,
        "joined_on": scholar.joined_on, "mobile": user.profile.mobile,
    }
    form = ScholarEditForm(request.POST or None, initial=initial, scholar=scholar, college=college)
    if request.method == "POST" and form.is_valid():
        d = form.cleaned_data
        changes = _changes([
            ("first name", user.first_name, d["first_name"]),
            ("last name", user.last_name, d["last_name"]),
            ("email", user.email, d["email"]),
            ("registration no.", scholar.registration_number, d["registration_number"]),
            ("semester", scholar.current_semester, d["current_semester"]),
            ("topic", scholar.research_topic, d["research_topic"]),
            ("supervisor", _user_name(scholar.supervisor) if scholar.supervisor else None,
             _user_name(d["supervisor"]) if d["supervisor"] else None),
            ("joined on", scholar.joined_on, d["joined_on"]),
            ("mobile", _mask_mobile(user.profile.mobile), _mask_mobile(d["mobile"])),
        ])
        if changes:
            with transaction.atomic():
                user.first_name, user.last_name, user.email = d["first_name"], d["last_name"], d["email"]
                user.save(update_fields=["first_name", "last_name", "email"])
                scholar.registration_number = d["registration_number"]
                scholar.current_semester = d["current_semester"]
                scholar.research_topic = d["research_topic"]
                scholar.supervisor = d["supervisor"]
                scholar.joined_on = d["joined_on"]
                scholar.save()
                Profile.objects.filter(user=user).update(mobile=d["mobile"])
                log_action(request.user, "scholar.edit", scholar,
                           "%s: %s" % (_scholar_name(scholar), "; ".join(changes)))
            messages.success(request, "Scholar record updated.")
        else:
            messages.info(request, "No changes to save.")
        return redirect("update_stage", scholar_id=scholar.id)
    return render(request, "scholars/scholar_edit.html", {
        "scholar": scholar, "form": form, "reset_limited_user": user if reset_limit_reached(user) else None,
    })


# ---------------------------------------------------------------
# Admin: supervisors
# ---------------------------------------------------------------

def _college_supervisor(request, user_id):
    """The supervisor if they belong to the admin's college, else None (-> 403)."""
    supervisor = get_object_or_404(User.objects.select_related("profile"), pk=user_id, profile__role="supervisor")
    return supervisor if supervisor.profile.college_id == request.user.profile.college_id else None


SUPERVISOR_FORBIDDEN = "This supervisor belongs to another college."


@role_required("admin", message="Only the admin can manage supervisors.")
def supervisor_list(request):
    college = request.user.profile.college
    supervisors = (
        User.objects.filter(profile__role="supervisor", profile__college=college)
        .annotate(scholar_count=Count("scholars"))
        .order_by("-is_active", "first_name", "username")
    )
    return render(request, "scholars/supervisor_list.html", {"college": college, "supervisors": supervisors})


@role_required("admin", message="Only the admin can manage supervisors.")
def supervisor_add(request):
    college = request.user.profile.college
    form = SupervisorForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        d = form.cleaned_data
        with transaction.atomic():
            user = User.objects.create_user(
                username=d["username"], password=d["password"], email=d["email"],
                first_name=d["first_name"], last_name=d["last_name"],
            )
            Profile.objects.create(user=user, role="supervisor", college=college, must_change_password=True,
                                   mobile=d["mobile"])
            log_action(request.user, "supervisor.create", user, "%s (%s)" % (_user_name(user), user.username))
        messages.success(request, "Supervisor %s added." % _user_name(user))
        return redirect("supervisor_list")
    return render(request, "scholars/supervisor_form.html", {"form": form, "title": "Add supervisor"})


@role_required("admin", message="Only the admin can manage supervisors.")
def supervisor_edit(request, user_id):
    supervisor = _college_supervisor(request, user_id)
    if not supervisor:
        return forbidden(request, SUPERVISOR_FORBIDDEN)
    initial = {"first_name": supervisor.first_name, "last_name": supervisor.last_name, "email": supervisor.email,
               "mobile": supervisor.profile.mobile}
    form = SupervisorForm(request.POST or None, initial=initial, editing=True)
    if request.method == "POST" and form.is_valid():
        d = form.cleaned_data
        changes = _changes([
            ("first name", supervisor.first_name, d["first_name"]),
            ("last name", supervisor.last_name, d["last_name"]),
            ("email", supervisor.email, d["email"]),
            ("mobile", _mask_mobile(supervisor.profile.mobile), _mask_mobile(d["mobile"])),
        ])
        if changes:
            with transaction.atomic():
                supervisor.first_name, supervisor.last_name, supervisor.email = (
                    d["first_name"], d["last_name"], d["email"])
                supervisor.save(update_fields=["first_name", "last_name", "email"])
                Profile.objects.filter(user=supervisor).update(mobile=d["mobile"])
                log_action(request.user, "supervisor.edit", supervisor,
                           "%s: %s" % (supervisor.username, "; ".join(changes)))
            messages.success(request, "Supervisor updated.")
        else:
            messages.info(request, "No changes to save.")
        return redirect("supervisor_list")
    return render(request, "scholars/supervisor_form.html", {
        "form": form, "title": "Edit supervisor", "supervisor": supervisor,
        "reset_limited_user": supervisor if reset_limit_reached(supervisor) else None,
    })


@require_POST
@role_required("admin", message="Only the admin can manage supervisors.")
def supervisor_toggle(request, user_id):
    supervisor = _college_supervisor(request, user_id)
    if not supervisor:
        return forbidden(request, SUPERVISOR_FORBIDDEN)
    activate = request.POST.get("active") == "1"
    if activate == supervisor.is_active:
        return redirect("supervisor_list")
    if not activate:
        count = Scholar.objects.filter(supervisor=supervisor).count()
        if count:
            messages.error(request, "%s still supervises %d scholar%s. Reassign them before deactivating." % (
                _user_name(supervisor), count, "" if count == 1 else "s"))
            return redirect("supervisor_list")
    with transaction.atomic():
        supervisor.is_active = activate
        supervisor.save(update_fields=["is_active"])
        log_action(request.user, "supervisor.activate" if activate else "supervisor.deactivate", supervisor,
                   "%s (%s)" % (_user_name(supervisor), supervisor.username))
    messages.success(request, "%s %s." % (_user_name(supervisor), "activated" if activate else "deactivated"))
    return redirect("supervisor_list")


# ---------------------------------------------------------------
# Admin: add scholar
# ---------------------------------------------------------------

@role_required("admin", message="Only the admin can add scholars.")
def add_scholar(request):
    profile = request.user.profile

    supervisors = active_supervisors(profile.college)
    error = ""
    values = {}
    if request.method == "POST":
        values = request.POST
        username = request.POST.get("username", "").strip()
        first = request.POST.get("first_name", "").strip()
        last = request.POST.get("last_name", "").strip()
        reg = request.POST.get("registration_number", "").strip()
        topic = request.POST.get("research_topic", "").strip()
        password = request.POST.get("password", "")
        try:
            semester = int(request.POST.get("semester", "1"))
        except ValueError:
            semester = 0
        supervisor_id = request.POST.get("supervisor", "")
        supervisor = supervisors.filter(pk=supervisor_id).first() if supervisor_id else None

        if not (username and first and reg and password):
            error = "Username, first name, registration number and temporary password are required."
        elif semester < 1:
            error = "Semester must be 1 or more."
        elif _password_problems(password, User(username=username, first_name=first, last_name=last)):
            error = _password_problems(password, User(username=username, first_name=first, last_name=last))
        elif User.objects.filter(username=username).exists():
            error = "That username is already taken."
        elif Scholar.objects.filter(registration_number=reg).exists():
            error = "That registration number already exists."
        else:
            with transaction.atomic():
                user = User.objects.create_user(
                    username=username, password=password,
                    first_name=first, last_name=last,
                )
                Profile.objects.create(user=user, role="student", college=profile.college,
                                       must_change_password=True)
                scholar = Scholar.objects.create(
                    user=user, supervisor=supervisor, registration_number=reg,
                    current_semester=semester, research_topic=topic,
                )
                log_action(request.user, "scholar.create", scholar, _scholar_name(scholar))
            messages.success(request, "Scholar %s added." % _user_name(user))
            return redirect("dashboard")

    return render(request, "scholars/add_scholar.html", {
        "profile": profile, "supervisors": supervisors, "error": error, "values": values,
    })


# ---------------------------------------------------------------
# Candidate registration: form, email activation link, OTP
# ---------------------------------------------------------------

def password_ok(p):
    return len(p) >= 8 and re.search(r"[A-Z]", p) and re.search(r"[a-z]", p) and re.search(r"\d", p)


def _password_problems(password, user):
    """Django's AUTH_PASSWORD_VALIDATORS as one message ("" if the password is acceptable)."""
    try:
        validate_password(password, user=user)
    except ValidationError as e:
        return " ".join(e.messages)
    return ""


def _send_otp(application):
    """Send a new OTP unless the cooldown or hourly limit blocks it. Returns an error message or ""."""
    now = timezone.now()
    blocked = otp_send_block(application, now)
    if blocked:
        return blocked
    if not application.otp_window_start or now - application.otp_window_start >= timedelta(hours=1):
        application.otp_window_start, application.otp_sends = now, 0
    otp = "%06d" % secrets.randbelow(1000000)
    application.otp_code = otp
    application.otp_created = now
    application.otp_attempts = 0
    application.otp_sends += 1
    application.save()
    number, text = application.mobile, "KLE PhD Portal: your OTP is %s." % otp
    deliver(lambda: sms.send_sms(number, text))


def register(request, college_id):
    college = get_object_or_404(College, pk=college_id)
    error = ""
    values = request.POST if request.method == "POST" else {}
    if request.method == "POST":
        reg_type = request.POST.get("registration_type", "")
        full_name = " ".join(request.POST.get("full_name", "").split())
        aadhaar = request.POST.get("aadhaar", "").strip()
        mobile = request.POST.get("mobile", "").strip()
        email = request.POST.get("email", "").strip().lower()
        prog_type = request.POST.get("programme_type", "")
        prog_applied = request.POST.get("programme_applied", "")
        password = request.POST.get("password", "")
        confirm = request.POST.get("confirm_password", "")
        try:
            validate_email(email)
            email_ok = True
        except ValidationError:
            email_ok = False

        if (reg_type not in dict(Application.REG_TYPES)
                or prog_type not in dict(Application.PROGRAMME_TYPES)
                or prog_applied not in dict(Application.PROGRAMMES)):
            error = "Please choose the registration type, programme type and programme."
        elif not full_name:
            error = "Enter your full name."
        elif not re.fullmatch(r"\d{12}", aadhaar):
            error = "Aadhaar number must be 12 digits (use a dummy number while testing)."
        elif not re.fullmatch(r"\d{10}", mobile):
            error = "Mobile number must be 10 digits."
        elif not email_ok:
            error = "Enter a valid email address."
        elif not password_ok(password):
            error = "Password needs at least 8 characters with one uppercase letter, one lowercase letter and one number."
        elif password != confirm:
            error = "Passwords do not match."
        elif _password_problems(password, User(username=email, email=email, first_name=full_name)):
            error = _password_problems(password, User(username=email, email=email, first_name=full_name))
        elif User.objects.filter(username=email).exists():
            error = "This email is already registered."
        elif Application.objects.filter(aadhaar_hash=aadhaar_hash(aadhaar)).exists():
            error = "An application with this Aadhaar number already exists."
        else:
            first, _, last = full_name.partition(" ")
            with transaction.atomic():
                user = User.objects.create_user(
                    username=email, email=email, password=password,
                    first_name=first, last_name=last, is_active=False,
                )
                Profile.objects.create(user=user, role="student", college=college, mobile=mobile)
                application = Application.objects.create(
                    user=user, college=college,
                    registration_id="RS%d%02d%05d" % (timezone.localdate().year, college.id, user.id),
                    registration_type=reg_type, aadhaar_hash=aadhaar_hash(aadhaar),
                    aadhaar_last4=aadhaar[-4:], mobile=mobile,
                    programme_type=prog_type, programme_applied=prog_applied,
                )
                log_action(user, "account.register", application, application.registration_id)
            link = request.build_absolute_uri(reverse("activate", args=[
                urlsafe_base64_encode(force_bytes(user.pk)),
                default_token_generator.make_token(user),
            ]))
            send_mail(
                "Activate your account",
                "Hello %s,\n\nYour registration ID is %s.\nClick this link to activate your account:\n%s\n"
                % (full_name, application.registration_id, link),
                None, [email],
            )
            return render(request, "scholars/message.html", {
                "title": "Registration successful",
                "text": "Your registration ID is %s. Please note it down. An activation link has been sent to %s."
                        % (application.registration_id, email),
            })

    return render(request, "scholars/register.html", {
        "college": college, "error": error, "values": values,
        "reg_types": Application.REG_TYPES,
        "programme_types": Application.PROGRAMME_TYPES,
        "programmes": Application.PROGRAMMES,
    })


def activate(request, uidb64, token):
    try:
        user = User.objects.get(pk=urlsafe_base64_decode(uidb64).decode())
    except (User.DoesNotExist, ValueError, TypeError, OverflowError):
        user = None
    application = getattr(user, "application", None) if user else None
    if not (user and application and default_token_generator.check_token(user, token)):
        return render(request, "scholars/message.html", {
            "title": "Link not valid",
            "text": "This activation link is invalid or has expired. Please register again.",
        })
    if application.mobile_verified:
        return redirect("login", college_id=application.college_id, role="student")
    _send_otp(application)  # silently skipped inside the cooldown; the OTP page offers a resend
    request.session["otp_user"] = user.pk
    return redirect("verify_otp")


def verify_otp(request):
    user_id = request.session.get("otp_user")
    application = Application.objects.filter(user_id=user_id).first() if user_id else None
    if not application:
        return redirect("choose_college")
    message = ""
    if request.method == "POST":
        if "resend" in request.POST:
            message = _send_otp(application) or "A new OTP has been sent to your mobile number."
        else:
            entered = request.POST.get("otp", "").strip()
            fresh = (application.otp_created
                     and timezone.now() - application.otp_created <= timedelta(minutes=10))
            if not application.otp_code:
                return render(request, "scholars/verify_otp.html", {
                    "message": "This OTP is no longer valid. Please request a new one.",
                    "last4": application.mobile[-4:],
                })
            if fresh and secrets.compare_digest(entered, application.otp_code):
                application.mobile_verified = True
                application.otp_code = ""
                application.save()
                application.user.is_active = True
                application.user.save()
                log_action(application.user, "account.activate", application, application.registration_id)
                request.session.pop("otp_user", None)
                return render(request, "scholars/message.html", {
                    "title": "Account activated",
                    "text": "Your account is active. You can now log in with your email and password.",
                    "link": reverse("login", args=[application.college_id, "student"]),
                    "link_text": "Go to login",
                })
            application.otp_attempts += 1
            if application.otp_attempts >= OTP_MAX_ATTEMPTS:
                application.otp_code = ""
                log_event("otp.locked", "%s: %d wrong OTP attempts" % (application.registration_id,
                                                                     application.otp_attempts),
                          user=application.user, college=application.college, target=application)
                message = "Too many wrong attempts. This OTP is no longer valid; please request a new one."
            else:
                message = "Wrong or expired OTP. You can request a new one."
            application.save(update_fields=["otp_attempts", "otp_code"])
    return render(request, "scholars/verify_otp.html", {
        "message": message, "last4": application.mobile[-4:],
    })


# ---------------------------------------------------------------
# Forgot password (all roles) and candidate profile
# ---------------------------------------------------------------

def forgot_password(request, college_id):
    """The old candidate form: every role now uses one flow."""
    return redirect("password_forgot")


def _reset_candidates(identifier):
    """Active accounts for a typed username or email. An email shared by several accounts gets a link for each."""
    account = find_account(identifier)
    if account:
        return [account] if account.is_active else []
    return list(User.objects.filter(email__iexact=identifier, is_active=True).select_related("profile")) if identifier else []


def _send_reset(request, user, channel, ip):
    profile = getattr(user, "profile", None)
    mobile = profile.mobile if profile else ""
    # Whichever way can actually reach this person: SMS needs a number on file, email needs an address
    if channel == "sms" and not mobile:
        channel = "email"
    elif channel == "email" and not user.email and mobile:
        channel = "sms"
    if channel == "email" and not user.email:
        return
    row, token, code = create_reset_request(user, channel, ip)
    uid = urlsafe_base64_encode(force_bytes(user.pk))
    link = request.build_absolute_uri(reverse("password_reset_confirm", args=[uid, token]))
    short_link = request.build_absolute_uri(reverse("reset_short_link", args=[code])) if code else ""
    send_reset_link(user, channel, link, short_link)
    log_action(user, "password.reset_request", user, "by %s from %s" % (channel, ip))


def password_forgot(request):
    """Answers the same whatever happened, so the page can't be used to find out who has an account."""
    context = _front_context(request)
    if request.method == "POST":
        identifier = request.POST.get("username", "").strip()
        channel = "sms" if request.POST.get("channel") == "sms" else "email"
        if not identifier:
            return render(request, "scholars/password_forgot.html", dict(
                context, channel=channel, error="Enter your username or email."))
        ip = client_ip(request)
        if reset_request_allowed(None, ip):
            users = _reset_candidates(identifier)
            for user in users:
                if reset_request_allowed(user, None):
                    _send_reset(request, user, channel, ip)
            if not users:
                ResetRequest.objects.create(channel=channel, ip=ip)
        return render(request, "scholars/password_forgot.html", dict(context, done=True, channel=channel))
    return render(request, "scholars/password_forgot.html", dict(context, channel="email"))


def _reset_message(request, title, text, link="", link_text=""):
    return render(request, "scholars/auth_message.html", dict(
        _front_context(request), title=title, text=text, link=link, link_text=link_text))


def _link_not_valid(request):
    return _reset_message(request, "Link not valid", "This password reset link is invalid, has expired or has already "
                                                     "been used. Please ask for a new one.",
                          reverse("password_forgot"), "Ask for a new link")


@sensitive_post_parameters("new_password1", "new_password2")
@never_cache
def password_reset_confirm(request, uidb64, token):
    try:
        user = User.objects.get(pk=urlsafe_base64_decode(uidb64).decode())
    except (User.DoesNotExist, ValueError, TypeError, OverflowError):
        user = None
    reset = live_reset_request(user, token)
    if not reset:
        return _link_not_valid(request)
    if reset_limit_reached(user):
        return _reset_message(request, "Limit reached", "You've reached the limit of 3 password resets in 30 days. "
                                                        "Please contact your campus admin.")
    form = SetPasswordForm(user, request.POST or None)
    if request.method == "POST" and form.is_valid():
        password = form.cleaned_data["new_password1"]
        if not password_ok(password):
            form.add_error("new_password1", "Password needs at least 8 characters with one uppercase letter, "
                                            "one lowercase letter and one number.")
        elif user.check_password(password):
            form.add_error("new_password1", "Your new password can't be the same as your current password.")
        else:
            ip = client_ip(request)
            with transaction.atomic():
                # Only one of two clicks at the same moment can claim the link
                claimed = ResetRequest.objects.filter(pk=reset.pk, used_at__isnull=True).update(
                    used_at=timezone.now(), short_token="")
                if claimed:
                    form.save()  # the new hash also ends every other session and every other link of this user
                    Profile.objects.filter(user=user).update(must_change_password=False)
                    clear_login_failures(user)
                    log_action(user, "password.reset", user, "%s, by %s from %s" % (user.username, reset.channel, ip))
            if not claimed:
                return _link_not_valid(request)
            send_password_changed(user, describe_device(request.META.get("HTTP_USER_AGENT")), ip)
            profile = getattr(user, "profile", None)
            return _reset_message(
                request, "Password changed", "Your password has been changed. You can now sign in with the new password.",
                reverse("login", args=[profile.college_id, profile.role]) if profile else "/", "Go to sign in")
    return render(request, "scholars/password_reset.html", dict(_front_context(request), form=form))


def reset_short_link(request, code):
    """The SMS link. Opening it uses nothing up, because phones and scanners open links by themselves: setting the
    password does."""
    reset = short_code_request(code)
    if not reset:
        return _link_not_valid(request)
    return redirect("password_reset_confirm", uidb64=urlsafe_base64_encode(force_bytes(reset.user_id)),
                    token=reset.short_token)


@require_POST
@role_required("admin", message="Only the admin can clear the password reset limit.")
def clear_reset_limit(request, user_id):
    college = request.user.profile.college
    target = User.objects.filter(pk=user_id, profile__college=college).exclude(pk=request.user.pk).first()
    if not target:
        return forbidden(request, "This account belongs to another college.")
    with transaction.atomic():
        Profile.objects.filter(user=target).update(reset_limit_cleared_at=timezone.now())
        log_action(request.user, "password.limit_cleared", target, target.username)
    messages.success(request, "The password reset limit for %s has been cleared." % _user_name(target))
    scholar = Scholar.objects.filter(user=target).first()
    if scholar:
        return redirect("scholar_edit", scholar_id=scholar.id)
    if target.profile.role == "supervisor":
        return redirect("supervisor_edit", user_id=target.id)
    application = getattr(target, "application", None)
    return redirect("application_detail", application_id=application.id) if application else redirect("dashboard")


@login_required
def password_change(request):
    profile = getattr(request.user, "profile", None)
    form = PasswordChangeForm(request.user, request.POST or None)
    if request.method == "POST" and form.is_valid():
        with transaction.atomic():
            user = form.save()
            if profile:
                profile.must_change_password = False
                profile.save(update_fields=["must_change_password"])
            log_action(user, "password.change", user, user.username)
        update_session_auth_hash(request, user)
        messages.success(request, "Your password has been changed.")
        return redirect("dashboard")
    return render(request, "scholars/password_form.html", {
        "form": form, "title": "Change password",
        "forced": bool(profile and profile.must_change_password),
    })


@login_required
def candidate_profile(request):
    application = getattr(request.user, "application", None)
    if not application:
        return redirect("dashboard")
    return render(request, "scholars/candidate_profile.html", {
        "application": application,
        "aadhaar_masked": aadhaar_masked(application.aadhaar_last4),
    })


# ---------------------------------------------------------------
# Candidate: application form (tabs)
# ---------------------------------------------------------------

TABS = [
    ("personal", "Personal Details"),
    ("academic", "Academic Details"),
    ("professional", "Professional Details"),
    ("examination", "Examination Details"),
    ("exemption", "ETR Exemption Details"),
    ("upload", "Upload Details"),
    ("declaration", "Declaration"),
    ("payment", "Payment Details"),
    ("submit", "Final Submission"),
]

SINGLE = {
    "personal": (PersonalDetails, PersonalForm),
    "professional": (ProfessionalDetails, ProfessionalForm),
    "examination": (ExaminationDetails, ExaminationForm),
    "exemption": (ExemptionDetails, ExemptionForm),
    "declaration": (Declaration, DeclarationForm),
}

DECLARATION_TEXT = [
    "I hereby declare that all the information furnished in this application is true, "
    "complete and correct to the best of my knowledge and belief.",
    "I understand that if any information or document furnished by me is found to be false "
    "or incorrect at any stage, my application and admission are liable to be cancelled.",
    "I agree to follow the rules and regulations of the University governing the Ph.D "
    "programme, as amended from time to time.",
]

# key: (label, allowed extensions, size limit in KB), taken from the VTU manual
DOC_RULES = {
    "photo": ("Candidate photo", ("jpg", "jpeg"), 40),
    "signature": ("Candidate signature", ("jpg", "jpeg"), 20),
    "ug_cert": ("UG degree certificate and marks cards", ("zip",), 500),
    "pg_cert": ("PG degree certificate and marks cards", ("zip",), 500),
    "aadhaar": ("Candidate Aadhaar (photocopy)", ("jpg", "jpeg"), 30),
    "category_cert": ("Candidate category certificate", ("pdf",), 500),
    "payment_receipt": ("Payment receipt", ("pdf", "jpg", "jpeg"), 300),  # uploaded on the payment tab
}
MAGIC = {"jpg": b"\xff\xd8\xff", "jpeg": b"\xff\xd8\xff", "pdf": b"%PDF", "zip": b"PK"}


def _tabs_for(application):
    return [(k, l) for k, l in TABS if k != "exemption" or application.registration_type == "exempt"]


def _upload_doc_types(application):
    """Documents for the upload tab: PG certificate is not asked for M.Sc by research."""
    return [k for k in DOC_RULES
            if k != "payment_receipt" and not (k == "pg_cert" and application.programme_applied == "msc")]


def _fee_for(personal):
    fees = settings.APPLICATION_FEES
    return Decimal(fees.get(personal.category, fees["default"]))


def _doc_rule_text(doc_type):
    label, exts, max_kb = DOC_RULES[doc_type]
    return "%s only, less than %d KB" % ("/".join(exts).upper(), max_kb)


def _summary(form, instance):
    rows = []
    for name, field in form.fields.items():
        model_field = instance._meta.get_field(name)
        if model_field.choices:
            value = getattr(instance, "get_%s_display" % name)()
        else:
            value = getattr(instance, name)
        if isinstance(value, bool):
            value = "Yes" if value else "No"
        elif isinstance(value, date):
            value = value.strftime("%d %b %Y")
        rows.append((field.label or name, value if value not in (None, "") else "-"))
    return rows


@login_required
def application_tab(request, tab):
    application = getattr(request.user, "application", None)
    if not application:
        return redirect("dashboard")
    if application.status != "draft":
        # Submitted applications are locked: every tab, upload, delete and edit lands here
        return redirect("application_acknowledgement")
    tabs = _tabs_for(application)
    if tab not in dict(tabs):
        return redirect("application_tab", tab="personal")
    # Back/Next skip the payment tab while payment is switched off
    keys = [k for k, _ in tabs if k != "payment" or settings.PAYMENT_ENABLED or k == tab]
    i = keys.index(tab)
    ctx = {
        "application": application, "tabs": tabs, "tab": tab, "tab_label": dict(tabs)[tab],
        "prev_tab": keys[i - 1] if i > 0 else None,
        "next_tab": keys[i + 1] if i < len(keys) - 1 else None,
        "payment_enabled": settings.PAYMENT_ENABLED,
    }
    if tab == "academic":
        return _academic(request, application, ctx)
    if tab == "upload":
        return _upload(request, application, ctx)
    if tab == "payment":
        return _payment(request, application, ctx)
    if tab == "submit":
        return _submit(request, application, ctx)

    model, form_class = SINGLE[tab]
    instance = model.objects.filter(application=application).first()
    editing = request.GET.get("edit") == "1" or instance is None
    if request.method == "POST":
        form = form_class(request.POST, instance=instance)
        if form.is_valid():
            with transaction.atomic():
                obj = form.save(commit=False)
                obj.application = application
                obj.save()
                log_action(request.user, "application.save", application,
                           "%s: %s" % (application.registration_id, tab))
            messages.success(request, "%s saved." % dict(tabs)[tab])
            return redirect("application_tab", tab=tab)
        editing = True
    else:
        form = form_class(instance=instance)
    ctx.update({
        "form": form, "editing": editing,
        "summary": None if editing else _summary(form, instance),
    })
    if tab == "declaration":
        ctx.update({
            "intro": DECLARATION_TEXT,
            "extra_rows": [("Date", instance.declared_on if instance and not editing else timezone.localdate())],
        })
    return render(request, "scholars/application_tab.html", ctx)


def _academic_levels(application):
    if application.programme_applied == "msc":
        return [("ug", "UG"), ("other", "Other")]
    return [("ug", "UG"), ("pg", "PG"), ("other", "Other")]


def _academic(request, application, ctx):
    levels = _academic_levels(application)
    records = {r.level: r for r in application.academic_records.all()}
    editing = request.GET.get("edit") == "1" or "ug" not in records

    if request.method == "POST":
        built, all_valid = [], True
        for key, label in levels:
            filled = any(request.POST.get("%s-%s" % (key, f), "").strip() for f in AcademicForm.Meta.fields)
            if key == "other" and not filled:
                built.append((key, label, AcademicForm(prefix=key, instance=records.get(key)), False))
                continue
            form = AcademicForm(request.POST, instance=records.get(key), prefix=key)
            all_valid = all_valid and form.is_valid()
            built.append((key, label, form, True))
        if all_valid:
            for key, label, form, used in built:
                if used:
                    obj = form.save(commit=False)
                    obj.application = application
                    obj.level = key
                    obj.save()
                elif key in records:
                    records[key].delete()
            log_action(request.user, "application.save", application,
                       "%s: academic" % application.registration_id)
            messages.success(request, "Academic Details saved.")
            return redirect("application_tab", tab="academic")
        editing = True
        forms_list = [(label, form) for key, label, form, used in built]
    else:
        forms_list = [(label, AcademicForm(instance=records.get(key), prefix=key)) for key, label in levels]

    sections = []
    if not editing:
        for key, label in levels:
            if key in records:
                sections.append((label, _summary(AcademicForm(), records[key])))
    ctx.update({"editing": editing, "forms_list": forms_list, "sections": sections})
    return render(request, "scholars/application_academic.html", ctx)


def _check_upload(doc_type, f):
    label, exts, max_kb = DOC_RULES[doc_type]
    if not f:
        return "Choose a file first."
    ext = f.name.rsplit(".", 1)[-1].lower() if "." in f.name else ""
    if ext not in exts:
        return "%s must be a %s file." % (label, "/".join(exts).upper())
    if f.size >= max_kb * 1024:
        return "%s must be less than %d KB." % (label, max_kb)
    head = f.read(4)
    f.seek(0)
    if not head.startswith(MAGIC[ext]):
        return "The file content does not match its type."
    return ""


def _upload(request, application, ctx):
    doc_types = _upload_doc_types(application)
    docs = {d.doc_type: d for d in application.documents.all()}
    error = ""
    if request.method == "POST":
        doc_type = request.POST.get("doc_type", "")
        if doc_type in doc_types:
            old = docs.get(doc_type)
            if request.POST.get("action") == "delete":
                if old:
                    old.file.delete(save=False)
                    old.delete()
                    log_action(request.user, "document.delete", application,
                               "%s: %s" % (application.registration_id, doc_type))
                    messages.success(request, "%s deleted." % DOC_RULES[doc_type][0])
                return redirect("application_tab", tab="upload")
            f = request.FILES.get("file")
            error = _check_upload(doc_type, f)
            if not error:
                if old:
                    old.file.delete(save=False)
                    old.delete()
                UploadedDocument.objects.create(application=application, doc_type=doc_type, file=f)
                log_action(request.user, "document.upload", application,
                           "%s: %s" % (application.registration_id, doc_type))
                messages.success(request, "%s uploaded." % DOC_RULES[doc_type][0])
                return redirect("application_tab", tab="upload")
    rows = [{"key": key, "label": DOC_RULES[key][0], "doc": docs.get(key), "rule": _doc_rule_text(key)}
            for key in doc_types]
    ctx.update({"rows": rows, "error": error})
    return render(request, "scholars/application_upload.html", ctx)


def _payment(request, application, ctx):
    if not settings.PAYMENT_ENABLED:
        return render(request, "scholars/application_payment.html", ctx)
    personal = PersonalDetails.objects.filter(application=application).first()
    ctx["personal"] = personal
    if not personal:
        return render(request, "scholars/application_payment.html", ctx)

    fee = _fee_for(personal)
    payment = Payment.objects.filter(application=application).first()
    editing = request.GET.get("edit") == "1" or payment is None
    receipt_error = ""
    if request.method == "POST":
        form = PaymentForm(request.POST, instance=payment, application=application)
        receipt = request.FILES.get("receipt")
        if receipt or not payment:
            receipt_error = _check_upload("payment_receipt", receipt)
        if form.is_valid() and not receipt_error:
            obj = form.save(commit=False)
            obj.application = application
            obj.amount = fee
            if receipt:
                if obj.receipt:
                    obj.receipt.delete(save=False)
                obj.receipt = receipt
            obj.save()
            return redirect("application_tab", tab="payment")
        editing = True
    else:
        form = PaymentForm(instance=payment, application=application)
    ctx.update({
        "fee": fee, "payment": payment, "form": form, "editing": editing,
        "receipt_error": receipt_error, "receipt_rule": _doc_rule_text("payment_receipt"),
        "fee_changed": bool(payment and payment.amount != fee),
        "summary": None if editing else _summary(form, payment),
    })
    return render(request, "scholars/application_payment.html", ctx)



def _checklist(application):
    """Required items for final submission: (label, done, tab to fix it)."""
    personal = PersonalDetails.objects.filter(application=application).first()
    levels = set(application.academic_records.values_list("level", flat=True))
    docs = set(application.documents.values_list("doc_type", flat=True))
    payment = Payment.objects.filter(application=application).first()

    items = [("Personal details", personal is not None, "personal")]
    for key, label in _academic_levels(application):
        if key != "other":
            items.append(("Academic details: %s" % label, key in levels, "academic"))
    items += [
        ("Professional details", ProfessionalDetails.objects.filter(application=application).exists(),
         "professional"),
        ("Examination details", ExaminationDetails.objects.filter(application=application).exists(),
         "examination"),
    ]
    if application.registration_type == "exempt":
        items.append(("ETR exemption details",
                      ExemptionDetails.objects.filter(application=application).exists(), "exemption"))
    for key in _upload_doc_types(application):
        items.append((DOC_RULES[key][0], key in docs, "upload"))
    items.append(("Declaration", Declaration.objects.filter(application=application, agreed=True).exists(),
                  "declaration"))
    if settings.PAYMENT_ENABLED:
        paid = bool(payment and personal and payment.receipt and payment.amount == _fee_for(personal))
        items.append(("Payment details", paid, "payment"))
    return [{"label": label, "ok": ok, "tab": tab} for label, ok, tab in items]


def _preview(application, include_documents=True):
    """Read-only summary of every section, as (title, rows)."""
    sections = []
    for title, model, form_class in [
        ("Personal Details", PersonalDetails, PersonalForm),
        ("Professional Details", ProfessionalDetails, ProfessionalForm),
        ("Examination Details", ExaminationDetails, ExaminationForm),
        ("ETR Exemption Details", ExemptionDetails, ExemptionForm),
    ]:
        instance = model.objects.filter(application=application).first()
        if instance:
            sections.append((title, _summary(form_class(), instance)))
        if model is PersonalDetails:
            records = {r.level: r for r in application.academic_records.all()}
            for key, label in _academic_levels(application):
                if key in records:
                    sections.append(("Academic Details: %s" % label, _summary(AcademicForm(), records[key])))
    if include_documents:
        docs = {d.doc_type for d in application.documents.all()}
        sections.append(("Uploaded Documents", [
            (DOC_RULES[k][0], "Uploaded" if k in docs else "-") for k in _upload_doc_types(application)
        ]))
    declaration = Declaration.objects.filter(application=application).first()
    if declaration:
        sections.append(("Declaration", _summary(DeclarationForm(), declaration)
                         + [("Date", declaration.declared_on.strftime("%d %b %Y"))]))
    payment = Payment.objects.filter(application=application).first()
    if payment and settings.PAYMENT_ENABLED:
        sections.append(("Payment Details", _summary(PaymentForm(), payment)
                         + [("Amount paid", "Rs. %s" % payment.amount)]))
    return sections


def _send_acknowledgement(application):
    when = timezone.localtime(application.submitted_at).strftime("%d %b %Y, %H:%M")
    send_mail(
        "Application submitted: %s" % application.registration_id,
        "Hello %s,\n\nYour application has been submitted.\n\nRegistration ID: %s\n"
        "Programme: %s\nSubmitted on: %s\n\nYou can no longer edit the application.\n"
        % (application.user.get_full_name(), application.registration_id,
           application.get_programme_applied_display(), when),
        None, [application.user.email],
    )


def _submit(request, application, ctx):
    items = _checklist(application)
    complete = all(i["ok"] for i in items)
    error = ""
    if request.method == "POST":
        if not complete:
            error = "Your application is not complete yet."
        elif not request.POST.get("confirm"):
            error = "Please confirm that you understand you cannot edit after submission."
        else:
            with transaction.atomic():
                locked = Application.objects.select_for_update().get(pk=application.pk)
                # Re-check on the server inside the transaction
                if can_move_application(locked.status, "submitted") and all(i["ok"] for i in _checklist(locked)):
                    locked.status = "submitted"
                    locked.submitted_at = timezone.now()
                    locked.save(update_fields=["status", "submitted_at"])
                    log_action(request.user, "application.submit", locked, locked.registration_id)
                    submitted = True
                else:
                    submitted = False
            if submitted:
                _send_acknowledgement(locked)
                messages.success(request, "Your application has been submitted.")
                return redirect("application_acknowledgement")
            error = "Your application is not complete yet."
    ctx.update({
        "items": items, "complete": complete, "error": error,
        "sections": _preview(application) if complete else [],
    })
    return render(request, "scholars/application_submit.html", ctx)


@login_required
def application_acknowledgement(request):
    application = getattr(request.user, "application", None)
    if not application:
        return redirect("dashboard")
    if application.status == "draft":
        return redirect("application_tab", tab="submit")
    return render(request, "scholars/application_acknowledgement.html", {
        "application": application,
        "payment_enabled": settings.PAYMENT_ENABLED,
        "payment": Payment.objects.filter(application=application).first(),
    })

@login_required
def view_document(request, doc_id):
    doc = get_object_or_404(UploadedDocument.objects.select_related("application"), pk=doc_id)
    profile = getattr(request.user, "profile", None)
    owner = doc.application.user_id == request.user.id
    admin_ok = bool(profile and profile.role == "admin" and profile.college_id == doc.application.college_id)
    if not (owner or admin_ok):
        return forbidden(request, "You are not allowed to open this document.")
    return FileResponse(doc.file.open("rb"))


@login_required
def view_receipt(request):
    if not settings.PAYMENT_ENABLED:
        raise Http404("Payment is not enabled.")
    application = getattr(request.user, "application", None)
    payment = Payment.objects.filter(application=application).first() if application else None
    if not (payment and payment.receipt):
        return redirect("dashboard")
    return FileResponse(payment.receipt.open("rb"))


# ---------------------------------------------------------------
# Admin: application review
# ---------------------------------------------------------------

@role_required("admin", message="Only the admin can review applications.")
def application_list(request):
    profile = request.user.profile
    status = request.GET.get("status", "")
    query = request.GET.get("q", "").strip()
    applications = Application.objects.filter(college=profile.college).select_related("user")
    if status in dict(Application.STATUS):
        applications = applications.filter(status=status)
    else:
        status = ""
    if query:
        applications = applications.filter(user_id__in=application_user_ids(query))
    applications = applications.order_by(F("submitted_at").desc(nulls_last=True), "-created_at")
    return render(request, "scholars/application_list.html", {
        "profile": profile, "applications": applications, "statuses": Application.STATUS,
        "current_status": status, "query": query,
    })


def _college_application(request, application_id):
    """The application if it belongs to the admin's college, else None."""
    application = get_object_or_404(
        Application.objects.select_related("user", "college"), pk=application_id
    )
    return application if application.college_id == request.user.profile.college_id else None


def _send_review_email(application, approved, remark="", scholar=None):
    name = application.user.get_full_name()
    if approved:
        subject = "Application approved: %s" % application.registration_id
        body = ("Hello %s,\n\nYour application %s has been approved.\n\n"
                "Scholar registration number: %s\nSupervisor: %s\n\n"
                "Log in with your email and password to follow your progress.\n"
                % (name, application.registration_id, scholar.registration_number,
                   scholar.supervisor.get_full_name() or scholar.supervisor.username))
    else:
        subject = "Application rejected: %s" % application.registration_id
        body = "Hello %s,\n\nYour application %s has been rejected.\n" % (name, application.registration_id)
    if remark:
        body += "\nRemark: %s\n" % remark
    send_mail(subject, body, None, [application.user.email])


def _reject(request, application, remark):
    """Returns an error message, or "" on success."""
    with transaction.atomic():
        locked = Application.objects.select_for_update().select_related("user").get(pk=application.pk)
        if not can_move_application(locked.status, "rejected"):
            return "This application has already been reviewed."
        locked.status = "rejected"
        locked.reviewed_at = timezone.now()
        locked.save(update_fields=["status", "reviewed_at"])
        ApplicationReview.objects.create(application=locked, action="rejected", remark=remark, by=request.user)
        log_action(request.user, "application.reject", locked, "%s rejected: %s" % (locked.registration_id, remark))
        transaction.on_commit(lambda: _send_review_email(locked, approved=False, remark=remark))
    return ""


def _approve(request, application, data):
    """Approve and create the Scholar record. Returns an error message, or "" on success."""
    try:
        with transaction.atomic():
            locked = Application.objects.select_for_update().select_related("user").get(pk=application.pk)
            if not can_move_application(locked.status, "approved"):
                return "This application has already been reviewed."
            if Scholar.objects.filter(user_id=locked.user_id).exists():
                return "This candidate already has a scholar record."
            locked.status = "approved"
            locked.reviewed_at = timezone.now()
            locked.save(update_fields=["status", "reviewed_at"])
            ApplicationReview.objects.create(application=locked, action="approved",
                                             remark=data["remark"], by=request.user)
            scholar = Scholar.objects.create(
                user=locked.user, application=locked, supervisor=data["supervisor"],
                registration_number=data["registration_number"], research_topic=data["research_topic"],
                current_semester=1, stage="coursework", joined_on=timezone.localdate(),
            )
            ProgressUpdate.objects.create(scholar=scholar, stage="coursework",
                                          remark="Admitted to programme", updated_by=request.user)
            Profile.objects.filter(user=locked.user).update(mobile=locked.mobile)
            log_action(request.user, "application.approve", locked, "%s approved as scholar %s, supervisor %s" % (
                locked.registration_id, scholar.registration_number, _user_name(scholar.supervisor)))
            transaction.on_commit(lambda: _send_review_email(
                locked, approved=True, remark=data["remark"], scholar=scholar))
    except IntegrityError:
        return "A scholar with this registration number already exists."
    return ""


@role_required("admin", message="Only the admin can review applications.")
def application_detail(request, application_id):
    application = _college_application(request, application_id)
    if not application:
        return forbidden(request, "This application belongs to another college.")

    can_review = can_move_application(application.status, "approved")
    approve_form = reject_form = None
    if can_review:
        approve_form = ApproveForm(college=application.college, prefix="approve",
                                   initial={"registration_number": application.registration_id})
        reject_form = RejectForm(prefix="reject")
    error = ""
    if request.method == "POST":
        action = request.POST.get("action")
        if not can_review:
            error = "This application is %s and cannot be reviewed." % application.get_status_display().lower()
        elif action == "reject":
            reject_form = RejectForm(request.POST, prefix="reject")
            if reject_form.is_valid():
                error = _reject(request, application, reject_form.cleaned_data["remark"])
                if not error:
                    messages.success(request, "Application rejected. The candidate has been notified.")
                    return redirect("application_detail", application_id=application.id)
        elif action == "approve":
            approve_form = ApproveForm(request.POST, college=application.college, prefix="approve")
            if approve_form.is_valid():
                error = _approve(request, application, approve_form.cleaned_data)
                if not error:
                    messages.success(request, "Application approved. The scholar record has been created.")
                    return redirect("application_detail", application_id=application.id)
        application.refresh_from_db()

    docs = {d.doc_type: d for d in application.documents.all()}
    return render(request, "scholars/application_detail.html", {
        "application": application, "error": error,
        "approve_form": approve_form, "reject_form": reject_form,
        "aadhaar_masked": aadhaar_masked(application.aadhaar_last4),
        "sections": _preview(application, include_documents=False),
        "documents": [(DOC_RULES[k][0], docs.get(k)) for k in _upload_doc_types(application)],
        "reviews": application.reviews.select_related("by"),
        "reset_limited_user": application.user if reset_limit_reached(application.user) else None,
    })


# ---------------------------------------------------------------
# Admin: audit log
# ---------------------------------------------------------------

@role_required("admin", message="Only the admin can view the audit log.")
def audit_log(request):
    college = request.user.profile.college
    # Own college, plus system-wide backup/restore events (they affect every college)
    entries = AuditLog.objects.filter(
        Q(college=college) | Q(college__isnull=True, action__startswith="backup.")
    ).select_related("user")
    actions = entries.order_by("action").values_list("action", flat=True).distinct()
    action = request.GET.get("action", "")
    if action == "security":
        entries = entries.filter(Q(action__startswith="login.") | Q(action__startswith="password."))
    elif action:
        entries = entries.filter(action=action)
    page = Paginator(entries, 25).get_page(request.GET.get("page"))
    return render(request, "scholars/audit_log.html", {
        "college": college, "page": page, "actions": list(actions), "current_action": action,
    })


# ---------------------------------------------------------------
# Messages: inbox, threads, polling (FR-10, FR-12, NFR-6)
# ---------------------------------------------------------------

def _json(data, status=200):
    """JSON with <, > and & escaped as \\u00xx so a response body never contains raw HTML."""
    text = json.dumps(data).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return HttpResponse(text, content_type="application/json", status=status)


def _conversations(me):
    """One row per person I have exchanged messages with, newest first (3 queries in total)."""
    rows = list(
        Message.objects.filter(Q(sender=me) | Q(recipient=me))
        .annotate(other=Case(When(sender=me, then=F("recipient_id")), default=F("sender_id")))
        .values("other")
        .annotate(last_id=Max("id"), unread=Count("id", filter=Q(recipient=me, is_read=False)))
        .order_by("-last_id")
    )
    last = Message.objects.in_bulk([r["last_id"] for r in rows])
    users = User.objects.select_related("profile").in_bulk([r["other"] for r in rows])
    return [{"user": users[r["other"]], "last": last[r["last_id"]], "unread": r["unread"]}
            for r in rows if r["other"] in users]


def _thread(me, other):
    """Messages between two users in FIFO order (oldest first; id breaks ties, matching the poll cursor)."""
    return Message.objects.filter(
        Q(sender=me, recipient=other) | Q(sender=other, recipient=me)
    ).order_by("created_at", "id")


def _send_message(sender, recipient, body):
    with transaction.atomic():
        message = Message.objects.create(sender=sender, recipient=recipient, body=body)
        log_action(sender, "message.send", message, "to %s (%s)" % (_user_name(recipient), recipient.username))
    return message


def _mark_read(me, other):
    Message.objects.filter(sender=other, recipient=me, is_read=False).update(is_read=True, read_at=timezone.now())


def _message_json(message, me):
    return {
        "id": message.id, "mine": message.sender_id == me.id, "body": message.body,
        "broadcast": message.is_broadcast,
        "time": format_date(timezone.localtime(message.created_at), "d M Y, H:i"),
    }


@login_required
def inbox(request):
    me = request.user
    recipients = allowed_recipients(me)
    error, values = "", {}
    if request.method == "POST":
        values = request.POST
        recipient = recipients.filter(pk=request.POST.get("recipient") or 0).first()
        body, error = clean_body(request.POST.get("body"))
        if not recipient:
            if request.POST.get("recipient"):
                return forbidden(request, "You cannot message this person.")
            error = "Choose who to send the message to."
        elif not error:
            if not can_message(me, recipient):
                return forbidden(request, "You cannot message this person.")
            error = message_limit_error(me)
            if not error:
                _send_message(me, recipient, body)
                messages.success(request, "Message sent.")
                return redirect("message_thread", user_id=recipient.id)
    return render(request, "scholars/inbox.html", {
        "conversations": _conversations(me), "recipients": recipients, "error": error, "values": values,
        "is_candidate": is_candidate(me), "is_admin": getattr(getattr(me, "profile", None), "role", "") == "admin",
    })


@login_required
def message_thread(request, user_id):
    me = request.user
    other = get_object_or_404(User.objects.select_related("profile"), pk=user_id)
    can_send = can_message(me, other)
    if not can_send and not _thread(me, other).exists():
        return forbidden(request, "You cannot message this person.")
    error, typed = "", ""
    if request.method == "POST":
        if not can_send:
            return forbidden(request, "You cannot message this person.")
        body, error = clean_body(request.POST.get("body"))
        error = error or message_limit_error(me)
        if not error:
            _send_message(me, other, body)
            messages.success(request, "Message sent.")
            return redirect(reverse("message_thread", args=[other.id]) + "#latest")
        typed = request.POST.get("body", "")
    _mark_read(me, other)
    messages_list = list(_thread(me, other))
    return render(request, "scholars/thread.html", {
        "other": other, "thread": messages_list, "can_send": can_send, "error": error, "typed": typed,
        "last_id": messages_list[-1].id if messages_list else 0,
    })


@login_required
def message_poll(request, user_id):
    me = request.user
    other = get_object_or_404(User, pk=user_id)
    if not can_message(me, other) and not _thread(me, other).exists():
        return _json({"error": "forbidden"}, status=403)
    try:
        after = int(request.GET.get("after", 0))
    except ValueError:
        after = 0
    new = list(_thread(me, other).filter(id__gt=after))
    if any(m.recipient_id == me.id and not m.is_read for m in new):
        _mark_read(me, other)
    return _json({
        "messages": [_message_json(m, me) for m in new],
        "unread": Message.objects.filter(recipient=me, is_read=False).count(),
    })


@login_required
def unread_count(request):
    return _json({"unread": Message.objects.filter(recipient=request.user, is_read=False).count()})


# ---------------------------------------------------------------
# Admin: broadcast (FR-11)
# ---------------------------------------------------------------

@role_required("admin", message="Only the admin can send broadcasts.")
def broadcast(request):
    college = request.user.profile.college
    form = BroadcastForm(request.POST or None, college=college)
    preview = None
    if request.method == "POST" and form.is_valid():
        users, label = form.recipients()
        users = unique_recipients(users)
        if not users:
            messages.warning(request, "No scholars in \"%s\" - nothing was sent." % label)
        elif request.POST.get("action") == "send" and broadcast_limit_error(request.user):
            form.add_error(None, broadcast_limit_error(request.user))
            preview = {"label": label, "count": len(users), "names": [_user_name(u) for u in users[:10]]}
        elif request.POST.get("action") == "send":
            body = form.cleaned_data["body"]
            with transaction.atomic():
                sent = Broadcast.objects.create(sender=request.user, college=college, group_label=label,
                                                body=body, recipient_count=len(users))
                Message.objects.bulk_create([
                    Message(sender=request.user, recipient=u, body=body, is_broadcast=True, broadcast=sent)
                    for u in users
                ])
                log_action(request.user, "message.broadcast", sent, "%s: %d recipients" % (label, len(users)))
            messages.success(request, "Broadcast sent to %d scholar%s (%s)." % (
                len(users), "" if len(users) == 1 else "s", label))
            return redirect("broadcast")
        else:
            preview = {"label": label, "count": len(users), "names": [_user_name(u) for u in users[:10]]}
    return render(request, "scholars/broadcast.html", {
        "form": form, "preview": preview,
        "recent": Broadcast.objects.filter(college=college).select_related("sender")[:10],
    })


# ---------------------------------------------------------------
# Admin: deadline reminders now (FR-13)
# ---------------------------------------------------------------

@require_POST
@role_required("admin", message="Only the admin can send reminders.")
def send_reminders(request):
    college = request.user.profile.college
    text = reminder_summary(send_deadline_reminders(college=college))
    log_action(request.user, "reminders.send", college, text)
    messages.success(request, text[0].upper() + text[1:] + ".")
    return redirect("dashboard")
