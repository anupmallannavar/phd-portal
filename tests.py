import html.parser
import importlib
import io
import json
import logging
import os
import re
import shutil
import smtplib
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone as dt_timezone
from pathlib import Path
from unittest import mock

import requests
from django.conf import settings
from django.apps import apps as django_apps
from django.contrib import admin
from django.contrib.auth.models import User
from django.contrib.auth.tokens import default_token_generator
from django.core import mail
from django.core.exceptions import ValidationError
from django.core.management import CommandError, call_command
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection
from django.test import Client, RequestFactory, SimpleTestCase, TestCase, TransactionTestCase, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_encode

from .campus import chapters_with_images, image_size, photos_for
from .models import (
    CampusPhoto, CampusProfile, ResetRequest, TwoStepCode, UniversityInfo,
    AcademicRecord, Application, AuditLog, Broadcast, College, Deadline, Message, Declaration, ExaminationDetails,
    ExemptionDetails, LoginAttempt, Payment, PersonalDetails, ProfessionalDetails, Profile, ProgressUpdate, Scholar,
    UploadedDocument,
)
from .reminders import summary as reminder_summary
from .notify import deliver, send_email
from .sms import send_sms
from .audit import log_event
from .security import (
    PasswordResetLinkGenerator, aadhaar_hash, client_ip, describe_device, find_account, password_reset_tokens,
    trusted_device_cookie,
)
from .messaging import allowed_recipients, can_message
from .reminders import send_deadline_reminders
from .messaging import unique_recipients
from .search import application_user_ids, scholar_user_ids
from .utils import deadline_status
from .workflow import (
    APPLICATION_TRANSITIONS, STAGE_TRANSITIONS, can_move_application, check_stage_move, stage_options,
)

PASSWORD = "Secret123"


def make_user(username, role=None, college=None, **extra):
    user = User.objects.create_user(username=username, password=PASSWORD, **extra)
    if role:
        Profile.objects.create(user=user, role=role, college=college)
    return user


def make_application(user, college, **extra):
    fields = {
        "registration_id": "RS%05d" % user.id, "registration_type": "fresh",
        "aadhaar": "123412341234", "mobile": "9876543210",
        "programme_type": "full", "programme_applied": "phd",
    }
    fields.update(extra)
    return Application.objects.create(user=user, college=college, **fields)


class BaseTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.college = College.objects.create(name="BVB HUBLI")
        cls.other_college = College.objects.create(name="OTHER COLLEGE")
        cls.admin = make_user("admin1", "admin", cls.college)
        cls.supervisor = make_user("sup1", "supervisor", cls.college)
        cls.other_supervisor = make_user("sup2", "supervisor", cls.college)
        cls.student = make_user("stu1", "student", cls.college)
        cls.scholar = Scholar.objects.create(
            user=cls.student, supervisor=cls.supervisor, registration_number="REG001",
        )


class LoginTests(BaseTestCase):
    def login_url(self, college, role):
        return reverse("login", args=[college.id, role])

    def test_login_with_correct_role_and_college(self):
        response = self.client.post(self.login_url(self.college, "supervisor"),
                                    {"username": "sup1", "password": PASSWORD})
        self.assertRedirects(response, reverse("dashboard"))
        self.assertEqual(int(self.client.session["_auth_user_id"]), self.supervisor.id)

    def test_login_with_wrong_role_fails(self):
        response = self.client.post(self.login_url(self.college, "admin"),
                                    {"username": "sup1", "password": PASSWORD})
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Incorrect username or password")
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_login_with_wrong_college_fails(self):
        response = self.client.post(self.login_url(self.other_college, "supervisor"),
                                    {"username": "sup1", "password": PASSWORD})
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Incorrect username or password")
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_inactive_candidate_sees_activation_message(self):
        user = make_user("cand@example.com", "student", self.college, is_active=False)
        make_application(user, self.college)
        response = self.client.post(self.login_url(self.college, "student"),
                                    {"username": "cand@example.com", "password": PASSWORD})
        self.assertContains(response, "not activated yet")

    def test_inactive_non_candidate_sees_disabled_message(self):
        make_user("gone", "supervisor", self.college, is_active=False)
        response = self.client.post(self.login_url(self.college, "supervisor"),
                                    {"username": "gone", "password": PASSWORD})
        self.assertContains(response, "Account is disabled, contact admin.")


class LogoutTests(BaseTestCase):
    def test_logout_requires_post(self):
        self.client.force_login(self.student)
        self.assertEqual(self.client.get(reverse("logout")).status_code, 405)
        self.assertIn("_auth_user_id", self.client.session)

    def test_logout_post_logs_out(self):
        self.client.force_login(self.student)
        response = self.client.post(reverse("logout"))
        self.assertRedirects(response, reverse("choose_college"))
        self.assertNotIn("_auth_user_id", self.client.session)


class UpdateStagePermissionTests(BaseTestCase):
    def test_assigned_supervisor_can_open(self):
        self.client.force_login(self.supervisor)
        response = self.client.get(reverse("update_stage", args=[self.scholar.id]))
        self.assertEqual(response.status_code, 200)

    def test_unassigned_supervisor_gets_403(self):
        self.client.force_login(self.other_supervisor)
        url = reverse("update_stage", args=[self.scholar.id])
        self.assertEqual(self.client.get(url).status_code, 403)
        self.assertEqual(self.client.post(url, {"stage": "research"}).status_code, 403)
        self.scholar.refresh_from_db()
        self.assertEqual(self.scholar.stage, "coursework")

    def test_admin_of_other_college_gets_403(self):
        other_admin = make_user("admin2", "admin", self.other_college)
        self.client.force_login(other_admin)
        response = self.client.get(reverse("update_stage", args=[self.scholar.id]))
        self.assertEqual(response.status_code, 403)

    def test_student_gets_403(self):
        self.client.force_login(self.student)
        response = self.client.get(reverse("update_stage", args=[self.scholar.id]))
        self.assertEqual(response.status_code, 403)


class DeadlineStatusTests(BaseTestCase):
    def test_next_deadline_state(self):
        today = timezone.localdate()
        cases = {"REG-OVERDUE": (-3, "overdue"), "REG-SOON": (5, "soon"), "REG-OK": (20, "ok")}
        for reg, (offset, _) in cases.items():
            scholar = Scholar.objects.create(
                user=make_user(reg.lower(), "student", self.college), registration_number=reg,
            )
            Deadline.objects.create(scholar=scholar, title="Report", due_date=today + timedelta(days=offset))

        self.client.force_login(self.admin)
        response = self.client.get(reverse("dashboard"))
        states = {r["scholar"].registration_number: r["state"] for r in response.context["rows"]}
        for reg, (_, expected) in cases.items():
            self.assertEqual(states[reg], expected, reg)


class ViewDocumentTests(BaseTestCase):
    def setUp(self):
        self.media = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.media, ignore_errors=True)
        override = override_settings(MEDIA_ROOT=self.media)
        override.enable()
        self.addCleanup(override.disable)

        self.owner = make_user("owner@example.com", "student", self.college)
        application = make_application(self.owner, self.college)
        self.doc = UploadedDocument.objects.create(
            application=application, doc_type="photo",
            file=SimpleUploadedFile("photo.jpg", b"\xff\xd8\xff\xe0data"),
        )

    def test_owner_can_view(self):
        self.client.force_login(self.owner)
        response = self.client.get(reverse("view_document", args=[self.doc.id]))
        self.assertEqual(response.status_code, 200)
        response.close()

    def test_other_candidate_gets_403(self):
        other = make_user("other@example.com", "student", self.college)
        make_application(other, self.college)
        self.client.force_login(other)
        response = self.client.get(reverse("view_document", args=[self.doc.id]))
        self.assertEqual(response.status_code, 403)


class OtpTests(BaseTestCase):
    def setUp(self):
        self.user = make_user("cand@example.com", "student", self.college, is_active=False)
        self.application = make_application(
            self.user, self.college, otp_code="123456", otp_created=timezone.now(),
        )
        session = self.client.session
        session["otp_user"] = self.user.id
        session.save()

    def assert_not_activated(self, response):
        self.assertContains(response, "Wrong or expired OTP")
        self.user.refresh_from_db()
        self.application.refresh_from_db()
        self.assertFalse(self.user.is_active)
        self.assertFalse(self.application.mobile_verified)

    def test_correct_otp_activates(self):
        response = self.client.post(reverse("verify_otp"), {"otp": "123456"})
        self.assertContains(response, "Account activated")
        self.user.refresh_from_db()
        self.assertTrue(self.user.is_active)

    def test_wrong_otp_rejected(self):
        self.assert_not_activated(self.client.post(reverse("verify_otp"), {"otp": "000000"}))

    def test_expired_otp_rejected(self):
        self.application.otp_created = timezone.now() - timedelta(minutes=11)
        self.application.save()
        self.assert_not_activated(self.client.post(reverse("verify_otp"), {"otp": "123456"}))


class ApplicationTabTests(BaseTestCase):
    def test_non_draft_application_redirects(self):
        user = make_user("cand@example.com", "student", self.college)
        make_application(user, self.college, status="submitted")
        self.client.force_login(user)
        response = self.client.get(reverse("application_tab", args=["personal"]))
        self.assertRedirects(response, reverse("application_acknowledgement"))

    def test_draft_application_opens(self):
        user = make_user("cand@example.com", "student", self.college)
        make_application(user, self.college)
        self.client.force_login(user)
        response = self.client.get(reverse("application_tab", args=["personal"]))
        self.assertEqual(response.status_code, 200)


class DashboardFallbackTests(BaseTestCase):
    def test_user_without_profile_sees_message(self):
        self.client.force_login(make_user("noprofile"))
        response = self.client.get(reverse("dashboard"))
        self.assertContains(response, "This account has no portal role assigned")
        self.assertNotContains(response, reverse("admin:index"))

    def test_superuser_without_profile_gets_admin_link(self):
        user = User.objects.create_superuser("root", "root@example.com", PASSWORD)
        self.client.force_login(user)
        response = self.client.get(reverse("dashboard"))
        self.assertContains(response, "This account has no portal role assigned")
        self.assertContains(response, reverse("admin:index"))


class AddScholarTests(BaseTestCase):
    def test_values_kept_after_validation_error(self):
        self.client.force_login(self.admin)
        response = self.client.post(reverse("add_scholar"), {
            "first_name": "Asha", "registration_number": "REG001",  # duplicate
            "username": "newstu", "password": "temppass1",
            "semester": "2", "supervisor": str(self.supervisor.id),
        })
        self.assertContains(response, "That registration number already exists.")
        self.assertContains(response, 'value="%d" selected' % self.supervisor.id)
        self.assertContains(response, 'value="temppass1"')

    def test_non_admin_gets_403(self):
        self.client.force_login(self.supervisor)
        self.assertEqual(self.client.get(reverse("add_scholar")).status_code, 403)


# ---------------------------------------------------------------
# Phase 2: declaration, payment, final submission
# ---------------------------------------------------------------

JPG = b"\xff\xd8\xff\xe0" + b"0" * 50
PDF = b"%PDF-1.4\n" + b"0" * 50
ZIP = b"PK\x03\x04" + b"0" * 50
DOC_FILES = {
    "photo": ("photo.jpg", JPG), "signature": ("sign.jpg", JPG), "ug_cert": ("ug.zip", ZIP),
    "pg_cert": ("pg.zip", ZIP), "aadhaar": ("aadhaar.jpg", JPG), "category_cert": ("cat.pdf", PDF),
}


class ApplicationBaseTestCase(BaseTestCase):
    def setUp(self):
        media = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, media, ignore_errors=True)
        override = override_settings(MEDIA_ROOT=media)
        override.enable()
        self.addCleanup(override.disable)
        self.candidate = make_user("cand@example.com", "student", self.college,
                                   email="cand@example.com", first_name="Asha", last_name="Patil")
        self.application = make_application(self.candidate, self.college)
        self.client.force_login(self.candidate)

    def tab_url(self, tab):
        return reverse("application_tab", args=[tab])

    def add_personal(self, application=None, category="GM"):
        return PersonalDetails.objects.create(
            application=application or self.application, father_name="Father", gender="female",
            date_of_birth="1995-01-01", category=category,
            permanent_address="Addr", correspondence_address="Addr",
        )

    def add_payment(self, application=None, ref="TXN000001", amount=1000):
        return Payment.objects.create(
            application=application or self.application, amount=amount, mode="upi",
            transaction_ref=ref, paid_on=timezone.localdate(),
            receipt=SimpleUploadedFile("receipt.pdf", PDF),
        )

    def complete(self, application=None, category="GM", with_payment=True):
        app = application or self.application
        self.add_personal(app, category)
        for level in ("ug", "pg"):
            AcademicRecord.objects.create(
                application=app, level=level, degree="BE", specialization="CSE", university="VTU",
                degree_type="full", result="first", passing_year=2018,
            )
        ProfessionalDetails.objects.create(application=app)
        ExaminationDetails.objects.create(application=app, department="Mathematics", faculty="Science",
                                          academic_year=2026, test_centre_1="Hubballi")
        if app.registration_type == "exempt":
            ExemptionDetails.objects.create(application=app, criterion="gate")
        for doc_type, (name, content) in DOC_FILES.items():
            if doc_type == "pg_cert" and app.programme_applied == "msc":
                continue
            UploadedDocument.objects.create(application=app, doc_type=doc_type,
                                            file=SimpleUploadedFile(name, content))
        Declaration.objects.create(application=app, agreed=True, place="Hubballi")
        if with_payment:
            fee = settings.APPLICATION_FEES.get(category, settings.APPLICATION_FEES["default"])
            self.add_payment(app, ref="TXN%06d" % app.id, amount=fee)

    def submit(self, confirm=True):
        return self.client.post(self.tab_url("submit"), {"confirm": "1"} if confirm else {})


class DeclarationTabTests(ApplicationBaseTestCase):
    def test_requires_agreed(self):
        response = self.client.post(self.tab_url("declaration"), {"place": "Hubballi"})
        self.assertContains(response, "You must agree to the declaration.")
        self.assertFalse(Declaration.objects.exists())

    def test_requires_place(self):
        response = self.client.post(self.tab_url("declaration"), {"agreed": "on"})
        self.assertContains(response, "This field is required.")
        self.assertFalse(Declaration.objects.exists())

    def test_saves_with_todays_date(self):
        response = self.client.post(self.tab_url("declaration"), {"agreed": "on", "place": "Hubballi"})
        self.assertRedirects(response, self.tab_url("declaration"))
        declaration = self.application.declaration
        self.assertTrue(declaration.agreed)
        self.assertEqual(declaration.declared_on, timezone.localdate())


@override_settings(PAYMENT_ENABLED=True)
class PaymentTabTests(ApplicationBaseTestCase):
    def post_payment(self, receipt=("receipt.pdf", PDF), **data):
        fields = {"mode": "upi", "transaction_ref": "UPI123456", "paid_on": timezone.localdate().isoformat()}
        fields.update(data)
        if receipt:
            fields["receipt"] = SimpleUploadedFile(*receipt)
        return self.client.post(self.tab_url("payment"), fields)

    def test_asks_for_personal_details_first(self):
        response = self.client.get(self.tab_url("payment"))
        self.assertContains(response, "personal details")
        self.assertNotContains(response, 'name="transaction_ref"')

    def test_fee_matches_category(self):
        for category, fee in (("SC", "500.00"), ("GM", "1000.00"), ("2A", "1000.00")):
            PersonalDetails.objects.filter(application=self.application).delete()
            self.add_personal(category=category)
            response = self.client.get(self.tab_url("payment"))
            self.assertContains(response, "&#8377; %s" % fee)

    def test_amount_is_set_by_server(self):
        self.add_personal(category="SC")
        response = self.post_payment(amount="1")
        self.assertRedirects(response, self.tab_url("payment"))
        payment = self.application.payment
        self.assertEqual(payment.amount, 500)
        self.assertTrue(payment.receipt.name.endswith("payment_receipt.pdf"))

    def test_duplicate_transaction_ref_rejected(self):
        other = make_user("other@example.com", "student", self.college)
        self.add_payment(make_application(other, self.college), ref="DUP123456")
        self.add_personal()
        response = self.post_payment(transaction_ref="dup123456")
        self.assertContains(response, "This transaction reference has already been used.")
        self.assertFalse(Payment.objects.filter(application=self.application).exists())

    def test_bad_transaction_ref_rejected(self):
        self.add_personal()
        for ref in ("ABC12", "ABC-123456"):
            response = self.post_payment(transaction_ref=ref)
            self.assertContains(response, "6 to 30 letters or digits")

    def test_future_paid_on_rejected(self):
        self.add_personal()
        tomorrow = timezone.localdate() + timedelta(days=1)
        response = self.post_payment(paid_on=tomorrow.isoformat())
        self.assertContains(response, "Payment date cannot be in the future.")

    def test_paid_on_before_application_rejected(self):
        self.add_personal()
        before = timezone.localdate(self.application.created_at) - timedelta(days=1)
        response = self.post_payment(paid_on=before.isoformat())
        self.assertContains(response, "cannot be before the application was created")

    def test_bad_receipt_rejected(self):
        self.add_personal()
        cases = [
            (("receipt.png", PDF), "must be a PDF/JPG/JPEG file"),
            (("receipt.pdf", b"%PDF" + b"0" * 300 * 1024), "less than 300 KB"),
            (("receipt.pdf", JPG), "does not match its type"),
            (None, "Choose a file first."),
        ]
        for receipt, message in cases:
            response = self.post_payment(receipt=receipt)
            self.assertContains(response, message)
        self.assertFalse(Payment.objects.filter(application=self.application).exists())

    def test_receipt_not_offered_on_upload_tab(self):
        response = self.client.get(self.tab_url("upload"))
        self.assertNotContains(response, "Payment receipt")
        self.client.post(self.tab_url("upload"), {"doc_type": "payment_receipt",
                                                   "file": SimpleUploadedFile("r.pdf", PDF)})
        self.assertFalse(UploadedDocument.objects.exists())


@override_settings(PAYMENT_ENABLED=True)
class FinalSubmissionTests(ApplicationBaseTestCase):
    def assert_blocked(self):
        response = self.submit()
        self.assertContains(response, "Your application is not complete yet.")
        self.assertContains(response, "<button type=\"button\" disabled>")
        self.application.refresh_from_db()
        self.assertEqual(self.application.status, "draft")
        self.assertIsNone(self.application.submitted_at)
        self.assertEqual(len(mail.outbox), 0)

    def test_blocked_when_empty(self):
        self.assert_blocked()

    def test_blocked_when_section_missing(self):
        self.complete()
        ProfessionalDetails.objects.filter(application=self.application).delete()
        self.assert_blocked()

    def test_blocked_when_document_missing(self):
        self.complete()
        UploadedDocument.objects.filter(application=self.application, doc_type="signature").delete()
        self.assert_blocked()

    def test_blocked_when_pg_record_missing_for_phd(self):
        self.complete()
        AcademicRecord.objects.filter(application=self.application, level="pg").delete()
        self.assert_blocked()

    def test_blocked_when_fee_no_longer_matches(self):
        self.complete(category="GM")
        PersonalDetails.objects.filter(application=self.application).update(category="SC")
        self.assert_blocked()

    def test_requires_confirmation(self):
        self.complete()
        response = self.submit(confirm=False)
        self.assertContains(response, "cannot edit after submission")
        self.application.refresh_from_db()
        self.assertEqual(self.application.status, "draft")

    def test_complete_application_shows_preview(self):
        self.complete()
        response = self.client.get(self.tab_url("submit"))
        self.assertContains(response, "Preview")
        self.assertContains(response, 'name="confirm"')
        self.assertNotContains(response, "disabled>")

    def test_submit_complete_application(self):
        self.complete()
        response = self.submit()
        self.assertRedirects(response, reverse("application_acknowledgement"))
        self.application.refresh_from_db()
        self.assertEqual(self.application.status, "submitted")
        self.assertIsNotNone(self.application.submitted_at)
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(mail.outbox[0].to, ["cand@example.com"])
        self.assertIn(self.application.registration_id, mail.outbox[0].body)
        self.assertIn(timezone.localtime(self.application.submitted_at).strftime("%d %b %Y, %H:%M"),
                      mail.outbox[0].body)

    def test_msc_does_not_need_pg(self):
        Application.objects.filter(pk=self.application.pk).update(programme_applied="msc")
        self.application.refresh_from_db()
        self.complete()
        self.assertRedirects(self.submit(), reverse("application_acknowledgement"))

    def test_exempt_needs_exemption_details(self):
        Application.objects.filter(pk=self.application.pk).update(registration_type="exempt")
        self.application.refresh_from_db()
        self.complete()
        ExemptionDetails.objects.filter(application=self.application).delete()
        self.assert_blocked()


@override_settings(PAYMENT_ENABLED=True)
class SubmittedApplicationLockTests(ApplicationBaseTestCase):
    def setUp(self):
        super().setUp()
        self.complete()
        self.submit()
        self.application.refresh_from_db()
        self.ack = reverse("application_acknowledgement")

    def test_every_tab_redirects_to_acknowledgement(self):
        tabs = ["personal", "academic", "professional", "examination", "exemption", "upload",
                "declaration", "payment", "submit"]
        for tab in tabs:
            self.assertRedirects(self.client.get(self.tab_url(tab)), self.ack)
            self.assertRedirects(self.client.get(self.tab_url(tab) + "?edit=1"), self.ack)
            self.assertRedirects(self.client.post(self.tab_url(tab), {}), self.ack)

    def test_posts_change_nothing(self):
        self.client.post(self.tab_url("personal"), {"father_name": "Changed", "gender": "male",
                                                    "date_of_birth": "1990-01-01", "nationality": "Indian",
                                                    "category": "SC", "permanent_address": "X",
                                                    "correspondence_address": "X"})
        self.client.post(self.tab_url("upload"), {"doc_type": "photo", "action": "delete"})
        self.client.post(self.tab_url("upload"), {"doc_type": "photo",
                                                   "file": SimpleUploadedFile("new.jpg", JPG)})
        self.client.post(self.tab_url("payment"), {"mode": "challan", "transaction_ref": "NEWREF999",
                                                    "paid_on": timezone.localdate().isoformat()})
        self.client.post(self.tab_url("submit"), {"confirm": "1"})
        self.assertEqual(self.application.personal.father_name, "Father")
        photo = UploadedDocument.objects.get(application=self.application, doc_type="photo")
        self.assertTrue(photo.file.name.endswith("photo.jpg"))
        self.assertEqual(Payment.objects.get(application=self.application).mode, "upi")
        self.assertEqual(len(mail.outbox), 1)

    def test_acknowledgement_page(self):
        response = self.client.get(self.ack)
        self.assertContains(response, self.application.registration_id)
        self.assertContains(response, "Asha Patil")
        self.assertContains(response, "BVB HUBLI")
        self.assertContains(response, "TXN%06d" % self.application.id)
        self.assertContains(response, "window.print()")

    def test_dashboard_shows_submitted(self):
        response = self.client.get(reverse("dashboard"))
        self.assertContains(response, "Submitted on")
        self.assertContains(response, self.ack)

    def test_other_candidate_cannot_open_my_acknowledgement(self):
        other = make_user("other@example.com", "student", self.college)
        make_application(other, self.college)
        self.client.force_login(other)
        response = self.client.get(self.ack)
        self.assertRedirects(response, self.tab_url("submit"))
        response = self.client.get(self.ack, follow=True)
        self.assertNotContains(response, self.application.registration_id)

    def test_draft_candidate_dashboard(self):
        other = make_user("other@example.com", "student", self.college)
        make_application(other, self.college)
        self.client.force_login(other)
        response = self.client.get(reverse("dashboard"))
        self.assertContains(response, "Draft")
        self.assertNotContains(response, self.ack)


@override_settings(PAYMENT_ENABLED=False)
class PaymentDisabledTests(ApplicationBaseTestCase):
    def test_complete_application_submits_without_payment(self):
        self.complete(with_payment=False)
        response = self.client.get(self.tab_url("submit"))
        self.assertNotContains(response, "Payment details")
        self.assertRedirects(self.submit(), reverse("application_acknowledgement"))
        self.application.refresh_from_db()
        self.assertEqual(self.application.status, "submitted")
        self.assertEqual(len(mail.outbox), 1)

    def test_payment_url_shows_later_message(self):
        self.add_personal()
        response = self.client.get(self.tab_url("payment"))
        self.assertContains(response, "Payment will be enabled later")
        self.assertNotContains(response, 'name="transaction_ref"')
        self.client.post(self.tab_url("payment"), {"mode": "upi", "transaction_ref": "UPI123456",
                                                    "paid_on": timezone.localdate().isoformat()})
        self.assertFalse(Payment.objects.exists())

    def test_payment_tab_greyed_out_and_skipped(self):
        response = self.client.get(self.tab_url("declaration"))
        self.assertContains(response, "<span>Payment (coming soon)</span>")
        self.assertNotContains(response, 'href="%s"' % self.tab_url("payment"))
        self.assertEqual(response.context["next_tab"], "submit")

    def test_receipt_url_404(self):
        self.add_payment()
        self.assertEqual(self.client.get(reverse("view_receipt")).status_code, 404)

    def test_acknowledgement_has_no_fee_lines(self):
        self.complete()  # an old payment row must still be ignored
        self.submit()
        response = self.client.get(reverse("application_acknowledgement"))
        self.assertContains(response, self.application.registration_id)
        self.assertNotContains(response, "Fee paid")
        self.assertNotContains(response, "Transaction reference")


# ---------------------------------------------------------------
# Phase 3: admin review and admission
# ---------------------------------------------------------------

class ReviewTestCase(ApplicationBaseTestCase):
    def setUp(self):
        super().setUp()
        self.complete(with_payment=False)
        self.submit()
        self.application.refresh_from_db()
        mail.outbox = []
        self.client.force_login(self.admin)
        self.detail_url = reverse("application_detail", args=[self.application.id])

    def approve(self, **data):
        fields = {"action": "approve", "approve-supervisor": self.supervisor.id,
                  "approve-registration_number": "PHD2026001", "approve-research_topic": "Graph theory",
                  "approve-remark": ""}
        fields.update({"approve-%s" % k: v for k, v in data.items()})
        with self.captureOnCommitCallbacks(execute=True):
            return self.client.post(self.detail_url, fields)

    def reject(self, remark):
        with self.captureOnCommitCallbacks(execute=True):
            return self.client.post(self.detail_url, {"action": "reject", "reject-remark": remark})


class ApplicationListAccessTests(ReviewTestCase):
    def test_admin_sees_only_own_college(self):
        other = make_user("far@example.com", "student", self.other_college)
        far = make_application(other, self.other_college, registration_id="RSFAR0001")
        response = self.client.get(reverse("application_list"))
        self.assertContains(response, self.application.registration_id)
        self.assertNotContains(response, far.registration_id)

    def test_filter_and_search(self):
        draft_user = make_user("draft@example.com", "student", self.college, first_name="Ravi")
        draft = make_application(draft_user, self.college, registration_id="RSDRAFT01")
        url = reverse("application_list")
        response = self.client.get(url, {"status": "submitted"})
        self.assertContains(response, self.application.registration_id)
        self.assertNotContains(response, draft.registration_id)
        response = self.client.get(url, {"q": "ravi"})
        self.assertContains(response, draft.registration_id)
        self.assertNotContains(response, self.application.registration_id)
        response = self.client.get(url, {"q": self.application.registration_id})
        self.assertContains(response, self.application.registration_id)
        self.assertNotContains(response, draft.registration_id)

    def test_dashboard_link_counts_awaiting(self):
        response = self.client.get(reverse("dashboard"))
        self.assertContains(response, "Applications (1 awaiting review)")

    def test_supervisor_and_student_get_403(self):
        for user in (self.supervisor, self.student, self.candidate):
            self.client.force_login(user)
            self.assertEqual(self.client.get(reverse("application_list")).status_code, 403)
            self.assertEqual(self.client.get(self.detail_url).status_code, 403)

    def test_admin_of_other_college_gets_403_on_detail(self):
        self.client.force_login(make_user("admin2", "admin", self.other_college))
        self.assertEqual(self.client.get(self.detail_url).status_code, 403)
        self.assertEqual(self.approve().status_code, 403)
        self.application.refresh_from_db()
        self.assertEqual(self.application.status, "submitted")

    def test_detail_shows_sections_documents_and_forms(self):
        response = self.client.get(self.detail_url)
        self.assertContains(response, "Personal Details")
        doc = UploadedDocument.objects.get(application=self.application, doc_type="photo")
        self.assertContains(response, reverse("view_document", args=[doc.id]))
        self.assertContains(response, "Not reviewed yet.")
        self.assertContains(response, 'value="%s"' % self.application.registration_id)
        self.assertEqual(self.client.get(reverse("view_document", args=[doc.id])).status_code, 200)


class RejectTests(ReviewTestCase):
    def test_reject_requires_remark(self):
        response = self.reject("   ")
        self.assertContains(response, "This field is required.")
        self.application.refresh_from_db()
        self.assertEqual(self.application.status, "submitted")
        self.assertFalse(self.application.reviews.exists())
        self.assertEqual(len(mail.outbox), 0)

    def test_reject_with_remark(self):
        response = self.reject("Category certificate is unreadable")
        self.assertRedirects(response, self.detail_url)
        self.application.refresh_from_db()
        self.assertEqual(self.application.status, "rejected")
        self.assertIsNotNone(self.application.reviewed_at)
        review = self.application.reviews.get()
        self.assertEqual((review.action, review.by), ("rejected", self.admin))
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn("Category certificate is unreadable", mail.outbox[0].body)
        self.assertFalse(Scholar.objects.filter(user=self.candidate).exists())

    def test_rejected_candidate_sees_status_and_remark(self):
        self.reject("Category certificate is unreadable")
        self.client.force_login(self.candidate)
        response = self.client.get(reverse("dashboard"))
        self.assertContains(response, "Rejected")
        self.assertContains(response, "Category certificate is unreadable")
        response = self.client.get(reverse("application_acknowledgement"))
        self.assertContains(response, "Rejected")


class ApproveTests(ReviewTestCase):
    def test_approve_creates_scholar_and_progress_update(self):
        response = self.approve()
        self.assertRedirects(response, self.detail_url)
        self.application.refresh_from_db()
        self.assertEqual(self.application.status, "approved")
        self.assertIsNotNone(self.application.reviewed_at)
        scholar = Scholar.objects.get(user=self.candidate)
        self.assertEqual(scholar.application, self.application)
        self.assertEqual(scholar.supervisor, self.supervisor)
        self.assertEqual(scholar.registration_number, "PHD2026001")
        self.assertEqual((scholar.current_semester, scholar.stage), (1, "coursework"))
        self.assertEqual(scholar.joined_on, timezone.localdate())
        update = scholar.updates.get()
        self.assertEqual((update.remark, update.updated_by), ("Admitted to programme", self.admin))
        self.assertEqual(self.application.reviews.get().action, "approved")
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn("PHD2026001", mail.outbox[0].body)

    def test_approving_twice_creates_one_scholar(self):
        self.approve()
        response = self.approve(registration_number="PHD2026002")
        self.assertContains(response, "cannot be reviewed")
        self.assertEqual(Scholar.objects.filter(user=self.candidate).count(), 1)
        self.assertEqual(self.application.reviews.count(), 1)
        self.assertEqual(len(mail.outbox), 1)

    def test_duplicate_registration_number_rejected(self):
        response = self.approve(registration_number=self.scholar.registration_number)
        self.assertContains(response, "A scholar with this registration number already exists.")
        self.application.refresh_from_db()
        self.assertEqual(self.application.status, "submitted")
        self.assertFalse(Scholar.objects.filter(user=self.candidate).exists())

    def test_supervisor_from_other_college_rejected(self):
        far_supervisor = make_user("farsup", "supervisor", self.other_college)
        response = self.approve(supervisor=far_supervisor.id)
        self.assertContains(response, "Select a valid choice.")
        self.assertFalse(Scholar.objects.filter(user=self.candidate).exists())

    def test_draft_application_cannot_be_approved(self):
        Application.objects.filter(pk=self.application.pk).update(status="draft")
        response = self.approve()
        self.assertContains(response, "cannot be reviewed")
        self.assertFalse(Scholar.objects.filter(user=self.candidate).exists())

    def test_approved_candidate_sees_scholar_view(self):
        self.approve()
        self.client.force_login(self.candidate)
        response = self.client.get(reverse("dashboard"))
        self.assertContains(response, "My progress")
        self.assertContains(response, "Admitted via application %s" % self.application.registration_id)
        self.assertContains(response, "Admitted to programme")
        self.assertContains(response, "Coursework")
        self.assertEqual(self.client.get(reverse("application_acknowledgement")).status_code, 200)

    def test_supervisor_sees_and_updates_new_scholar(self):
        self.approve()
        scholar = Scholar.objects.get(user=self.candidate)
        self.client.force_login(self.supervisor)
        response = self.client.get(reverse("dashboard"))
        self.assertContains(response, "PHD2026001")
        response = self.client.post(reverse("update_stage", args=[scholar.id]),
                                    {"stage": "comprehensive", "remark": "Coursework done"})
        self.assertRedirects(response, reverse("update_stage", args=[scholar.id]))
        scholar.refresh_from_db()
        self.assertEqual(scholar.stage, "comprehensive")
        self.assertEqual(scholar.updates.count(), 2)


# ---------------------------------------------------------------
# Phase 4: deadlines, record editing, supervisors, audit, reports
# ---------------------------------------------------------------

def days(n):
    return timezone.localdate() + timedelta(days=n)


def make_scholar(username, college, supervisor=None, stage="coursework", reg=None):
    user = make_user(username, "student", college, first_name=username.title())
    return Scholar.objects.create(user=user, supervisor=supervisor, stage=stage,
                                  registration_number=reg or username.upper())


class DeadlineStatusRuleTests(SimpleTestCase):
    def test_rule(self):
        today = timezone.localdate()
        for offset, expected in ((-3, "overdue"), (-1, "overdue"), (0, "soon"), (7, "soon"), (8, "ok")):
            self.assertEqual(deadline_status(today + timedelta(days=offset), today), expected, offset)


class DeadlineActionTests(BaseTestCase):
    def setUp(self):
        self.url = reverse("update_stage", args=[self.scholar.id])

    def add(self, title="Progress report", due=None):
        return self.client.post(self.url, {"action": "add_deadline", "title": title,
                                           "due_date": (due or days(10)).isoformat()})

    def make_deadline(self, due=None):
        return Deadline.objects.create(scholar=self.scholar, title="Seminar", due_date=due or days(10))

    def done_url(self, deadline):
        return reverse("deadline_done", args=[self.scholar.id, deadline.id])

    def assert_logged(self, action, count=1):
        self.assertEqual(AuditLog.objects.filter(action=action).count(), count)
        entry = AuditLog.objects.filter(action=action).first()
        self.assertEqual(entry.college, self.college)
        return entry

    def test_supervisor_adds_deadline(self):
        self.client.force_login(self.supervisor)
        self.assertRedirects(self.add(), self.url)
        deadline = Deadline.objects.get(scholar=self.scholar)
        self.assertEqual((deadline.title, deadline.created_by), ("Progress report", self.supervisor))
        entry = self.assert_logged("deadline.create")
        self.assertEqual(entry.user, self.supervisor)
        self.assertIn("Progress report", entry.details)

    def test_past_date_rejected_on_create(self):
        self.client.force_login(self.supervisor)
        response = self.add(due=days(-1))
        self.assertContains(response, "The due date cannot be in the past.")
        self.assertFalse(Deadline.objects.exists())
        self.assertFalse(AuditLog.objects.exists())

    def test_mark_done_and_undo(self):
        deadline = self.make_deadline()
        self.client.force_login(self.supervisor)
        self.assertRedirects(self.client.post(self.done_url(deadline), {"done": "1"}), self.url)
        deadline.refresh_from_db()
        self.assertTrue(deadline.is_done)
        self.assertEqual(deadline.done_by, self.supervisor)
        self.assertIsNotNone(deadline.done_at)
        self.assert_logged("deadline.done")

        self.client.post(self.done_url(deadline), {"done": "0"})
        deadline.refresh_from_db()
        self.assertFalse(deadline.is_done)
        self.assertIsNone(deadline.done_at)
        self.assertIsNone(deadline.done_by)
        self.assert_logged("deadline.undo")

    def test_done_requires_post(self):
        deadline = self.make_deadline()
        self.client.force_login(self.supervisor)
        self.assertEqual(self.client.get(self.done_url(deadline)).status_code, 405)

    def test_edit_pending_deadline(self):
        deadline = self.make_deadline()
        self.client.force_login(self.supervisor)
        url = reverse("deadline_edit", args=[self.scholar.id, deadline.id])
        self.assertEqual(self.client.get(url).status_code, 200)
        self.assertRedirects(self.client.post(url, {"title": "Seminar talk", "due_date": days(12).isoformat()}),
                             self.url)
        deadline.refresh_from_db()
        self.assertEqual((deadline.title, deadline.due_date), ("Seminar talk", days(12)))
        self.assertIn("title: Seminar → Seminar talk", self.assert_logged("deadline.edit").details)

    def test_other_supervisor_gets_403(self):
        deadline = self.make_deadline()
        self.client.force_login(self.other_supervisor)
        self.assertEqual(self.add().status_code, 403)
        self.assertEqual(self.client.post(self.done_url(deadline), {"done": "1"}).status_code, 403)
        self.assertEqual(self.client.get(reverse("deadline_edit", args=[self.scholar.id, deadline.id])).status_code,
                         403)
        deadline.refresh_from_db()
        self.assertFalse(deadline.is_done)
        self.assertEqual(Deadline.objects.count(), 1)

    def test_student_cannot_add_or_mark(self):
        deadline = self.make_deadline()
        self.client.force_login(self.student)
        self.assertEqual(self.add().status_code, 403)
        self.assertEqual(self.client.post(self.done_url(deadline), {"done": "1"}).status_code, 403)
        self.assertEqual(Deadline.objects.count(), 1)

    def test_only_admin_can_delete(self):
        deadline = self.make_deadline()
        url = reverse("deadline_delete", args=[self.scholar.id, deadline.id])
        self.client.force_login(self.supervisor)
        self.assertEqual(self.client.get(url).status_code, 403)
        self.assertEqual(self.client.post(url).status_code, 403)
        self.assertTrue(Deadline.objects.filter(pk=deadline.pk).exists())

        self.client.force_login(self.admin)
        self.assertContains(self.client.get(url), "Delete deadline?")
        self.assertTrue(Deadline.objects.filter(pk=deadline.pk).exists())
        self.assertRedirects(self.client.post(url), self.url)
        self.assertFalse(Deadline.objects.filter(pk=deadline.pk).exists())
        self.assert_logged("deadline.delete")

    def test_stage_update_is_audited(self):
        self.client.force_login(self.supervisor)
        self.client.post(self.url, {"stage": "comprehensive", "remark": "Done"})
        entry = self.assert_logged("stage.update")
        self.assertIn("Coursework → Comprehensive Exam", entry.details)


class ScholarEditTests(BaseTestCase):
    def setUp(self):
        self.url = reverse("scholar_edit", args=[self.scholar.id])
        self.client.force_login(self.admin)

    def data(self, **changes):
        data = {"first_name": "Asha", "last_name": "Patil", "email": "asha@example.com",
                "registration_number": "REG001", "current_semester": "1", "research_topic": "",
                "supervisor": str(self.supervisor.id), "joined_on": ""}
        data.update(changes)
        return data

    def test_edit_and_audit_old_to_new(self):
        response = self.client.post(self.url, self.data(current_semester="2", research_topic="Graphs",
                                                        supervisor=str(self.other_supervisor.id)))
        self.assertRedirects(response, reverse("update_stage", args=[self.scholar.id]))
        self.scholar.refresh_from_db()
        self.assertEqual((self.scholar.current_semester, self.scholar.research_topic), (2, "Graphs"))
        self.assertEqual(self.scholar.supervisor, self.other_supervisor)
        self.assertEqual(self.scholar.user.first_name, "Asha")
        details = AuditLog.objects.get(action="scholar.edit").details
        self.assertIn("semester: 1 → 2", details)
        self.assertIn("topic: - → Graphs", details)
        self.assertIn("supervisor: sup1 → sup2", details)

    def test_duplicate_registration_number_rejected(self):
        make_scholar("stu9", self.college, reg="REG009")
        response = self.client.post(self.url, self.data(registration_number="REG009"))
        self.assertContains(response, "A scholar with this registration number already exists.")
        self.scholar.refresh_from_db()
        self.assertEqual(self.scholar.registration_number, "REG001")

    def test_supervisor_from_other_college_rejected(self):
        far = make_user("farsup", "supervisor", self.other_college)
        response = self.client.post(self.url, self.data(supervisor=str(far.id)))
        self.assertContains(response, "Select a valid choice.")
        self.scholar.refresh_from_db()
        self.assertEqual(self.scholar.supervisor, self.supervisor)

    def test_semester_range(self):
        self.assertContains(self.client.post(self.url, self.data(current_semester="13")),
                            "less than or equal to 12")

    def test_only_same_college_admin(self):
        self.client.force_login(make_user("admin2", "admin", self.other_college))
        self.assertEqual(self.client.get(self.url).status_code, 403)
        self.assertEqual(self.client.post(self.url, self.data(current_semester="5")).status_code, 403)
        self.client.force_login(self.supervisor)
        self.assertEqual(self.client.get(self.url).status_code, 403)
        self.scholar.refresh_from_db()
        self.assertEqual(self.scholar.current_semester, 1)


class SupervisorManagementTests(BaseTestCase):
    def setUp(self):
        self.client.force_login(self.admin)

    def add(self, password):
        return self.client.post(reverse("supervisor_add"), {
            "first_name": "Neha", "last_name": "Rao", "email": "neha@example.com",
            "username": "neha", "password": password,
        })

    def toggle(self, user, active):
        return self.client.post(reverse("supervisor_toggle", args=[user.id]), {"active": "1" if active else "0"},
                                follow=True)

    def test_list_shows_counts_for_own_college_only(self):
        make_user("farsup", "supervisor", self.other_college)
        response = self.client.get(reverse("supervisor_list"))
        self.assertContains(response, "sup1")
        self.assertNotContains(response, "farsup")
        counts = {s.username: s.scholar_count for s in response.context["supervisors"]}
        self.assertEqual(counts, {"sup1": 1, "sup2": 0})

    def test_add_supervisor(self):
        response = self.add("password")
        self.assertContains(response, "too common")
        self.assertFalse(User.objects.filter(username="neha").exists())

        self.assertRedirects(self.add("Str0ng-Pass-2026"), reverse("supervisor_list"))
        neha = User.objects.get(username="neha")
        self.assertEqual((neha.profile.role, neha.profile.college), ("supervisor", self.college))
        self.assertTrue(neha.check_password("Str0ng-Pass-2026"))
        self.assertEqual(AuditLog.objects.get(action="supervisor.create").user, self.admin)

    def test_edit_supervisor(self):
        url = reverse("supervisor_edit", args=[self.other_supervisor.id])
        self.client.post(url, {"first_name": "Kiran", "last_name": "Desai", "email": "kiran@example.com"})
        self.other_supervisor.refresh_from_db()
        self.assertEqual(self.other_supervisor.get_full_name(), "Kiran Desai")
        self.assertIn("first name: - → Kiran", AuditLog.objects.get(action="supervisor.edit").details)

    def test_deactivation_blocked_while_supervising(self):
        response = self.toggle(self.supervisor, active=False)
        self.assertContains(response, "Reassign them before deactivating")
        self.supervisor.refresh_from_db()
        self.assertTrue(self.supervisor.is_active)
        self.assertFalse(AuditLog.objects.exists())

    def test_deactivated_supervisor_cannot_log_in(self):
        self.toggle(self.other_supervisor, active=False)
        self.other_supervisor.refresh_from_db()
        self.assertFalse(self.other_supervisor.is_active)
        self.assertTrue(AuditLog.objects.filter(action="supervisor.deactivate").exists())
        self.client.logout()
        response = self.client.post(reverse("login", args=[self.college.id, "supervisor"]),
                                    {"username": "sup2", "password": PASSWORD})
        self.assertContains(response, "Account is disabled, contact admin.")
        self.assertNotIn("_auth_user_id", self.client.session)

        self.client.force_login(self.admin)
        self.toggle(self.other_supervisor, active=True)
        self.other_supervisor.refresh_from_db()
        self.assertTrue(self.other_supervisor.is_active)

    def test_other_college_admin_gets_403(self):
        self.client.force_login(make_user("admin2", "admin", self.other_college))
        self.assertEqual(self.client.get(reverse("supervisor_edit", args=[self.other_supervisor.id])).status_code,
                         403)
        self.assertEqual(self.client.post(reverse("supervisor_toggle", args=[self.other_supervisor.id]),
                                          {"active": "0"}).status_code, 403)
        self.other_supervisor.refresh_from_db()
        self.assertTrue(self.other_supervisor.is_active)

    def test_non_admin_gets_403(self):
        self.client.force_login(self.supervisor)
        for name in ("supervisor_list", "supervisor_add", "audit_log", "export_scholars"):
            self.assertEqual(self.client.get(reverse(name)).status_code, 403, name)


class AuditLogPageTests(BaseTestCase):
    def test_own_college_filter_and_pagination(self):
        for i in range(30):
            AuditLog.objects.create(user=self.admin, college=self.college, action="stage.update",
                                    target_type="scholar", target_id=self.scholar.id, details="entry %d" % i)
        AuditLog.objects.create(user=self.admin, college=self.college, action="deadline.create",
                                target_type="deadline", target_id=1, details="deadline entry")
        AuditLog.objects.create(college=self.other_college, action="stage.update", target_type="scholar",
                                target_id=99, details="far away")
        self.client.force_login(self.admin)
        response = self.client.get(reverse("audit_log"))
        self.assertEqual(len(response.context["page"]), 25)
        self.assertContains(response, "Page 1 of 2")
        self.assertContains(response, "deadline entry")  # newest first
        self.assertNotContains(response, "far away")
        response = self.client.get(reverse("audit_log"), {"action": "deadline.create"})
        self.assertEqual(len(response.context["page"]), 1)

        self.client.force_login(make_user("admin2", "admin", self.other_college))
        response = self.client.get(reverse("audit_log"))
        self.assertContains(response, "far away")
        self.assertNotContains(response, "deadline entry")


class ReviewAuditTests(ReviewTestCase):
    def test_approve_and_reject_are_audited(self):
        self.approve()
        entry = AuditLog.objects.get(action="application.approve")
        self.assertEqual((entry.user, entry.college, entry.target_id), (self.admin, self.college,
                                                                         self.application.id))
        self.assertTrue(AuditLog.objects.filter(action="application.submit").exists())

    def test_reject_is_audited(self):
        self.reject("Incomplete")
        self.assertIn("Incomplete", AuditLog.objects.get(action="application.reject").details)

    def test_pages_render_when_acting_user_was_deleted(self):
        other_admin = make_user("admin3", "admin", self.college)
        self.client.force_login(other_admin)
        self.reject("Incomplete")
        other_admin.delete()
        self.client.force_login(self.admin)
        self.assertContains(self.client.get(self.detail_url), "Incomplete")
        self.assertContains(self.client.get(reverse("audit_log")), "application.reject")


class ExportTests(BaseTestCase):
    def setUp(self):
        Deadline.objects.create(scholar=self.scholar, title="Synopsis", due_date=days(-3))
        make_scholar("stu2", self.college, self.supervisor, stage="research")
        make_scholar("far1", self.other_college, stage="research")
        self.client.force_login(self.admin)

    def rows(self, **params):
        response = self.client.get(reverse("export_scholars"), params)
        self.assertEqual(response["Content-Type"], "text/csv; charset=utf-8")
        return [line.split(",") for line in response.content.decode("utf-8-sig").strip().splitlines()]

    def test_header_and_own_college_only(self):
        rows = self.rows()
        self.assertEqual(rows[0], ["Registration no.", "Name", "Supervisor", "Semester", "Stage",
                                   "Next deadline", "Status"])
        self.assertEqual(sorted(r[0] for r in rows[1:]), ["REG001", "STU2"])
        reg001 = next(r for r in rows if r[0] == "REG001")
        self.assertEqual(reg001[5:], ["Synopsis (%s)" % days(-3).isoformat(), "Overdue"])
        self.assertTrue(AuditLog.objects.filter(action="report.export").exists())

    def test_stage_filter_applied(self):
        rows = self.rows(stage="research")
        self.assertEqual([r[0] for r in rows[1:]], ["STU2"])
        self.assertIn("Research Work", AuditLog.objects.get(action="report.export").details)


class DashboardDeadlineTests(BaseTestCase):
    def setUp(self):
        Deadline.objects.create(scholar=self.scholar, title="Synopsis", due_date=days(-3))
        Deadline.objects.create(scholar=self.scholar, title="Seminar", due_date=days(2))
        Deadline.objects.create(scholar=self.scholar, title="Old", due_date=days(-10), is_done=True,
                                done_at=timezone.now())
        later = make_scholar("stu2", self.college, self.supervisor, stage="research")
        Deadline.objects.create(scholar=later, title="Paper", due_date=days(30))

    def test_admin_cards_and_filters(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("dashboard"))
        self.assertEqual((response.context["overdue_count"], response.context["soon_count"]), (1, 1))
        cards = {key: count for key, label, count in response.context["stage_cards"]}
        self.assertEqual((cards["coursework"], cards["research"]), (1, 1))
        response = self.client.get(reverse("dashboard"), {"due": "overdue"})
        self.assertEqual([r["scholar"] for r in response.context["rows"]], [self.scholar])
        response = self.client.get(reverse("dashboard"), {"stage": "research"})
        self.assertEqual([r["scholar"].registration_number for r in response.context["rows"]], ["STU2"])

    def test_supervisor_dashboard(self):
        self.client.force_login(self.supervisor)
        response = self.client.get(reverse("dashboard"))
        self.assertEqual(response.context["overdue_count"], 1)
        self.assertContains(response, '<span class="tag overdue">Synopsis')
        self.assertContains(response, '<span class="tag ok">Paper')

    def test_scholar_dashboard_separates_done(self):
        self.client.force_login(self.student)
        response = self.client.get(reverse("dashboard"))
        self.assertContains(response, '<span class="tag overdue">Overdue</span>')
        self.assertContains(response, '<span class="tag soon">Due soon</span>')
        self.assertContains(response, "Completed")
        self.assertEqual([d.title for d in response.context["done"]], ["Old"])

    def test_query_count_is_constant(self):
        def count_queries(user):
            self.client.force_login(user)
            with CaptureQueriesContext(connection) as ctx:
                self.client.get(reverse("dashboard"))
            return len(ctx)

        def add_scholars(n, start):
            for i in range(start, start + n):
                s = make_scholar("bulk%d" % i, self.college, self.supervisor)
                Deadline.objects.create(scholar=s, title="T", due_date=days(i))

        add_scholars(1, 0)  # 3 scholars in total
        admin_queries, supervisor_queries = count_queries(self.admin), count_queries(self.supervisor)
        add_scholars(7, 10)  # 10 scholars in total
        self.client.force_login(self.admin)
        with self.assertNumQueries(admin_queries):
            self.client.get(reverse("dashboard"))
        self.client.force_login(self.supervisor)
        with self.assertNumQueries(supervisor_queries):
            self.client.get(reverse("dashboard"))


# ---------------------------------------------------------------
# Phase 5: messaging, broadcast, reminders
# ---------------------------------------------------------------

class MessagingBaseTestCase(BaseTestCase):
    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        cls.admin2 = make_user("admin2", "admin", cls.college)
        cls.stu2 = make_scholar("stu2", cls.college, cls.other_supervisor, stage="research").user
        cls.candidate = make_user("cand@example.com", "student", cls.college)
        make_application(cls.candidate, cls.college)
        cls.far_admin = make_user("faradmin", "admin", cls.other_college)
        cls.far_scholar = make_scholar("far1", cls.other_college).user
        cls.inactive = make_user("gone", "supervisor", cls.college, is_active=False)

    def thread_url(self, user):
        return reverse("message_thread", args=[user.id])

    def send(self, sender, recipient, body="Hello"):
        self.client.force_login(sender)
        return self.client.post(self.thread_url(recipient), {"body": body})


class CanMessageMatrixTests(MessagingBaseTestCase):
    def test_allowed_pairs(self):
        allowed = [
            (self.admin, self.student), (self.admin, self.stu2), (self.admin, self.supervisor),
            (self.admin, self.admin2), (self.supervisor, self.student), (self.student, self.supervisor),
            (self.other_supervisor, self.stu2), (self.stu2, self.other_supervisor), (self.supervisor, self.admin),
        ]
        for sender, recipient in allowed:
            self.assertTrue(can_message(sender, recipient), (sender.username, recipient.username))

    def test_blocked_pairs(self):
        blocked = [
            (self.student, self.stu2), (self.stu2, self.student),                      # scholar <-> scholar
            (self.supervisor, self.stu2), (self.student, self.other_supervisor),       # not their supervisor
            (self.student, self.admin),                                                # scholar can't start with admin
            (self.admin, self.far_scholar), (self.far_admin, self.student),            # cross-college
            (self.far_scholar, self.admin), (self.supervisor, self.far_admin),
            (self.admin, self.candidate), (self.candidate, self.admin),                # candidates
            (self.candidate, self.supervisor),
            (self.admin, self.inactive), (self.inactive, self.admin),                  # inactive
            (self.admin, self.admin), (self.admin, None),
        ]
        for sender, recipient in blocked:
            self.assertFalse(can_message(sender, recipient),
                             (sender.username, getattr(recipient, "username", None)))

    def test_scholar_may_reply_to_admin_who_wrote(self):
        self.assertFalse(can_message(self.student, self.admin))
        Message.objects.create(sender=self.admin, recipient=self.student, body="Hi")
        self.assertTrue(can_message(self.student, self.admin))
        self.assertFalse(can_message(self.student, self.admin2))

    def test_allowed_recipients_matches_can_message(self):
        Message.objects.create(sender=self.admin, recipient=self.student, body="Hi")
        users = list(User.objects.all())
        for sender in users:
            expected = {u.username for u in users if can_message(sender, u)}
            self.assertEqual({u.username for u in allowed_recipients(sender)}, expected, sender.username)


class MessageSendTests(MessagingBaseTestCase):
    def test_send_and_audit_without_body(self):
        response = self.send(self.supervisor, self.student, "Please send the draft")
        self.assertRedirects(response, self.thread_url(self.student) + "#latest", fetch_redirect_response=False)
        message = Message.objects.get()
        self.assertEqual((message.sender, message.recipient, message.body),
                         (self.supervisor, self.student, "Please send the draft"))
        entry = AuditLog.objects.get(action="message.send")
        self.assertIn("stu1", entry.details)
        self.assertNotIn("draft", entry.details)

    def test_empty_and_too_long_body_rejected(self):
        response = self.send(self.supervisor, self.student, "   ")
        self.assertContains(response, "Write a message first.")
        response = self.send(self.supervisor, self.student, "x" * 2001)
        self.assertContains(response, "at most 2000 characters")
        self.assertContains(response, "x" * 2001)  # typed text kept
        self.assertFalse(Message.objects.exists())

    def test_new_message_form(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("inbox"))
        self.assertContains(response, 'value="%d"' % self.student.id)
        self.assertNotContains(response, 'value="%d"' % self.candidate.id)
        response = self.client.post(reverse("inbox"), {"recipient": self.student.id, "body": " "})
        self.assertContains(response, "Write a message first.")
        response = self.client.post(reverse("inbox"), {"recipient": self.student.id, "body": "Welcome"})
        self.assertRedirects(response, self.thread_url(self.student))
        self.client.force_login(self.student)
        response = self.client.post(reverse("inbox"), {"recipient": self.stu2.id, "body": "Hi"})
        self.assertEqual(response.status_code, 403)

    def test_blocked_pair_gets_403(self):
        self.assertEqual(self.send(self.student, self.stu2).status_code, 403)
        self.assertEqual(self.client.get(self.thread_url(self.stu2)).status_code, 403)
        self.assertEqual(self.send(self.admin, self.far_scholar).status_code, 403)
        self.assertFalse(Message.objects.exists())

    def test_opening_thread_marks_read_and_badge_counts(self):
        for body in ("one", "two"):
            Message.objects.create(sender=self.supervisor, recipient=self.student, body=body)
        Message.objects.create(sender=self.admin, recipient=self.student, body="three")
        self.client.force_login(self.student)
        response = self.client.get(reverse("dashboard"))
        self.assertEqual(response.context["unread_messages"], 3)
        self.assertContains(response, 'id="unread-badge" class="badge">3</span>')
        self.client.get(self.thread_url(self.supervisor))
        self.assertEqual(Message.objects.filter(recipient=self.student, is_read=False).count(), 1)
        self.assertTrue(all(m.read_at for m in Message.objects.filter(sender=self.supervisor)))
        self.assertEqual(json.loads(self.client.get(reverse("unread_count")).content), {"unread": 1})

    def test_body_is_escaped_in_html(self):
        Message.objects.create(sender=self.supervisor, recipient=self.student, body="<script>alert(1)</script>\nok")
        self.client.force_login(self.student)
        response = self.client.get(self.thread_url(self.supervisor))
        self.assertContains(response, "&lt;script&gt;alert(1)&lt;/script&gt;<br>ok")
        self.assertNotContains(response, "<script>alert(1)")


class MessagePollTests(MessagingBaseTestCase):
    def test_poll_returns_only_newer_messages_in_my_thread(self):
        first = Message.objects.create(sender=self.supervisor, recipient=self.student, body="first")
        Message.objects.create(sender=self.admin, recipient=self.student, body="other thread")
        second = Message.objects.create(sender=self.supervisor, recipient=self.student,
                                        body="<b>bold</b> & <script>x</script>")
        self.client.force_login(self.student)
        response = self.client.get(reverse("message_poll", args=[self.supervisor.id]), {"after": first.id})
        self.assertEqual(response["Content-Type"], "application/json")
        for raw in (b"<", b">", b"&"):
            self.assertNotIn(raw, response.content)
        data = json.loads(response.content)
        self.assertEqual([m["id"] for m in data["messages"]], [second.id])
        self.assertEqual(data["messages"][0]["body"], "<b>bold</b> & <script>x</script>")
        self.assertFalse(data["messages"][0]["mine"])
        self.assertTrue(Message.objects.get(pk=second.pk).is_read)

    def test_poll_other_users_thread_is_403(self):
        Message.objects.create(sender=self.other_supervisor, recipient=self.stu2, body="private")
        self.client.force_login(self.student)
        response = self.client.get(reverse("message_poll", args=[self.stu2.id]))
        self.assertEqual(response.status_code, 403)
        self.assertNotIn(b"private", response.content)


class BroadcastTests(MessagingBaseTestCase):
    def post(self, **data):
        self.client.force_login(self.admin)
        fields = {"group": "stage", "stage": "research", "body": "Seminar on Friday", "action": "send"}
        fields.update(data)
        return self.client.post(reverse("broadcast"), fields, follow=True)

    def test_by_stage_reaches_exactly_that_group(self):
        make_scholar("stu3", self.college, self.supervisor, stage="research")
        make_scholar("stu4", self.college, self.supervisor, stage="writing")
        make_scholar("far2", self.other_college, stage="research")
        inactive = make_scholar("stu5", self.college, self.supervisor, stage="research")
        inactive.user.is_active = False
        inactive.user.save()

        response = self.post()
        self.assertContains(response, "Broadcast sent to 2 scholars")
        recipients = set(Message.objects.values_list("recipient__username", flat=True))
        self.assertEqual(recipients, {"stu2", "stu3"})
        self.assertTrue(all(m.is_broadcast and m.broadcast_id for m in Message.objects.all()))
        sent = Broadcast.objects.get()
        self.assertEqual((sent.group_label, sent.recipient_count, sent.college), ("Stage: Research Work", 2,
                                                                                 self.college))
        entry = AuditLog.objects.get(action="message.broadcast")
        self.assertEqual(entry.details, "Stage: Research Work: 2 recipients")
        self.assertNotIn("Seminar", entry.details)

        self.client.force_login(self.stu2)
        self.assertContains(self.client.get(reverse("inbox")), "Broadcast</span>")
        self.assertTrue(can_message(self.stu2, self.admin))  # may reply

    def test_preview_sends_nothing(self):
        response = self.post(action="preview")
        self.assertContains(response, "This will reach <b>1</b> scholar")
        self.assertFalse(Message.objects.exists())

    def test_empty_group_sends_nothing(self):
        response = self.post(stage="submitted")
        self.assertContains(response, "nothing was sent")
        self.assertFalse(Message.objects.exists())
        self.assertFalse(Broadcast.objects.exists())

    def test_other_groups(self):
        self.post(group="supervisor", supervisor=self.supervisor.id, stage="")
        self.assertEqual(list(Message.objects.values_list("recipient__username", flat=True)), ["stu1"])
        self.assertEqual(Broadcast.objects.get().group_label, "Scholars of sup1")

    def test_non_admin_gets_403(self):
        for user in (self.supervisor, self.student):
            self.client.force_login(user)
            self.assertEqual(self.client.get(reverse("broadcast")).status_code, 403)
            self.assertEqual(self.client.post(reverse("broadcast"), {"group": "all", "body": "x",
                                                                     "action": "send"}).status_code, 403)
        self.assertFalse(Message.objects.exists())


class ReminderTests(BaseTestCase):
    def setUp(self):
        self.student.email = "stu1@example.com"
        self.student.save()

    def deadline(self, offset, **extra):
        return Deadline.objects.create(scholar=self.scholar, title="Due %+d" % offset, due_date=days(offset), **extra)

    def run_command(self):
        out = io.StringIO()
        call_command("send_deadline_reminders", stdout=out)
        return out.getvalue().strip()

    def test_window_repeat_and_resend(self):
        five, six = self.deadline(5), self.deadline(6)
        self.deadline(10)
        self.deadline(-1)
        self.deadline(3, is_done=True)

        self.assertTrue(self.run_command().startswith("2 reminders sent"))
        self.assertEqual(sorted(m.subject for m in mail.outbox), ["Deadline reminder: Due +5",
                                                                  "Deadline reminder: Due +6"])
        self.assertIn("in 5 days", next(m.body for m in mail.outbox if "+5" in m.subject))
        self.assertEqual(Message.objects.filter(sender=self.supervisor, recipient=self.student).count(), 2)

        self.assertEqual(self.run_command(), "0 reminders sent")
        self.assertEqual(len(mail.outbox), 2)

        Deadline.objects.filter(pk=five.pk).update(last_reminded_at=timezone.now() - timedelta(hours=25))
        Deadline.objects.filter(pk=six.pk).update(last_reminded_at=timezone.now() - timedelta(hours=23))
        self.assertTrue(self.run_command().startswith("1 reminder sent"))
        self.assertEqual(len(mail.outbox), 3)
        self.assertIn("+5", mail.outbox[-1].subject)

    def test_no_supervisor_skips_portal_message(self):
        Scholar.objects.filter(pk=self.scholar.pk).update(supervisor=None)
        self.deadline(2)
        counts = send_deadline_reminders()
        self.assertEqual((counts["reminders"], counts["emails"], counts["messages"]), (1, 1, 0))
        self.assertFalse(Message.objects.exists())

    def test_admin_button_only_own_college(self):
        self.deadline(4)
        far = make_scholar("far1", self.other_college)
        Deadline.objects.create(scholar=far, title="Far", due_date=days(4))
        self.client.force_login(self.admin)
        response = self.client.post(reverse("send_reminders"), follow=True)
        self.assertContains(response, "1 reminder sent")
        self.assertIsNone(Deadline.objects.get(title="Far").last_reminded_at)
        self.assertTrue(AuditLog.objects.filter(action="reminders.send").exists())
        self.client.force_login(self.supervisor)
        self.assertEqual(self.client.post(reverse("send_reminders")).status_code, 403)
        self.client.force_login(self.admin)
        self.assertEqual(self.client.get(reverse("send_reminders")).status_code, 405)


class InboxQueryCountTests(MessagingBaseTestCase):
    def test_inbox_query_count_is_constant(self):
        def converse(n, start):
            for i in range(start, start + n):
                user = make_scholar("q%d" % i, self.college, self.supervisor).user
                Message.objects.create(sender=self.admin, recipient=user, body="Hi %d" % i)
                Message.objects.create(sender=user, recipient=self.admin, body="Reply %d" % i)

        converse(3, 0)
        self.client.force_login(self.admin)
        with CaptureQueriesContext(connection) as ctx:
            response = self.client.get(reverse("inbox"))
        self.assertEqual(len(response.context["conversations"]), 3)
        converse(7, 10)
        with self.assertNumQueries(len(ctx)):
            response = self.client.get(reverse("inbox"))
        self.assertEqual(len(response.context["conversations"]), 10)
        self.assertEqual(response.context["conversations"][0]["unread"], 1)


# ---------------------------------------------------------------
# Phase 6: security, backup and restore
# ---------------------------------------------------------------

STRONG = "Str0ng-Pass-2026!"


class LoginLockoutTests(BaseTestCase):
    def setUp(self):
        self.url = reverse("login", args=[self.college.id, "supervisor"])

    def attempt(self, username="sup1", password="wrong-password"):
        return self.client.post(self.url, {"username": username, "password": password})

    def test_locked_after_five_failures(self):
        for _ in range(4):
            self.assertContains(self.attempt(), "Incorrect username or password")
        self.assertContains(self.attempt(), "Too many attempts. Try again in 15 minutes.")
        response = self.attempt(password=PASSWORD)  # right password while locked
        self.assertContains(response, "Too many attempts. Try again in 15 minutes.")
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertEqual(LoginAttempt.objects.filter(username="sup1").count(), 5)  # locked tries not recorded
        entry = AuditLog.objects.get(action="login.locked")
        self.assertEqual((entry.target_id, entry.college), (self.supervisor.id, self.college))
        self.assertNotIn("wrong-password", entry.details)

    def test_unknown_username_gets_same_message(self):
        for _ in range(5):
            response = self.attempt(username="nobody")
        self.assertContains(response, "Too many attempts. Try again in 15 minutes.")
        self.assertContains(self.attempt(), "Incorrect username or password")  # other usernames unaffected

    def test_unlocks_after_15_minutes(self):
        for _ in range(5):
            self.attempt()
        now = timezone.now()
        with mock.patch("django.utils.timezone.now", return_value=now + timedelta(minutes=10)):
            self.assertContains(self.attempt(password=PASSWORD), "Try again in 5 minutes")
        with mock.patch("django.utils.timezone.now", return_value=now + timedelta(minutes=16)):
            response = self.attempt(password=PASSWORD)
        self.assertRedirects(response, reverse("dashboard"), fetch_redirect_response=False)

    def test_success_resets_counter(self):
        for _ in range(4):
            self.attempt()
        self.assertRedirects(self.attempt(password=PASSWORD), reverse("dashboard"), fetch_redirect_response=False)
        self.client.logout()
        for _ in range(4):
            self.assertContains(self.attempt(), "Incorrect username or password")


class OtpLimitTests(BaseTestCase):
    def setUp(self):
        self.user = make_user("cand@example.com", "student", self.college, is_active=False)
        self.application = make_application(self.user, self.college, otp_code="123456",
                                             otp_created=timezone.now() - timedelta(minutes=2))
        session = self.client.session
        session["otp_user"] = self.user.id
        session.save()

    def test_sixth_try_invalid_even_with_right_code(self):
        for _ in range(4):
            self.assertContains(self.client.post(reverse("verify_otp"), {"otp": "000000"}), "Wrong or expired OTP")
        self.assertContains(self.client.post(reverse("verify_otp"), {"otp": "000000"}), "Too many wrong attempts")
        response = self.client.post(reverse("verify_otp"), {"otp": "123456"})
        self.assertContains(response, "no longer valid")
        self.user.refresh_from_db()
        self.assertFalse(self.user.is_active)
        self.assertTrue(AuditLog.objects.filter(action="otp.locked").exists())

    def resend(self):
        return self.client.post(reverse("verify_otp"), {"resend": "1"})

    def test_resend_cooldown_and_hourly_limit(self):
        self.assertContains(self.resend(), "A new OTP has been sent")
        self.assertContains(self.resend(), "Please wait")
        for _ in range(5):
            Application.objects.filter(pk=self.application.pk).update(
                otp_created=timezone.now() - timedelta(seconds=61))
            self.resend()
        self.application.refresh_from_db()
        self.assertEqual(self.application.otp_sends, 6)
        Application.objects.filter(pk=self.application.pk).update(otp_created=timezone.now() - timedelta(seconds=61))
        self.assertContains(self.resend(), "Too many OTP requests")
        Application.objects.filter(pk=self.application.pk).update(
            otp_window_start=timezone.now() - timedelta(minutes=61))
        self.assertContains(self.resend(), "A new OTP has been sent")

    def test_new_otp_resets_attempts(self):
        for _ in range(5):
            self.client.post(reverse("verify_otp"), {"otp": "000000"})
        self.resend()
        self.application.refresh_from_db()
        self.assertEqual(self.application.otp_attempts, 0)
        response = self.client.post(reverse("verify_otp"), {"otp": self.application.otp_code})
        self.assertContains(response, "Account activated")


class MessagingRateLimitTests(MessagingBaseTestCase):
    def test_message_limit(self):
        AuditLog.objects.bulk_create([AuditLog(user=self.supervisor, action="message.send", target_type="message")
                                      for _ in range(30)])
        response = self.send(self.supervisor, self.student, "One more please")
        self.assertContains(response, "Please wait a little")
        self.assertContains(response, "One more please")
        self.assertFalse(Message.objects.exists())
        AuditLog.objects.update(created_at=timezone.now() - timedelta(minutes=11))
        self.assertEqual(self.send(self.supervisor, self.student).status_code, 302)

    def test_broadcast_limit(self):
        for _ in range(3):
            Broadcast.objects.create(sender=self.admin, college=self.college, group_label="x", body="x")
        self.client.force_login(self.admin)
        response = self.client.post(reverse("broadcast"), {"group": "all", "body": "Fourth one", "action": "send"})
        self.assertContains(response, "at most 3 broadcasts per hour")
        self.assertContains(response, "Fourth one")
        self.assertFalse(Message.objects.exists())


class ResetTestCase(BaseTestCase):
    GENERIC = "If an account matches, we&#x27;ve sent a reset link. It expires in 20 minutes."

    def setUp(self):
        User.objects.filter(pk=self.supervisor.pk).update(email="sup@example.com")
        Profile.objects.filter(user=self.supervisor).update(mobile="9876500001")
        self.supervisor.refresh_from_db()
        self.url = reverse("password_forgot")

    def ask(self, username="sup1", channel="email", ip="198.51.100.7"):
        return self.client.post(self.url, {"username": username, "channel": channel}, REMOTE_ADDR=ip)

    def email_link(self):
        return "/" + mail.outbox[-1].body.split("http://testserver/")[1].split()[0]

    def set_password(self, link, password=STRONG, again=None):
        return self.client.post(link, {"new_password1": password, "new_password2": again or password})


class PasswordResetTests(ResetTestCase):
    def test_same_response_for_existing_and_unknown_accounts(self):
        for channel in ("email", "sms"):
            with mock.patch("scholars.notify.sms.send_sms", return_value=True):
                good, bad = self.ask(channel=channel), self.ask(username="nobody", channel=channel)
            self.assertEqual(good.content, bad.content, channel)
            self.assertEqual(good.status_code, bad.status_code)
            self.assertContains(good, "If an account matches, we've sent a reset link. It expires in 20 minutes.")

    def test_page_offers_both_channels(self):
        response = self.client.get(self.url)
        self.assertContains(response, 'name="channel" value="email" checked')
        self.assertContains(response, 'name="channel" value="sms"')
        self.assertContains(response, ">Username or email</label>")

    def test_blank_username_asks_again_and_sends_nothing(self):
        self.assertContains(self.ask(username="  "), "Enter your username or email.")
        self.assertEqual(mail.outbox, [])
        self.assertEqual(ResetRequest.objects.count(), 0)

    def test_email_channel(self):
        self.ask()
        self.assertEqual(len(mail.outbox), 1)
        message = mail.outbox[0]
        self.assertEqual(message.to, ["sup@example.com"])
        self.assertIn("20 minutes", message.body)
        self.assertIn("/password/reset/", message.alternatives[0][0])
        row = ResetRequest.objects.get()
        self.assertEqual((row.user, row.channel, row.ip, row.used_at), (self.supervisor, "email", "198.51.100.7", None))
        self.supervisor.refresh_from_db()
        self.assertTrue(self.supervisor.check_password(PASSWORD))  # nothing reset yet

    def test_token_is_not_stored_in_the_clear(self):
        self.ask()
        token = self.email_link().rstrip("/").split("/")[-1]
        row = ResetRequest.objects.get()
        self.assertNotIn(token, (row.token_hash, row.short_code_hash, row.short_token))
        self.assertEqual(row.short_token, "")

    def test_username_or_email_any_case(self):
        self.ask(username="SUP@example.com")
        self.assertEqual(mail.outbox[-1].to, ["sup@example.com"])

    def test_shared_email_gets_a_link_for_each_account(self):
        User.objects.filter(pk=self.other_supervisor.pk).update(email="sup@example.com")
        self.ask(username="sup@example.com")
        self.assertEqual(len(mail.outbox), 2)

    def test_disabled_and_unactivated_accounts_get_nothing(self):
        User.objects.filter(pk=self.supervisor.pk).update(is_active=False)
        self.ask()
        self.ask(username="sup@example.com")
        self.assertEqual(mail.outbox, [])

    def test_sms_channel_sends_a_short_link_only(self):
        with mock.patch("scholars.notify.sms.send_sms", return_value=True) as send:
            self.ask(channel="sms")
        self.assertEqual(mail.outbox, [])
        number, text = send.call_args.args
        self.assertEqual(number, "9876500001")
        match = re.fullmatch(r"KLE PhD Portal: reset your password: (http://testserver/r/[\w-]+/) \(valid 20 min\)\. Ignore if not you\.", text)
        self.assertTrue(match, text)
        self.assertEqual(ResetRequest.objects.get().channel, "sms")
        link = match.group(1).replace("http://testserver", "")
        self.assertNotIn(link.split("/")[2], ResetRequest.objects.get().short_code_hash)
        response = self.client.get(link, follow=True)
        self.assertContains(response, "Set a new password")
        self.assertContains(self.set_password(response.redirect_chain[-1][0]), "Password changed")
        self.assertContains(self.client.get(link), "Link not valid")
        self.assertEqual(ResetRequest.objects.get().short_token, "")

    def test_opening_a_short_link_does_not_use_it_up(self):
        with mock.patch("scholars.notify.sms.send_sms", return_value=True) as send:
            self.ask(channel="sms")
        link = re.search(r"/r/[\w-]+/", send.call_args.args[1]).group(0)
        for _ in range(3):  # link previews and scanners open links by themselves
            self.assertEqual(self.client.get(link).status_code, 302)
        self.assertIsNone(ResetRequest.objects.get().used_at)

    def test_short_link_expires_after_20_minutes(self):
        with mock.patch("scholars.notify.sms.send_sms", return_value=True) as send:
            self.ask(channel="sms")
        link = re.search(r"/r/[\w-]+/", send.call_args.args[1]).group(0)
        later = timezone.now() + timedelta(minutes=21)
        with mock.patch("django.utils.timezone.now", return_value=later):
            self.assertContains(self.client.get(link), "Link not valid")
        self.assertContains(self.client.get("/r/not-a-real-code/"), "Link not valid")

    def test_sms_without_a_number_falls_back_to_email(self):
        Profile.objects.filter(user=self.supervisor).update(mobile="")
        with mock.patch("scholars.notify.sms.send_sms") as send:
            response = self.ask(channel="sms")
        send.assert_not_called()
        self.assertEqual(mail.outbox[-1].to, ["sup@example.com"])
        self.assertEqual(ResetRequest.objects.get().channel, "email")
        self.assertContains(response, "it was sent to your email")

    def test_failed_sms_falls_back_to_email(self):
        with mock.patch("scholars.notify.sms.send_sms", return_value=False):
            self.ask(channel="sms")
        self.assertEqual(mail.outbox[-1].to, ["sup@example.com"])

    def test_email_choice_without_an_address_uses_the_number(self):
        User.objects.filter(pk=self.supervisor.pk).update(email="")
        with mock.patch("scholars.notify.sms.send_sms", return_value=True) as send:
            self.ask(channel="email")
        self.assertEqual(send.call_args.args[0], "9876500001")

    def test_nothing_on_file_sends_nothing_and_answers_the_same(self):
        User.objects.filter(pk=self.supervisor.pk).update(email="")
        Profile.objects.filter(user=self.supervisor).update(mobile="")
        self.assertEqual(self.ask().content, self.ask(username="nobody").content)
        self.assertEqual(mail.outbox, [])

    def test_link_works_once(self):
        self.ask()
        link = self.email_link()
        self.assertContains(self.set_password(link, "password123"), "too common")
        self.assertContains(self.set_password(link), "Password changed")
        self.supervisor.refresh_from_db()
        self.assertTrue(self.supervisor.check_password(STRONG))
        self.assertContains(self.client.get(link), "Link not valid")
        self.assertContains(self.set_password(link, "An0ther-Pass-2026!"), "Link not valid")
        self.assertIsNotNone(ResetRequest.objects.get().used_at)
        self.assertNotIn(STRONG, " ".join(AuditLog.objects.values_list("details", flat=True)))

    def test_link_expires_after_20_minutes(self):
        self.ask()
        link = self.email_link()
        later = datetime.now() + timedelta(minutes=21)
        with mock.patch.object(PasswordResetLinkGenerator, "_now", return_value=later):
            self.assertContains(self.client.get(link), "Link not valid")
        with mock.patch("django.utils.timezone.now", return_value=timezone.now() + timedelta(minutes=21)):
            self.assertContains(self.client.get(link), "Link not valid")
        with mock.patch("django.utils.timezone.now", return_value=timezone.now() + timedelta(minutes=19)):
            self.assertNotContains(self.client.get(link), "Link not valid")

    def test_signing_in_kills_an_earlier_link(self):
        self.ask()
        link = self.email_link()
        self.client.post(reverse("login", args=[self.college.id, "supervisor"]), {"username": "sup1", "password": PASSWORD})
        self.client.logout()
        self.assertContains(self.client.get(link), "Link not valid")

    def test_token_without_its_request_row_is_refused(self):
        uid = urlsafe_base64_encode(force_bytes(self.supervisor.pk))
        token = password_reset_tokens.make_token(self.supervisor)
        self.assertContains(self.client.get(reverse("password_reset_confirm", args=[uid, token])), "Link not valid")

    def test_activation_token_is_not_a_reset_token(self):
        uid = urlsafe_base64_encode(force_bytes(self.supervisor.pk))
        token = default_token_generator.make_token(self.supervisor)
        self.assertContains(self.client.get(reverse("password_reset_confirm", args=[uid, token])), "Link not valid")

    def test_cannot_reuse_the_current_password(self):
        self.supervisor.set_password(STRONG)
        self.supervisor.save()
        self.ask()
        response = self.set_password(self.email_link(), STRONG)
        self.assertContains(response, "can&#x27;t be the same as your current password")
        self.assertIsNone(ResetRequest.objects.get().used_at)

    def test_passwords_must_match(self):
        self.ask()
        self.assertContains(self.set_password(self.email_link(), STRONG, "Different-Pass-1"), "didn’t match")

    def test_page_has_a_meter_and_toggles(self):
        self.ask()
        response = self.client.get(self.email_link())
        self.assertContains(response, "data-strength-meter hidden")
        self.assertContains(response, 'aria-controls="new_password1" aria-pressed="false"')

    def test_after_a_reset(self):
        for _ in range(5):
            self.client.post(reverse("login", args=[self.college.id, "supervisor"]), {"username": "sup1", "password": "x"})
        other_device = Client()
        other_device.force_login(self.supervisor)
        self.assertEqual(other_device.get(reverse("dashboard")).status_code, 200)
        mail.outbox = []
        self.ask()
        link = self.email_link()
        response = self.client.post(link, {"new_password1": STRONG, "new_password2": STRONG},
                                    headers={"user-agent": "Mozilla/5.0 (Macintosh) Firefox/130.0"})
        self.assertContains(response, reverse("login", args=[self.college.id, "supervisor"]))
        # Other sessions end
        self.assertEqual(other_device.get(reverse("dashboard")).status_code, 302)
        # The lock is gone
        response = self.client.post(reverse("login", args=[self.college.id, "supervisor"]),
                                    {"username": "sup1", "password": STRONG})
        self.assertRedirects(response, reverse("dashboard"), fetch_redirect_response=False)
        # The owner is told, without the password
        changed = mail.outbox[-1]
        self.assertEqual(changed.subject, "Your password was changed")
        self.assertIn("Firefox on Mac", changed.body)
        self.assertIn("IST", changed.body)
        self.assertIn("If this wasn't you, contact your admin", changed.body)
        self.assertNotIn(STRONG, changed.body + changed.alternatives[0][0])
        # And it is logged
        entry = AuditLog.objects.filter(action="password.reset").get()
        self.assertEqual(entry.target_id, self.supervisor.id)

    def test_reset_clears_a_temporary_password_flag(self):
        Profile.objects.filter(user=self.supervisor).update(must_change_password=True)
        self.ask()
        self.set_password(self.email_link())
        self.supervisor.profile.refresh_from_db()
        self.assertFalse(self.supervisor.profile.must_change_password)

    def test_lock_email_links_to_the_forgot_page(self):
        for _ in range(5):
            self.client.post(reverse("login", args=[self.college.id, "supervisor"]), {"username": "sup1", "password": "x"})
        self.assertIn("http://testserver/password/forgot/", mail.outbox[0].body)

    def test_old_candidate_url_redirects(self):
        self.assertRedirects(self.client.get(reverse("forgot_password", args=[self.college.id])), self.url)

    def test_candidate_can_reset_by_email_or_by_the_application_mobile(self):
        candidate = make_user("cand@example.com", "student", self.college, email="cand@example.com",
                              first_name="Asha", last_name="Patil")
        make_application(candidate, self.college)
        Profile.objects.filter(user=candidate).update(mobile="9876543210")
        self.ask(username="cand@example.com")
        self.assertEqual(mail.outbox[-1].to, ["cand@example.com"])
        response = self.set_password(self.email_link())
        self.assertContains(response, reverse("login", args=[self.college.id, "student"]))
        candidate.refresh_from_db()
        self.assertTrue(candidate.check_password(STRONG))
        with mock.patch("scholars.notify.sms.send_sms", return_value=True) as send:
            self.ask(username="cand@example.com", channel="sms")
        self.assertEqual(send.call_args.args[0], "9876543210")


class ResetLimitTests(ResetTestCase):
    def use_links(self, count):
        for i in range(count):
            ResetRequest.objects.filter(user=self.supervisor).update(created_at=timezone.now() - timedelta(hours=2))
            self.ask()
            self.assertContains(self.set_password(self.email_link(), "Str0ng-Pass-%d!" % i), "Password changed")

    def test_fourth_reset_in_30_days_is_refused(self):
        self.use_links(3)
        ResetRequest.objects.filter(user=self.supervisor).update(created_at=timezone.now() - timedelta(hours=2))
        self.ask()
        link = self.email_link()
        message = "You&#x27;ve reached the limit of 3 password resets in 30 days. Please contact your campus admin."
        self.assertContains(self.client.get(link), message)
        self.assertContains(self.set_password(link, "Str0ng-Pass-9!"), message)
        self.supervisor.refresh_from_db()
        self.assertFalse(self.supervisor.check_password("Str0ng-Pass-9!"))

    def test_window_rolls(self):
        self.use_links(3)
        ResetRequest.objects.filter(user=self.supervisor, used_at__isnull=False).update(
            used_at=timezone.now() - timedelta(days=31), created_at=timezone.now() - timedelta(days=31))
        self.ask()
        self.assertContains(self.set_password(self.email_link(), "Str0ng-Pass-9!"), "Password changed")

    def test_admin_clears_it_from_the_edit_page_and_it_is_audited(self):
        self.use_links(3)
        self.client.force_login(self.admin)
        edit = reverse("supervisor_edit", args=[self.supervisor.id])
        clear = reverse("clear_reset_limit", args=[self.supervisor.id])
        self.assertContains(self.client.get(edit), clear)
        self.assertEqual(self.client.get(clear).status_code, 405)
        self.assertRedirects(self.client.post(clear), edit)
        self.assertNotContains(self.client.get(edit), clear)
        entry = AuditLog.objects.get(action="password.limit_cleared")
        self.assertEqual((entry.user, entry.target_id), (self.admin, self.supervisor.id))
        self.client.logout()
        ResetRequest.objects.filter(user=self.supervisor).update(created_at=timezone.now() - timedelta(hours=2))
        self.ask()
        self.assertContains(self.set_password(self.email_link(), "Str0ng-Pass-9!"), "Password changed")

    def test_edit_page_shows_nothing_below_the_limit(self):
        self.use_links(2)
        self.client.force_login(self.admin)
        self.assertNotContains(self.client.get(reverse("supervisor_edit", args=[self.supervisor.id])), "clear")

    def test_scholar_edit_page_can_clear_too(self):
        now = timezone.now()
        for _ in range(3):
            ResetRequest.objects.create(user=self.student, used_at=now)
        self.client.force_login(self.admin)
        edit = reverse("scholar_edit", args=[self.scholar.id])
        clear = reverse("clear_reset_limit", args=[self.student.id])
        self.assertContains(self.client.get(edit), clear)
        self.assertRedirects(self.client.post(clear), edit)

    def test_candidate_application_page_can_clear_too(self):
        candidate = make_user("cand@example.com", "student", self.college, email="cand@example.com")
        application = make_application(candidate, self.college)
        for _ in range(3):
            ResetRequest.objects.create(user=candidate, used_at=timezone.now())
        self.client.force_login(self.admin)
        page = reverse("application_detail", args=[application.id])
        clear = reverse("clear_reset_limit", args=[candidate.id])
        self.assertContains(self.client.get(page), clear)
        self.assertRedirects(self.client.post(clear), page)
        self.assertNotContains(self.client.get(page), clear)

    def test_only_admins_of_the_same_college_can_clear(self):
        clear = reverse("clear_reset_limit", args=[self.supervisor.id])
        self.client.force_login(self.student)
        self.assertEqual(self.client.post(clear).status_code, 403)
        self.client.force_login(make_user("otheradmin", "admin", self.other_college))
        self.assertEqual(self.client.post(clear).status_code, 403)
        self.client.force_login(self.admin)
        self.assertEqual(self.client.post(reverse("clear_reset_limit", args=[self.admin.id])).status_code, 403)
        self.assertFalse(AuditLog.objects.filter(action="password.limit_cleared").exists())

    def test_three_requests_per_user_per_hour(self):
        for _ in range(4):
            response = self.ask()
        self.assertEqual(len(mail.outbox), 3)
        self.assertContains(response, "If an account matches")
        self.assertEqual(ResetRequest.objects.filter(user=self.supervisor).count(), 3)
        with mock.patch("django.utils.timezone.now", return_value=timezone.now() + timedelta(minutes=61)):
            self.ask()
        self.assertEqual(len(mail.outbox), 4)

    def test_ten_requests_per_address_per_hour(self):
        for i in range(10):
            self.ask(username="nobody%d" % i)
        response = self.ask()  # a real account, but this address has used its limit
        self.assertEqual(mail.outbox, [])
        self.assertContains(response, "If an account matches")
        self.assertEqual(ResetRequest.objects.count(), 10)
        self.ask(ip="198.51.100.8")
        self.assertEqual(len(mail.outbox), 1)


class PasswordPolicyTests(BaseTestCase):
    def test_change_password(self):
        self.client.force_login(self.supervisor)
        url = reverse("password_change")
        response = self.client.post(url, {"old_password": PASSWORD, "new_password1": "password123",
                                          "new_password2": "password123"})
        self.assertContains(response, "too common")
        response = self.client.post(url, {"old_password": PASSWORD, "new_password1": STRONG,
                                          "new_password2": STRONG})
        self.assertRedirects(response, reverse("dashboard"))
        self.assertEqual(self.client.get(reverse("dashboard")).status_code, 200)  # session kept
        self.supervisor.refresh_from_db()
        self.assertTrue(self.supervisor.check_password(STRONG))

    def test_new_supervisor_must_change_password(self):
        self.client.force_login(self.admin)
        response = self.client.post(reverse("supervisor_add"), {
            "first_name": "Tara", "last_name": "S", "email": "t@example.com", "username": "tara",
            "password": "password123"})
        self.assertContains(response, "too common")
        self.client.post(reverse("supervisor_add"), {
            "first_name": "Tara", "last_name": "S", "email": "t@example.com", "username": "tara", "password": STRONG})
        tara = User.objects.get(username="tara")
        self.assertTrue(tara.profile.must_change_password)

        self.client.force_login(tara)
        for name in ("dashboard", "inbox", "unread_count"):
            self.assertRedirects(self.client.get(reverse(name)), reverse("password_change"),
                                 fetch_redirect_response=False)
        self.assertContains(self.client.get(reverse("password_change")), "temporary password")
        self.client.post(reverse("password_change"), {"old_password": STRONG, "new_password1": "Tara-Own-77-pass",
                                                      "new_password2": "Tara-Own-77-pass"})
        tara.profile.refresh_from_db()
        self.assertFalse(tara.profile.must_change_password)
        self.assertEqual(self.client.get(reverse("dashboard")).status_code, 200)

    def test_add_scholar_sets_flag_and_validates(self):
        self.client.force_login(self.admin)
        data = {"first_name": "New", "registration_number": "NEW1", "semester": "1", "username": "newstu",
                "password": "password123"}
        self.assertContains(self.client.post(reverse("add_scholar"), data), "too common")
        response = self.client.get(reverse("add_scholar"))
        self.assertContains(response, 'name="password" type="password"')
        self.client.post(reverse("add_scholar"), dict(data, password=STRONG))
        self.assertTrue(User.objects.get(username="newstu").profile.must_change_password)

    def test_register_rejects_weak_password(self):
        response = self.client.post(reverse("register", args=[self.college.id]), {
            "registration_type": "fresh", "full_name": "Ravi Kumar", "aadhaar": "111122223333",
            "mobile": "9876543210", "email": "ravi@example.com", "programme_type": "full", "programme_applied": "phd",
            "password": "Password123", "confirm_password": "Password123"})
        self.assertContains(response, "too common")


class AadhaarTests(BaseTestCase):
    def register(self, email, aadhaar="123456789012"):
        return self.client.post(reverse("register", args=[self.college.id]), {
            "registration_type": "fresh", "full_name": "Ravi Kumar", "aadhaar": aadhaar,
            "mobile": "9876543210", "email": email, "programme_type": "full", "programme_applied": "phd",
            "password": STRONG, "confirm_password": STRONG})

    def test_only_hash_and_last4_stored_and_duplicates_rejected(self):
        self.assertContains(self.register("one@example.com"), "Registration successful")
        application = Application.objects.get(user__username="one@example.com")
        self.assertEqual(application.aadhaar, "")
        self.assertEqual(application.aadhaar_last4, "9012")
        self.assertEqual(application.aadhaar_hash, aadhaar_hash("123456789012"))
        self.assertNotIn("123456789012", application.aadhaar_hash)

        self.assertContains(self.register("two@example.com"), "An application with this Aadhaar number already exists.")
        self.assertFalse(User.objects.filter(username="two@example.com").exists())
        self.assertContains(self.register("two@example.com", aadhaar="123456789013"), "Registration successful")

        user = application.user
        user.is_active = True
        user.save()
        self.client.force_login(user)
        self.assertContains(self.client.get(reverse("candidate_profile")), "XXXX-XXXX-9012")

    def test_migration_converts_existing_rows(self):
        migration = importlib.import_module("scholars.migrations.0010_aadhaar_hash")
        user = make_user("old@example.com", "student", self.college)
        old = make_application(user, self.college, aadhaar="999988887777")
        blank = make_application(make_user("new@example.com", "student", self.college), self.college,
                                 aadhaar="", aadhaar_last4="1111", aadhaar_hash="kept")
        migration.hash_existing_aadhaar(django_apps, None)
        old.refresh_from_db()
        blank.refresh_from_db()
        self.assertEqual((old.aadhaar, old.aadhaar_last4, old.aadhaar_hash),
                         ("", "7777", aadhaar_hash("999988887777")))
        self.assertEqual((blank.aadhaar_last4, blank.aadhaar_hash), ("1111", "kept"))


class SecretsNotLoggedTests(MessagingBaseTestCase):
    def test_audit_never_contains_message_text_or_passwords(self):
        self.send(self.supervisor, self.student, "TOP-SECRET-BODY")
        self.client.force_login(self.admin)
        self.client.post(reverse("broadcast"), {"group": "all", "body": "SECRET-BROADCAST", "action": "send"})
        self.client.force_login(self.supervisor)
        self.client.post(reverse("password_change"), {"old_password": PASSWORD, "new_password1": STRONG,
                                                      "new_password2": STRONG})
        details = " ".join(AuditLog.objects.values_list("details", flat=True))
        for secret in ("TOP-SECRET-BODY", "SECRET-BROADCAST", STRONG, PASSWORD):
            self.assertNotIn(secret, details)
        self.assertTrue(AuditLog.objects.filter(action="password.change").exists())


class ReminderEmailFailureTests(BaseTestCase):
    def test_failure_clears_claim_and_portal_message(self):
        self.student.email = "stu1@example.com"
        self.student.save()
        deadline = Deadline.objects.create(scholar=self.scholar, title="Talk", due_date=days(3))
        with mock.patch("scholars.reminders.send_mail", side_effect=smtplib.SMTPException("down")), \
                self.assertLogs("scholars.reminders", "ERROR"):
            counts = send_deadline_reminders()
        self.assertEqual((counts["reminders"], counts["failed"]), (0, 1))
        deadline.refresh_from_db()
        self.assertIsNone(deadline.last_reminded_at)
        self.assertFalse(Message.objects.exists())
        self.assertIn("1 email failed and will be retried", reminder_summary(counts))
        counts = send_deadline_reminders()  # retried on the next run
        self.assertEqual(counts["reminders"], 1)
        self.assertEqual(len(mail.outbox), 1)

    def test_pluralisation(self):
        base = {"emails": 1, "messages": 1, "no_email": 0, "failed": 0}
        self.assertEqual(reminder_summary(dict(base, reminders=1)), "1 reminder sent (1 email, 1 portal message)")
        self.assertEqual(reminder_summary(dict(base, reminders=2, emails=2, messages=0)),
                         "2 reminders sent (2 emails, 0 portal messages)")
        self.assertEqual(reminder_summary(dict(base, reminders=0)), "0 reminders sent")


class BackupRestoreTests(TransactionTestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        override = override_settings(BACKUP_DIR=self.tmp / "backups", MEDIA_ROOT=self.tmp / "media")
        override.enable()
        self.addCleanup(override.disable)
        (self.tmp / "media" / "applications" / "1").mkdir(parents=True)
        (self.tmp / "media" / "applications" / "1" / "photo.jpg").write_bytes(b"\xff\xd8\xffphoto")
        college = College.objects.create(name="BVB HUBLI")
        self.supervisor = make_user("sup1", "supervisor", college)
        self.scholar = Scholar.objects.create(user=make_user("stu1", "student", college),
                                              supervisor=self.supervisor, registration_number="REG001")

    def run_cmd(self, *args, **kwargs):
        out = io.StringIO()
        call_command(*args, stdout=out, **kwargs)
        return out.getvalue()

    def test_backup_creates_files_and_keeps_seven(self):
        backups = self.tmp / "backups"
        backups.mkdir()
        for i in range(8):
            for name in ("db-2026010%d-0000.sqlite3" % i, "media-2026010%d-0000.zip" % i):
                (backups / name).write_bytes(b"old")
                os.utime(backups / name, (1700000000 + i, 1700000000 + i))
        output = self.run_cmd("backup_data")
        self.assertIn("Backup complete", output)
        dbs, zips = sorted(backups.glob("db-*.sqlite3")), sorted(backups.glob("media-*.zip"))
        self.assertEqual((len(dbs), len(zips)), (7, 7))
        newest = max(dbs, key=lambda p: p.stat().st_mtime)
        self.assertIn(newest.name, output)
        self.assertFalse((backups / "db-20260100-0000.sqlite3").exists())
        self.assertTrue(AuditLog.objects.filter(action="backup.create", user=None).exists())

    def test_restore_brings_back_row_counts(self):
        self.run_cmd("backup_data")
        db_file = next((self.tmp / "backups").glob("db-*.sqlite3"))
        media_file = next((self.tmp / "backups").glob("media-*.zip"))
        ProgressUpdate.objects.create(scholar=self.scholar, stage="research", remark="after backup")
        (self.tmp / "media" / "applications" / "1" / "photo.jpg").unlink()

        with self.assertRaises(CommandError):
            self.run_cmd("restore_data", "--db", str(db_file))
        self.assertEqual(ProgressUpdate.objects.count(), 1)

        output = self.run_cmd("restore_data", "--db", str(db_file), "--media", str(media_file), "--yes")
        self.assertIn("Integrity check: ok", output)
        self.assertIn("ProgressUpdate  0", output)
        self.assertIn("Scholar         1", output)
        self.assertEqual(ProgressUpdate.objects.count(), 0)
        self.assertTrue((self.tmp / "media" / "applications" / "1" / "photo.jpg").exists())
        self.assertEqual(len(list((self.tmp / "backups").glob("pre-restore-db-*.sqlite3"))), 1)
        self.assertEqual(AuditLog.objects.get(action="backup.restore").details,
                         "%s, %s" % (db_file.name, media_file.name))
        self.client.force_login(make_user("admin1", "admin", College.objects.get()))
        self.assertContains(self.client.get(reverse("audit_log")), "backup.restore")

    def test_restore_rejects_a_non_database(self):
        bogus = self.tmp / "bogus.sqlite3"
        bogus.write_bytes(b"not a database")
        with self.assertRaises(CommandError):
            self.run_cmd("restore_data", "--db", str(bogus), "--yes")
        self.assertEqual(Scholar.objects.count(), 1)


class ProductionSettingsTests(SimpleTestCase):
    def test_session_settings(self):
        from django.conf import settings as s
        self.assertEqual((s.SESSION_COOKIE_AGE, s.SESSION_SAVE_EVERY_REQUEST, s.SESSION_COOKIE_HTTPONLY),
                         (1800, True, True))
        self.assertEqual((s.X_FRAME_OPTIONS, s.SECURE_REFERRER_POLICY), ("DENY", "same-origin"))

    def test_check_deploy_only_known_warnings(self):
        env = dict(os.environ, DJANGO_DEBUG="False", DJANGO_SECRET_KEY="k" * 20 + "-very-long-random-production-key-0123456789",
                   DJANGO_ALLOWED_HOSTS="portal.example.edu", AADHAAR_HMAC_KEY="prod-key", EMAIL_HOST="smtp.example.edu")
        result = subprocess.run([sys.executable, "manage.py", "check", "--deploy"], cwd=settings.BASE_DIR, env=env,
                                capture_output=True, text=True, timeout=120)
        output = result.stdout + result.stderr
        issues = sorted(set(__import__("re").findall(r"\((\w+\.\w\d{3})\)", output)))
        self.assertEqual(issues, ["security.W005", "security.W021"], output)
        # A production server with no mail server is refused, because security alerts would go nowhere
        del env["EMAIL_HOST"]
        result = subprocess.run([sys.executable, "manage.py", "check", "--deploy"], cwd=settings.BASE_DIR, env=env,
                                capture_output=True, text=True, timeout=120)
        self.assertIn("mail.E001", result.stdout + result.stderr)


@override_settings(DEBUG=False)
class ErrorPageTests(BaseTestCase):
    def test_custom_404_and_403(self):
        response = self.client.get("/no-such-page/")
        self.assertContains(response, "Page not found", status_code=404)
        self.assertContains(response, "PhD Scholar Progress Portal", status_code=404)
        self.client.force_login(self.supervisor)
        response = self.client.get(reverse("add_scholar"))
        self.assertContains(response, "Only the admin can add scholars.", status_code=403)
        self.assertContains(response, "Access denied", status_code=403)


# ---------------------------------------------------------------
# First page and cookie consent
# ---------------------------------------------------------------

BVB_PHOTO = "scholars/img/campus/bvb-web.jpg"
BLR_PHOTO = "scholars/img/campus/bengaluru-web.jpg"
BGM_PHOTO = "scholars/img/campus/belagavi-web.jpg"


class CampusPhotoMigrationTests(TestCase):
    def test_maps_existing_colleges_by_name(self):
        migration = importlib.import_module("scholars.migrations.0011_college_photo_label")
        for name in ("BVB HUBLI", "SHESHGIRI BELGAUM", "KLE SOCIETY BANGLORE", "Bengaluru North", "OTHER COLLEGE"):
            College.objects.create(name=name)
        College.objects.create(name="BVB Second", photo="custom.jpg", short_label="Custom")
        migration.set_campus_photos(django_apps, None)
        got = {c.name: (c.photo, c.short_label) for c in College.objects.all()}
        self.assertEqual(got["BVB HUBLI"], (BVB_PHOTO, "BVB Campus, Hubballi"))
        self.assertEqual(got["SHESHGIRI BELGAUM"], (BGM_PHOTO, "Belagavi Campus"))
        self.assertEqual(got["KLE SOCIETY BANGLORE"], (BLR_PHOTO, "Bengaluru Campus"))
        self.assertEqual(got["Bengaluru North"], (BLR_PHOTO, "Bengaluru Campus"))
        self.assertEqual(got["OTHER COLLEGE"], ("", ""))
        self.assertEqual(got["BVB Second"], ("custom.jpg", "Custom"))  # never overwritten


# ---------------------------------------------------------------
# Phase 7: performance (NFR3)
# ---------------------------------------------------------------

class DashboardPerformanceTests(BaseTestCase):
    def seed(self, count):
        call_command("seed_bulk", "--scholars", str(count), "--college", self.college.name, "--yes", stdout=io.StringIO())

    def test_seed_bulk_needs_yes_and_marks_demo_data(self):
        with self.assertRaises(CommandError):
            call_command("seed_bulk", "--scholars", "5", "--college", self.college.name, stdout=io.StringIO())
        self.assertFalse(Scholar.objects.filter(registration_number__startswith="DEMO-").exists())
        out = io.StringIO()
        call_command("seed_bulk", "--scholars", "5", "--college", self.college.name, "--yes", stdout=out)
        self.assertIn("COPY of the database", out.getvalue())
        demo = Scholar.objects.filter(registration_number__startswith="DEMO-")
        self.assertEqual(demo.count(), 5)
        self.assertEqual(Deadline.objects.filter(scholar__in=demo).count(), 15)
        self.assertFalse(demo.first().user.has_usable_password())
        self.seed(2)  # safe to run again: numbering continues
        self.assertEqual(demo.count(), 7)

    def test_dashboard_with_500_scholars_is_fast_and_query_count_is_constant(self):
        self.client.force_login(self.admin)
        self.seed(10)
        with CaptureQueriesContext(connection) as small:
            self.client.get(reverse("dashboard"))
        query_count = len(small)  # read now: the next request resets the query log
        self.assertGreater(query_count, 0)
        self.seed(490)
        self.assertEqual(Scholar.objects.filter(registration_number__startswith="DEMO-").count(), 500)
        timings = []
        for _ in range(5):
            started = time.perf_counter()
            response = self.client.get(reverse("dashboard"))
            timings.append(time.perf_counter() - started)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.context["rows"]), 501)
        best = min(timings)
        print("\n[NFR3] admin dashboard, 501 scholars: best %.3f s, worst %.3f s, %d queries"
              % (best, max(timings), query_count))
        self.assertLess(best, 2.0)
        with self.assertNumQueries(query_count):
            self.client.get(reverse("dashboard"))


# ---------------------------------------------------------------
# Phase 7: state machines (E4)
# ---------------------------------------------------------------

STAGE_LINE = ["coursework", "comprehensive", "research", "writing", "submitted"]


class WorkflowTests(SimpleTestCase):
    def test_tables_cover_every_model_choice(self):
        self.assertEqual(set(STAGE_TRANSITIONS), {key for key, _ in Scholar.STAGES})
        self.assertEqual(set(APPLICATION_TRANSITIONS), {key for key, _ in Application.STATUS})

    def test_every_stage_pair(self):
        for i, current in enumerate(STAGE_LINE):
            for j, new in enumerate(STAGE_LINE):
                without, with_remark = check_stage_move(current, new, ""), check_stage_move(current, new, "Why")
                if j == i + 1:  # one step forward
                    self.assertEqual((without, with_remark), ("", ""), (current, new))
                elif j == i - 1:  # one step back: only with a remark
                    self.assertIn("correction", without, (current, new))
                    self.assertEqual(with_remark, "", (current, new))
                elif j == i:  # progress note: only with a remark
                    self.assertIn("progress note", without, (current, new))
                    self.assertEqual(with_remark, "", (current, new))
                else:  # any jump, even with a remark
                    self.assertIn("one stage at a time", with_remark, (current, new))

    def test_whitespace_is_not_a_remark(self):
        self.assertIn("correction", check_stage_move("research", "comprehensive", "   "))

    def test_unknown_stage_rejected(self):
        for new in ("", "graduated", None):
            self.assertEqual(check_stage_move("coursework", new, "x"), "Please choose a valid stage.")

    def test_error_names_the_allowed_moves(self):
        labels = dict(Scholar.STAGES)
        error = check_stage_move("research", "submitted", "x", labels)
        self.assertIn("Thesis Writing", error)
        self.assertIn("Comprehensive Exam (back, with a remark)", error)

    def test_stage_options_offer_only_allowed_moves(self):
        labels = dict(Scholar.STAGES)
        options = stage_options("research", labels)
        self.assertEqual([key for key, _, _ in options], ["writing", "comprehensive", "research"])
        self.assertEqual([key for key, _, default in options if default], ["writing"])
        self.assertEqual([key for key, _, default in stage_options("submitted", labels) if default], ["submitted"])

    def test_application_status_moves(self):
        allowed = {("draft", "submitted"), ("submitted", "approved"), ("submitted", "rejected")}
        statuses = list(APPLICATION_TRANSITIONS) + ["unknown"]
        for current in statuses:
            for new in statuses:
                self.assertEqual(can_move_application(current, new), (current, new) in allowed, (current, new))

    def test_recipients_are_unique(self):
        first, second = User(pk=1, username="a"), User(pk=2, username="b")
        self.assertEqual(unique_recipients([first, second, first]), [first, second])


class StageWorkflowViewTests(BaseTestCase):
    def setUp(self):
        self.url = reverse("update_stage", args=[self.scholar.id])

    def set_stage(self, stage):
        Scholar.objects.filter(pk=self.scholar.pk).update(stage=stage)

    def post(self, user, stage, remark=""):
        self.client.force_login(user)
        return self.client.post(self.url, {"stage": stage, "remark": remark}, follow=True)

    def stage(self):
        self.scholar.refresh_from_db()
        return self.scholar.stage

    def test_supervisor_moves_forward_and_history_is_written(self):
        response = self.post(self.supervisor, "comprehensive")
        self.assertContains(response, "Stage updated to Comprehensive Exam.")
        self.assertEqual(self.stage(), "comprehensive")
        update = self.scholar.updates.get()
        self.assertEqual((update.stage, update.updated_by), ("comprehensive", self.supervisor))

    def test_skipping_a_stage_is_rejected(self):
        for user in (self.supervisor, self.admin):
            response = self.post(user, "research", "Trying to skip")
            self.assertContains(response, "one stage at a time")
            self.assertContains(response, 'value="Trying to skip"')
            self.assertEqual(self.stage(), "coursework")
        self.assertFalse(self.scholar.updates.exists())
        self.assertFalse(AuditLog.objects.filter(action="stage.update").exists())

    def test_unknown_stage_is_rejected(self):
        self.assertContains(self.post(self.supervisor, "graduated", "x"), "Please choose a valid stage.")
        self.assertEqual(self.stage(), "coursework")

    def test_backward_needs_a_remark_for_supervisor_and_admin(self):
        for user in (self.supervisor, self.admin):
            self.set_stage("research")
            self.assertContains(self.post(user, "comprehensive"), "please add a remark")
            self.assertEqual(self.stage(), "research")
            self.assertContains(self.post(user, "comprehensive", "Exam result corrected"), "Stage updated to")
            self.assertEqual(self.stage(), "comprehensive")

    def test_same_stage_with_a_remark_is_a_progress_note(self):
        self.assertContains(self.post(self.supervisor, "coursework"), "progress note")
        self.assertFalse(self.scholar.updates.exists())
        self.assertContains(self.post(self.supervisor, "coursework", "Good progress"), "Progress note saved.")
        self.assertEqual(self.scholar.updates.get().remark, "Good progress")

    def test_nfr4_next_stage_is_one_click_away(self):
        self.client.force_login(self.supervisor)
        self.assertContains(self.client.get(reverse("dashboard")), 'href="%s">Open</a>' % self.url)
        response = self.client.get(self.url)
        self.assertContains(response, '<option value="comprehensive" selected>')
        self.assertNotContains(response, '<option value="research"')  # not offered


class ApplicationStatusViewTests(ReviewTestCase):
    def test_rejected_application_cannot_be_approved(self):
        self.reject("Incomplete")
        response = self.approve()
        self.assertContains(response, "cannot be reviewed")
        self.application.refresh_from_db()
        self.assertEqual(self.application.status, "rejected")
        self.assertFalse(Scholar.objects.filter(user=self.candidate).exists())

    def test_approved_application_cannot_be_rejected(self):
        self.approve()
        self.assertContains(self.reject("Too late"), "cannot be reviewed")
        self.application.refresh_from_db()
        self.assertEqual(self.application.status, "approved")


# ---------------------------------------------------------------
# Phase 7: search and indexes (E5, E2)
# ---------------------------------------------------------------

class DashboardSearchTests(BaseTestCase):
    def setUp(self):
        self.asha = make_scholar("asha", self.college, self.supervisor, reg="PHD2026-01")
        User.objects.filter(pk=self.asha.user_id).update(first_name="Asha", last_name="Patil")
        self.ravi = make_scholar("ravi", self.college, self.supervisor, reg="PHD2026-02")
        User.objects.filter(pk=self.ravi.user_id).update(first_name="Ravi", last_name="Patil")
        self.far = make_scholar("far", self.other_college, reg="PHD2026-99")
        User.objects.filter(pk=self.far.user_id).update(first_name="Asha", last_name="Far")
        self.client.force_login(self.admin)

    def regs(self, query):
        response = self.client.get(reverse("dashboard"), {"q": query})
        return sorted(r["scholar"].registration_number for r in response.context["rows"])

    def test_search_by_registration_number_and_name(self):
        self.assertEqual(self.regs("phd2026-01"), ["PHD2026-01"])       # case-insensitive
        self.assertEqual(self.regs("PHD2026"), ["PHD2026-01", "PHD2026-02"])  # prefix
        self.assertEqual(self.regs("asha"), ["PHD2026-01"])             # first name, own college only
        self.assertEqual(self.regs("patil"), ["PHD2026-01", "PHD2026-02"])  # last name
        self.assertEqual(self.regs("ravi patil"), ["PHD2026-02"])       # every term must match
        self.assertEqual(self.regs("nobody"), [])

    def test_no_match_shows_empty_state_and_cards_keep_totals(self):
        response = self.client.get(reverse("dashboard"), {"q": "nobody"})
        self.assertContains(response, "No scholars match this filter.")
        total = sum(count for _, _, count in response.context["stage_cards"])
        self.assertEqual(total, 3)

    def test_csv_respects_the_search(self):
        response = self.client.get(reverse("export_scholars"), {"q": "ravi"})
        self.assertIn("PHD2026-02", response.content.decode())
        self.assertNotIn("PHD2026-01", response.content.decode())

    def test_search_helpers_return_user_ids(self):
        self.assertIn(self.asha.user_id, scholar_user_ids("PHD2026-01"))
        user = make_user("cand@example.com", "student", self.college)
        application = make_application(user, self.college, registration_id="RSTEST0001")
        self.assertEqual(application_user_ids(application.registration_id.lower()), {user.id})


class IndexUsageTests(TestCase):
    def plan(self, queryset):
        sql, params = queryset.query.sql_with_params()
        with connection.cursor() as cursor:
            cursor.execute("EXPLAIN QUERY PLAN " + sql, params)
            return " ".join(row[3] for row in cursor.fetchall())

    def test_lookups_use_indexes_not_table_scans(self):
        checks = {
            "sqlite_autoindex_scholars_scholar": Scholar.objects.filter(registration_number="REG001"),
            "sqlite_autoindex_scholars_application": Application.objects.filter(registration_id="RS1"),
            "scholar_regno_nocase_idx": Scholar.objects.filter(registration_number__istartswith="REG"),
            "application_regid_nocase_idx": Application.objects.filter(registration_id__istartswith="RS"),
            "auth_user_first_name_nocase_idx": User.objects.filter(first_name__istartswith="As"),
            "auth_user_last_name_nocase_idx": User.objects.filter(last_name__istartswith="Pa"),
            "stage": Scholar.objects.filter(stage="research"),
            "application_college_status_idx": Application.objects.filter(college_id=1, status="submitted"),
        }
        for index, queryset in checks.items():
            plan = self.plan(queryset)
            self.assertIn("USING", plan, plan)
            self.assertIn(index, plan, plan)
            self.assertNotIn("SCAN", plan, plan)

    def test_registration_fields_are_unique(self):
        self.assertTrue(Scholar._meta.get_field("registration_number").unique)
        self.assertTrue(Application._meta.get_field("registration_id").unique)


# ---------------------------------------------------------------
# Phase 7: navbar, banners, accessibility (E1)
# ---------------------------------------------------------------

class NavbarTests(BaseTestCase):
    ALL_LINKS = ["Dashboard", "My progress", "My application", "Profile", "Applications (", "Supervisors",
                 "Messages", "Audit log", "Export CSV"]

    def navbar(self, user):
        self.client.force_login(user)
        html_text = self.client.get(reverse("dashboard")).content.decode()
        return html_text[html_text.index('<header class="navbar'):html_text.index("</header>")]

    def assert_links(self, user, expected):
        desktop = self.navbar(user).split('<div class="nav-user">')[0]
        for link in self.ALL_LINKS:
            label = ">%s" % link
            if link in expected:
                self.assertIn(label, desktop, link)
            else:
                self.assertNotIn(label, desktop, link)

    def test_admin_links(self):
        self.assert_links(self.admin, ["Dashboard", "Applications (", "Supervisors", "Messages", "Audit log",
                                       "Export CSV"])

    def test_supervisor_links(self):
        self.assert_links(self.supervisor, ["Dashboard", "Messages"])

    def test_scholar_links(self):
        self.assert_links(self.student, ["My progress", "Messages"])

    def test_candidate_links(self):
        candidate = make_user("cand@example.com", "student", self.college)
        make_application(candidate, self.college)
        self.assert_links(candidate, ["My application", "Profile"])

    def test_user_block_and_mobile_menu(self):
        College.objects.filter(pk=self.college.pk).update(short_label="BVB Campus, Hubballi")
        User.objects.filter(pk=self.supervisor.pk).update(first_name="Ravi", last_name="Kulkarni")
        self.supervisor.refresh_from_db()
        navbar = self.navbar(self.supervisor)
        self.assertIn("<b>Ravi Kulkarni</b>", navbar)
        self.assertIn("Supervisor &middot; BVB Campus, Hubballi", navbar)
        self.assertIn(">Change password</a>", navbar)
        self.assertIn('action="%s"' % reverse("logout"), navbar)
        self.assertIn('<details class="nav-mobile">', navbar)

    def test_admin_application_count(self):
        candidate = make_user("cand@example.com", "student", self.college)
        make_application(candidate, self.college, status="submitted")
        self.assertIn(">Applications (1)<", self.navbar(self.admin))

    def test_anonymous_has_no_navbar(self):
        self.assertNotContains(self.client.get(reverse("choose_college")), 'class="navbar')

    def test_user_without_profile(self):
        self.assertIn(">Dashboard<", self.navbar(make_user("noprofile")))


class ActionMessageTests(ApplicationBaseTestCase):
    """Every create/update/delete action shows a success banner or an error."""

    def assert_banner(self, response, text, kind="success"):
        self.assertContains(response, 'class="msg %s"' % kind)
        self.assertContains(response, text)

    def test_deadline_and_stage_actions(self):
        self.client.force_login(self.supervisor)
        url = reverse("update_stage", args=[self.scholar.id])
        self.assert_banner(self.client.post(url, {"stage": "comprehensive"}, follow=True), "Stage updated")
        self.assert_banner(self.client.post(url, {"action": "add_deadline", "title": "Talk",
                                                  "due_date": days(5).isoformat()}, follow=True), "Deadline added.")
        deadline = Deadline.objects.get(title="Talk")
        done = reverse("deadline_done", args=[self.scholar.id, deadline.id])
        self.assert_banner(self.client.post(done, {"done": "1"}, follow=True), "Deadline marked done.")
        self.assert_banner(self.client.post(done, {"done": "0"}, follow=True), "moved back to pending")
        edit = reverse("deadline_edit", args=[self.scholar.id, deadline.id])
        self.assert_banner(self.client.post(edit, {"title": "Talk 2", "due_date": days(6).isoformat()}, follow=True),
                           "Deadline updated.")
        self.assert_banner(self.client.post(edit, {"title": "Talk 2", "due_date": days(6).isoformat()}, follow=True),
                           "No changes to save.", "info")
        self.client.force_login(self.admin)
        self.assert_banner(self.client.post(reverse("deadline_delete", args=[self.scholar.id, deadline.id]),
                                            follow=True), "Deadline deleted.")

    def test_record_actions(self):
        self.client.force_login(self.admin)
        self.assert_banner(self.client.post(reverse("add_scholar"), {
            "first_name": "New", "registration_number": "NEW1", "semester": "1", "username": "newstu",
            "password": STRONG}, follow=True), "Scholar New added.")
        self.assert_banner(self.client.post(reverse("scholar_edit", args=[self.scholar.id]), {
            "first_name": "Edited", "last_name": "", "email": "", "registration_number": "REG001",
            "current_semester": "1", "research_topic": "", "supervisor": self.supervisor.id, "joined_on": ""},
            follow=True), "Scholar record updated.")
        self.assert_banner(self.client.post(reverse("supervisor_add"), {
            "first_name": "Tara", "last_name": "", "email": "t@example.com", "username": "tara",
            "password": STRONG}, follow=True), "Supervisor Tara added.")
        response = self.client.post(reverse("supervisor_toggle", args=[self.supervisor.id]), {"active": "0"}, follow=True)
        self.assert_banner(response, "Reassign them", "error")

    def test_application_actions(self):
        self.assert_banner(self.client.post(self.tab_url("professional"), {
            "teaching_years": "1", "industrial_years": "0", "research_years": "0", "research_papers": "0",
            "patents": "0", "awards": "0"}, follow=True), "Professional Details saved.")
        self.assert_banner(self.client.post(self.tab_url("upload"), {
            "doc_type": "photo", "file": SimpleUploadedFile("p.jpg", JPG)}, follow=True), "Candidate photo uploaded.")
        self.assert_banner(self.client.post(self.tab_url("upload"), {"doc_type": "photo", "action": "delete"},
                                            follow=True), "Candidate photo deleted.")
        self.assertTrue(AuditLog.objects.filter(action="application.save").exists())
        self.assertTrue(AuditLog.objects.filter(action="document.upload").exists())
        self.assertTrue(AuditLog.objects.filter(action="document.delete").exists())

    def test_submit_message_and_logout(self):
        self.complete(with_payment=False)
        response = self.client.post(self.tab_url("submit"), {"confirm": "1"}, follow=True)
        self.assert_banner(response, "Your application has been submitted.")
        self.assert_banner(self.client.post(reverse("logout"), follow=True), "You have signed out.", "info")

    def test_review_and_message_actions(self):
        self.complete(with_payment=False)
        self.submit()
        self.client.force_login(self.admin)
        detail = reverse("application_detail", args=[self.application.id])
        response = self.client.post(detail, {"action": "reject", "reject-remark": "Unclear"}, follow=True)
        self.assert_banner(response, "Application rejected.")
        response = self.client.post(reverse("message_thread", args=[self.student.id]), {"body": "Hi"}, follow=True)
        self.assert_banner(response, "Message sent.")
        response = self.client.post(reverse("inbox"), {"recipient": self.supervisor.id, "body": "Hi"}, follow=True)
        self.assert_banner(response, "Message sent.")

    def test_banner_has_a_dismiss_button_and_error_role(self):
        self.client.force_login(self.admin)
        response = self.client.post(reverse("supervisor_toggle", args=[self.supervisor.id]), {"active": "0"}, follow=True)
        self.assertContains(response, 'role="alert"')
        self.assertContains(response, 'class="msg-close" aria-label="Dismiss"')


class _FieldCollector(html.parser.HTMLParser):
    SKIP_TYPES = {"hidden", "submit", "button"}

    def __init__(self):
        super().__init__()
        self.fields, self.label_for, self.label_depth = [], set(), 0

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "label":
            self.label_depth += 1
            if attrs.get("for"):
                self.label_for.add(attrs["for"])
        elif tag in ("input", "select", "textarea") and attrs.get("type") not in self.SKIP_TYPES:
            self.fields.append((attrs.get("name"), attrs.get("id"), self.label_depth > 0))

    def handle_endtag(self, tag):
        if tag == "label":
            self.label_depth -= 1


class AccessibilityTests(ApplicationBaseTestCase):
    def assert_all_labelled(self, url):
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200, url)
        parser = _FieldCollector()
        parser.feed(response.content.decode())
        for name, field_id, wrapped in parser.fields:
            self.assertTrue(wrapped or field_id in parser.label_for, "%s: %s has no label" % (url, name))
        return parser.fields

    def test_every_input_has_a_label(self):
        self.assertTrue(self.assert_all_labelled(reverse("login", args=[self.college.id, "admin"])))
        self.client.logout()
        self.assert_all_labelled(reverse("register", args=[self.college.id]))
        self.assert_all_labelled(reverse("password_forgot"))
        self.client.force_login(self.candidate)
        for tab in ("personal", "academic", "professional", "examination", "upload", "declaration"):
            self.assertTrue(self.assert_all_labelled(self.tab_url(tab)), tab)
        self.assert_all_labelled(reverse("password_change"))
        self.client.force_login(self.admin)
        for url in (reverse("dashboard"), reverse("add_scholar"), reverse("application_list"), reverse("audit_log"),
                    reverse("supervisor_add"), reverse("inbox"), reverse("broadcast"),
                    reverse("update_stage", args=[self.scholar.id]), reverse("scholar_edit", args=[self.scholar.id]),
                    reverse("message_thread", args=[self.student.id])):
            self.assertTrue(self.assert_all_labelled(url), url)

    def test_skip_link_targets_the_main_content(self):
        response = self.client.get(reverse("choose_college"))
        self.assertContains(response, 'href="#content">Skip to content</a>')
        self.assertContains(response, '<main id="content"')

    def test_no_inline_styles_in_templates(self):
        folder = Path(settings.BASE_DIR) / "scholars" / "templates" / "scholars"
        for template in folder.glob("*.html"):
            self.assertNotIn(' style="', template.read_text(), template.name)

    def test_text_colours_meet_wcag_aa(self):
        css = (Path(settings.BASE_DIR) / "scholars" / "static" / "scholars" / "style.css").read_text()
        tokens = dict(re.findall(r"--([a-z-]+):(#[0-9a-f]{6})", css))

        def luminance(colour):
            channels = [int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
            r, g, b = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
            return 0.2126 * r + 0.7152 * g + 0.0722 * b

        def contrast(a, b):
            high, low = sorted((luminance(a), luminance(b)), reverse=True)
            return (high + 0.05) / (low + 0.05)

        pairs = [("ink", "bg"), ("ink", "surface"), ("muted", "surface"), ("muted", "bg"), ("muted", "tint"),
                 ("link", "surface"), ("on-dark", "primary"), ("on-dark", "secondary"), ("on-dark", "danger"),
                 ("on-dark", "dark"), ("danger", "surface"), ("ok-ink", "ok-bg"), ("warn-ink", "warn-bg"),
                 ("bad-ink", "bad-bg"), ("neutral-ink", "neutral-bg")]
        for ink, background in pairs:
            ratio = contrast(tokens[ink], tokens[background])
            self.assertGreaterEqual(ratio, 4.5, "%s on %s: %.2f" % (ink, background, ratio))


class FirstPageTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        # Created in a different order from the display order on purpose
        cls.belagavi = College.objects.create(name="SHESHGIRI BELGAUM", photo=BGM_PHOTO, short_label="Belagavi Campus")
        cls.bengaluru = College.objects.create(name="KLE SOCIETY BANGLORE", photo=BLR_PHOTO, short_label="Bengaluru Campus")
        cls.bvb = College.objects.create(name="BVB HUBLI", photo=BVB_PHOTO, short_label="BVB Campus, Hubballi")

    def get(self, files_exist=True):
        with mock.patch("scholars.views.photo_available", return_value=files_exist):
            return self.client.get(reverse("choose_college"))

    def test_one_card_link_per_college_to_its_campus_page(self):
        response = self.get()
        self.assertEqual(response.status_code, 200)
        html_text = response.content.decode()
        self.assertEqual(html_text.count('class="campus-card"'), 3)
        urls = [reverse("campus_page", args=[c.id]) for c in (self.bvb, self.bengaluru, self.belagavi)]
        positions = [html_text.index('<a class="campus-card" href="%s">' % url) for url in urls]
        self.assertEqual(positions, sorted(positions))  # fixed campus order, not database id
        self.assertNotContains(response, "campus-picker")
        self.assertNotContains(response, "<svg")

    def test_heading_and_footer(self):
        response = self.get()
        self.assertContains(response, "KLE Technological University")
        self.assertContains(response, "<h1>PhD Scholar Portal</h1>")
        self.assertContains(response, "Select your campus to continue")
        self.assertContains(response, "&copy; %d KLE Technological University" % timezone.localdate().year)
        self.assertEqual(response.content.decode().count("data-cookie-settings"), 3)  # top bar, footer, banner

    def test_card_shows_photo_name_and_enter(self):
        response = self.get()
        self.assertContains(response, '<img class="campus-photo campus-photo-bvb" src="/static/%s" alt="">' % BVB_PHOTO)
        self.assertContains(response, '<span class="campus-name">BVB Campus, Hubballi</span>')
        self.assertContains(response, 'Enter <span aria-hidden="true">&rarr;</span>')

    def test_missing_photo_shows_gradient_card_not_a_broken_image(self):
        College.objects.filter(pk=self.bvb.pk).update(photo="")
        with mock.patch("scholars.campus.finders.find", return_value="/found"):
            response = self.client.get(reverse("choose_college"))
        self.assertContains(response, '<span class="campus-name">BVB Campus, Hubballi</span>')
        self.assertEqual(response.content.decode().count('class="campus-photo '), 2)
        response = self.get(files_exist=False)  # photo set, but the file is not on disk
        self.assertNotContains(response, "campus-photo ")
        self.assertEqual(response.content.decode().count('class="campus-card"'), 3)

    def test_no_colleges_message(self):
        College.objects.all().delete()
        self.assertContains(self.get(), "No colleges added yet")

    def test_logo_chip_uses_the_file_or_text(self):
        response = self.get(files_exist=False)
        self.assertContains(response, '<span class="kle-chip-text">KLE</span>')
        response = self.get(files_exist=True)
        self.assertContains(response, 'src="/static/scholars/img/kle-logo.png"')
        self.assertNotContains(response, "kle-chip-text")

    def test_no_inline_scripts_and_styles_on_the_page(self):
        html_text = self.get().content.decode()
        self.assertNotIn("<script>", html_text)
        self.assertNotIn("<style", html_text)
        self.assertNotIn(' style="', html_text)
        self.assertIsNone(re.search(r"""\son[a-z]+=["']""", html_text))

    def test_logged_in_user_keeps_a_way_back(self):
        user = make_user("sup9", "supervisor", self.bvb)
        self.client.force_login(user)
        self.assertContains(self.get(), 'href="%s">Dashboard</a>' % reverse("dashboard"))

    def test_page_colours_meet_wcag_aa(self):
        css = (Path(settings.BASE_DIR) / "scholars" / "static" / "scholars" / "front.css").read_text()
        tokens = dict(re.findall(r"--(f-[a-z-]+):(#[0-9a-f]{6})", css))

        def luminance(colour):
            channels = [int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
            r, g, b = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
            return 0.2126 * r + 0.7152 * g + 0.0722 * b

        def contrast(a, b):
            high, low = sorted((luminance(a), luminance(b)), reverse=True)
            return (high + 0.05) / (low + 0.05)

        for ink, background in (("f-text", "f-bg"), ("f-muted", "f-bg"), ("f-muted", "f-glow"), ("f-text", "f-panel"),
                                ("f-muted", "f-panel"), ("f-ink", "f-text")):
            ratio = contrast(tokens[ink], tokens[background])
            self.assertGreaterEqual(ratio, 4.5, "%s on %s: %.2f" % (ink, background, ratio))


class CookieConsentTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.college = College.objects.create(name="BVB HUBLI", photo=BVB_PHOTO, short_label="BVB Campus, Hubballi")
        cls.other = College.objects.create(name="OTHER", short_label="Other Campus")

    def consent(self, value, **extra):
        return self.client.post(reverse("cookie_consent"), {"consent": value}, **extra)

    def first_page(self):
        return self.client.get(reverse("choose_college"))

    def visit_campus(self, college=None):
        return self.client.get(reverse("campus_page", args=[(college or self.college).id]))

    def test_banner_until_consent(self):
        self.assertContains(self.first_page(), 'id="cookie-banner"')
        self.consent("essential")
        response = self.first_page()
        self.assertNotContains(response, 'id="cookie-banner"')
        self.assertContains(response, 'id="cookie-settings"')  # settings can still be reopened

    def test_banner_has_real_buttons_that_work_without_js(self):
        response = self.first_page()
        self.assertContains(response, 'name="consent" value="essential,preferences"')
        self.assertContains(response, '<button type="submit" name="consent" value="essential"')
        self.assertContains(response, '<form method="get" action="%s">' % reverse("cookie_policy"))
        self.assertContains(response, "We use essential cookies to keep you signed in and protect forms.")

    def test_essential_sets_cookie_and_last_campus_is_never_set(self):
        response = self.consent("essential")
        self.assertRedirects(response, reverse("choose_college"), fetch_redirect_response=False)
        cookie = response.cookies["cookie_consent"]
        self.assertEqual(cookie.value, "essential|%s" % timezone.localdate().isoformat())
        self.assertEqual(cookie["max-age"], 180 * 24 * 60 * 60)
        self.assertEqual(cookie["samesite"], "Lax")
        self.assertNotIn("last_campus", self.visit_campus().cookies)
        self.assertNotIn("last_campus", self.client.cookies)
        self.assertNotContains(self.first_page(), "Last visited")

    def test_no_choice_means_last_campus_is_never_set(self):
        self.assertNotIn("last_campus", self.visit_campus().cookies)

    def test_preferences_allow_last_campus_and_highlight(self):
        response = self.consent("essential,preferences")
        self.assertEqual(response.cookies["cookie_consent"].value,
                         "essential,preferences|%s" % timezone.localdate().isoformat())
        response = self.visit_campus()
        self.assertEqual(response.cookies["last_campus"].value, str(self.college.id))
        self.assertEqual(response.cookies["last_campus"]["samesite"], "Lax")
        self.assertContains(response, self.college.label)
        response = self.first_page()
        self.assertContains(response, "Last visited", count=1)
        html_text = response.content.decode()
        card = html_text[html_text.index('href="%s"' % reverse("campus_page", args=[self.college.id])):]
        self.assertLess(card.index("Last visited"), card.index("campus-overlay"))

    def test_withdrawing_preferences_deletes_last_campus(self):
        self.consent("essential,preferences")
        self.visit_campus()
        response = self.consent("essential")
        self.assertEqual(response.cookies["last_campus"].value, "")
        self.assertEqual(response.cookies["last_campus"]["max-age"], 0)
        self.assertNotContains(self.first_page(), "Last visited")

    def test_stray_last_campus_is_deleted_when_not_allowed(self):
        self.client.cookies["last_campus"] = str(self.college.id)
        response = self.first_page()
        self.assertEqual(response.cookies["last_campus"]["max-age"], 0)
        self.assertNotContains(response, "Last visited")
        self.client.cookies["last_campus"] = str(self.college.id)
        self.assertEqual(self.visit_campus().cookies["last_campus"]["max-age"], 0)

    def test_settings_form_checkbox_decides(self):
        response = self.client.post(reverse("cookie_consent"), {"consent": "save"})
        self.assertTrue(response.cookies["cookie_consent"].value.startswith("essential|"))
        response = self.client.post(reverse("cookie_consent"), {"consent": "save", "preferences": "1"})
        self.assertTrue(response.cookies["cookie_consent"].value.startswith("essential,preferences|"))

    def test_csrf_is_required(self):
        strict = Client(enforce_csrf_checks=True)
        response = strict.post(reverse("cookie_consent"), {"consent": "essential"})
        self.assertEqual(response.status_code, 403)
        self.assertNotIn("cookie_consent", response.cookies)
        token = re.search(r'name="csrfmiddlewaretoken" value="([^"]+)"', strict.get(reverse("choose_college")).content.decode()).group(1)
        response = strict.post(reverse("cookie_consent"), {"consent": "essential", "csrfmiddlewaretoken": token})
        self.assertEqual(response.status_code, 302)
        self.assertIn("cookie_consent", response.cookies)

    def test_get_and_bad_values_are_refused(self):
        self.assertEqual(self.client.get(reverse("cookie_consent")).status_code, 405)
        for value in ("", "tracking", "preferences", "essential,analytics"):
            response = self.consent(value)
            self.assertEqual(response.status_code, 400, value)
            self.assertNotIn("cookie_consent", response.cookies)

    def test_tampered_cookie_counts_as_no_choice(self):
        self.client.cookies["cookie_consent"] = "preferences|2026-01-01"
        self.assertContains(self.first_page(), 'id="cookie-banner"')

    def test_json_for_javascript_and_redirect_for_plain_forms(self):
        response = self.consent("essential,preferences", headers={"X-Requested-With": "fetch"})
        self.assertEqual(response["Content-Type"], "application/json")
        self.assertEqual(json.loads(response.content), {"preferences": True})
        self.assertIn("cookie_consent", response.cookies)
        response = self.client.post(reverse("cookie_consent"), {"consent": "essential", "next": reverse("cookie_policy")},
                                    follow=True)
        self.assertRedirects(response, reverse("cookie_policy"))
        self.assertContains(response, "Your cookie choices have been saved.")

    def test_open_redirect_is_refused(self):
        response = self.client.post(reverse("cookie_consent"), {"consent": "essential", "next": "https://evil.example.com/"})
        self.assertRedirects(response, reverse("choose_college"), fetch_redirect_response=False)

    def test_secure_flag_follows_https_setting(self):
        self.assertFalse(self.consent("essential").cookies["cookie_consent"]["secure"])
        with override_settings(SESSION_COOKIE_SECURE=True):
            self.assertTrue(self.consent("essential").cookies["cookie_consent"]["secure"])
            self.consent("essential,preferences")
            self.assertTrue(self.visit_campus().cookies["last_campus"]["secure"])

    def test_cookie_page_lists_every_cookie_and_has_settings(self):
        response = self.client.get(reverse("cookie_policy"))
        for name in ("sessionid", "csrftoken", "messages", "cookie_consent", "last_campus"):
            self.assertContains(response, "<code>%s</code>" % name)
        self.assertContains(response, "no analytics or tracking cookies")
        self.assertContains(response, 'id="settings"')
        self.assertContains(response, 'id="page-essential" checked disabled')
        self.assertContains(response, 'id="page-preferences" name="preferences"')
        self.consent("essential,preferences")
        response = self.client.get(reverse("cookie_policy"))
        self.assertContains(response, "Current choice: essential and preferences")
        self.assertContains(response, 'data-preferences checked')

    def test_other_pages_show_no_popup(self):
        self.assertNotContains(self.client.get(reverse("login", args=[self.college.id, "admin"])), "cookie-banner")
        response = self.client.get(reverse("register", args=[self.college.id]))
        self.assertNotContains(response, "cookie-banner")
        self.assertNotContains(response, "front.css")

    def test_no_analytics_or_tracking_cookies(self):
        self.consent("essential,preferences")
        self.visit_campus()
        self.first_page()
        self.assertLessEqual(set(self.client.cookies), {"csrftoken", "cookie_consent", "last_campus", "messages"})


class CampusPageTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.bvb = College.objects.create(name="BVB HUBLI", photo=BVB_PHOTO, short_label="BVB Campus, Hubballi")
        cls.belagavi = College.objects.create(name="SHESHGIRI BELGAUM", photo=BGM_PHOTO, short_label="Belagavi Campus")
        cls.profile = CampusProfile.objects.create(
            college=cls.bvb, short_name="Test BVB", official_name="Test BVB Official", tagline="A test tagline",
            intro="The BVB test introduction.", facts=[{"value": "111+", "label": "BVB fact"}],
            chapters=[{"title": "T%d" % i, "text": "Chapter text %d" % i} for i in range(1, 4)],
            phd_disciplines=["BVB discipline"], research_centres=[{"code": "BVC", "name": "BVB centre"}],
            recognitions=["BVB recognition"], address="BVB address", phone="+91 1", email="bvb@example.com",
            map_query="BVB & Sons, Hubballi", sources=["https://www.example.com/a", {"url": "https://example.org", "label": "Org"}],
        )
        CampusProfile.objects.create(
            college=cls.belagavi, short_name="Test Belagavi", intro="The Belagavi test introduction.",
            facts=[{"value": "222", "label": "Belagavi fact"}], phd_disciplines=["Belagavi discipline"],
        )

    def page(self, college=None):
        return self.client.get(reverse("campus_page", args=[(college or self.bvb).id]))

    def test_each_college_shows_its_own_content(self):
        for college, mine, other in (
            (self.bvb, ("Test BVB", "The BVB test introduction.", "111+", "BVB fact", "BVB discipline"), "Belagavi"),
            (self.belagavi, ("Test Belagavi", "The Belagavi test introduction.", "222", "Belagavi fact", "Belagavi discipline"), "BVB"),
        ):
            response = self.page(college)
            self.assertEqual(response.status_code, 200)
            self.assertContains(response, '<h1 id="campus-name">%s</h1>' % mine[0])
            for text in mine:
                self.assertContains(response, text)
            self.assertNotContains(response, other)

    def test_unknown_campus_is_404(self):
        self.assertEqual(self.client.get(reverse("campus_page", args=[99999])).status_code, 404)

    def test_campus_without_content_still_works(self):
        college = College.objects.create(name="NEW", short_label="New Campus")
        response = self.page(college)
        self.assertContains(response, '<h1 id="campus-name">New Campus</h1>')
        self.assertContains(response, reverse("login", args=[college.id, "admin"]))
        for hidden in ('class="statement"', 'class="facts"', 'class="chapters"', "phd-section", 'class="centres"',
                       'class="badges"', 'class="gallery"', "contact-section", "<img"):
            self.assertNotContains(response, hidden)

    def test_sign_in_panel_and_role_section_have_correct_links(self):
        response = self.page()
        html_text = response.content.decode()
        panel = html_text[html_text.index('<dialog id="sign-in"'):html_text.index("</dialog>")]
        roles = html_text[html_text.index('<section id="roles"'):html_text.index('<dialog id="sign-in"')]
        roles = roles[:roles.index("contact-section")] if "contact-section" in roles else roles
        register = 'href="%s"' % reverse("register", args=[self.bvb.id])
        self.assertIn("Sign in to Test BVB", panel)
        for part in (panel, roles):
            for role in ("student", "supervisor", "admin"):
                self.assertIn('href="%s"' % reverse("login", args=[self.bvb.id, role]), part)
                self.assertNotIn(reverse("login", args=[self.belagavi.id, role]), part)
            self.assertIn(register, part)
            for title in ("Scholar", "Supervisor", "Admin"):
                self.assertIn('<span class="role-title">%s</span>' % title, part)

    def test_login_and_register_urls(self):
        self.assertEqual(reverse("login", args=[7, "admin"]), "/campus/7/login/admin/")
        self.assertEqual(reverse("register", args=[7]), "/college/7/register/")

    def test_sign_in_is_a_link_to_the_role_section_without_js(self):
        self.assertContains(self.page(), '<a class="signin-pill" href="#roles" data-signin-open aria-haspopup="dialog">Sign in</a>')
        self.assertContains(self.page(), '<section id="roles"')

    def test_old_role_url_redirects(self):
        response = self.client.get(reverse("choose_role", args=[self.bvb.id]))
        self.assertRedirects(response, reverse("campus_page", args=[self.bvb.id]))
        self.assertEqual(self.client.get(reverse("choose_role", args=[99999]), follow=True).status_code, 404)

    def test_login_page_goes_back_to_the_role_section(self):
        response = self.client.get(reverse("login", args=[self.bvb.id, "admin"]))
        self.assertContains(response, 'href="%s#roles"' % reverse("campus_page", args=[self.bvb.id]))

    def test_first_page_cards_link_here(self):
        self.assertContains(self.client.get(reverse("choose_college")),
                            '<a class="campus-card" href="%s">' % reverse("campus_page", args=[self.bvb.id]))

    def test_empty_sections_are_hidden(self):
        response = self.page(self.belagavi)
        self.assertNotContains(response, 'id="centres-title"')
        self.assertNotContains(response, 'id="recognitions-title"')
        self.assertNotContains(response, 'id="chapters-title"')
        self.assertNotContains(response, "contact-section")
        self.assertNotContains(response, "Sources:")
        self.assertContains(self.page(), 'id="centres-title"')
        self.assertContains(self.page(), 'id="recognitions-title"')

    def test_single_photo_hides_gallery_and_two_show_it(self):
        with mock.patch("scholars.campus.photos_for", return_value=[{"url": "/a.jpg", "caption": "", "size": (4, 3), "key": ""}]):
            self.assertNotContains(self.page(), 'class="gallery"')
        two = [{"url": "/%d.jpg" % i, "caption": "Caption %d" % i, "size": (4, 3), "key": ""} for i in range(2)]
        with mock.patch("scholars.campus.photos_for", return_value=two):
            response = self.page()
        self.assertContains(response, 'class="gallery"')
        self.assertContains(response, "<figcaption>Caption 1</figcaption>")
        self.assertContains(response, 'class="hero-slide"', count=1)  # the second slide waits for its crossfade

    def test_images_are_sized_and_lazy_below_the_hero(self):
        path = "scholars/img/campus/bvb-web.jpg"
        College.objects.filter(pk=self.bvb.pk).update(photo=path)
        html_text = self.page().content.decode()
        images = re.findall(r"<img [^>]+>", html_text)
        self.assertGreater(len(images), 3)
        self.assertIn('fetchpriority="high"', images[0])
        self.assertNotIn("loading=", images[0])
        for image in images:
            self.assertRegex(image, r'width="\d+" height="\d+"')
        for image in images[1:]:
            self.assertIn('loading="lazy"', image)
        self.assertIn("bvb-web.jpg", images[0])

    def test_chapters_reuse_a_photo_with_different_crops(self):
        photo = {"url": "/a.jpg", "caption": "", "size": (4, 3), "key": ""}
        chapters = chapters_with_images([{"title": str(i), "text": "x"} for i in range(4)], [photo])
        self.assertEqual([c["crop"] for c in chapters], ["", "chapter-crop-1", "chapter-crop-2", "chapter-crop-3"])
        self.assertEqual(chapters_with_images([{"title": "t", "text": "x"}], [])[0]["photo"], None)

    def test_university_details_appear_on_the_page(self):
        UniversityInfo.objects.create(accreditation="Test accreditation", phd_entrance_test="Test entrance",
                                      phd_modes="Test modes", phd_fellowship="Test fellowship",
                                      phd_eligibility="Test eligibility", help_desk="Test desk", email="uni@example.com")
        response = self.page()
        for text in ("Test accreditation", "Test entrance", "Test modes", "Test fellowship", "Test eligibility",
                     "Test desk", "uni@example.com"):
            self.assertContains(response, text)
        self.assertContains(response, 'class="campus-btn" href="%s"' % reverse("register", args=[self.bvb.id]))

    def test_contact_has_a_map_link_and_sources_but_no_iframe(self):
        response = self.page()
        self.assertContains(response, "https://www.google.com/maps/search/?api=1&amp;query=BVB+%26+Sons%2C+Hubballi")
        self.assertContains(response, ">example.com</a>")
        self.assertContains(response, ">Org</a>")
        self.assertNotContains(response, "<iframe")

    def test_text_from_the_database_is_escaped(self):
        CampusProfile.objects.filter(pk=self.profile.pk).update(intro="<script>alert(1)</script>")
        response = self.page()
        self.assertNotContains(response, "<script>alert(1)")
        self.assertContains(response, "&lt;script&gt;alert(1)")

    def test_no_inline_code_or_external_files(self):
        html_text = self.page().content.decode()
        self.assertNotIn("<script>", html_text)
        self.assertNotIn("<style", html_text)
        self.assertNotIn(' style="', html_text)
        self.assertIsNone(re.search(r"""\son[a-z]+=["']""", html_text))
        for tag in re.findall(r"<(?:script|link|img)[^>]+>", html_text):
            self.assertNotRegex(tag, r"(src|href)=\"(https?:)?//")
        static_dir = Path(settings.BASE_DIR) / "scholars" / "static" / "scholars"
        for name in ("campus_page.css", "campus_page.js", "front.css", "style.css"):
            self.assertNotRegex((static_dir / name).read_text(), r"https?://(?!www\.w3\.org)", name)

    def test_inter_font_and_licence_are_self_hosted(self):
        fonts = Path(settings.BASE_DIR) / "scholars" / "static" / "fonts"
        self.assertTrue((fonts / "InterVariable.woff2").stat().st_size > 100000)
        self.assertIn("SIL Open Font License", (fonts / "InterVariable-LICENSE.txt").read_text())
        static_dir = fonts.parent / "scholars"
        for name in ("front.css", "style.css"):
            self.assertIn('url("../fonts/InterVariable.woff2")', (static_dir / name).read_text())

    def test_reduced_motion_and_no_js_rules(self):
        css = (Path(settings.BASE_DIR) / "scholars" / "static" / "scholars" / "campus_page.css").read_text()
        no_preference = css.index("@media (prefers-reduced-motion:no-preference)")
        for rule in ("animation:ken-burns", ".reveal-pending{opacity:0"):
            self.assertGreater(css.index(rule), no_preference)
        # Words and sections start hidden only once the script has added these classes
        self.assertNotContains(self.page(), "reveal-pending")
        self.assertNotContains(self.page(), "word-pending")

    def test_signed_in_user_gets_a_dashboard_link(self):
        self.client.force_login(make_user("sup9", "supervisor", self.bvb))
        self.assertContains(self.page(), 'href="%s">Dashboard</a>' % reverse("dashboard"))

    def test_admin_can_edit_everything(self):
        for model in (CampusProfile, CampusPhoto, UniversityInfo):
            self.assertTrue(admin.site.is_registered(model))

    def test_bad_json_shapes_are_refused(self):
        for field, value in (("facts", [{"value": "1"}]), ("chapters", "text"), ("phd_disciplines", [1]),
                             ("research_centres", [{"code": "A"}]), ("sources", ["javascript:alert(1)"])):
            setattr(self.profile, field, value)
            with self.assertRaises(ValidationError, msg=field) as caught:
                self.profile.full_clean()
            self.assertIn(field, caught.exception.message_dict)
            self.profile.refresh_from_db()


class CampusPhotoTests(TestCase):
    PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x03\x20\x00\x00\x02\x58" + b"\x00" * 40
    JPEG = b"\xff\xd8\xff\xe0\x00\x04\x00\x00\xff\xc0\x00\x11\x08\x01\x2c\x01\x90" + b"\x00" * 20

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.media = tempfile.mkdtemp()
        cls.override = override_settings(MEDIA_ROOT=cls.media)
        cls.override.enable()

    @classmethod
    def tearDownClass(cls):
        cls.override.disable()
        shutil.rmtree(cls.media, ignore_errors=True)
        super().tearDownClass()

    def setUp(self):
        self.college = College.objects.create(name="BVB HUBLI", photo=BVB_PHOTO, short_label="BVB")

    def add(self, order=0, caption=""):
        return CampusPhoto.objects.create(college=self.college, order=order, caption=caption,
                                          image=SimpleUploadedFile("p.png", self.PNG))

    def test_image_size_reads_png_and_jpeg_headers(self):
        self.assertEqual(image_size(io.BytesIO(self.PNG)), (800, 600))
        self.assertEqual(image_size(io.BytesIO(self.JPEG)), (400, 300))
        self.assertIsNone(image_size(io.BytesIO(b"not an image")))

    def test_uploaded_photos_replace_the_campus_photo_in_order(self):
        second, first = self.add(order=2, caption="Second"), self.add(order=1, caption="First")
        college = College.objects.get(pk=self.college.pk)
        photos = photos_for(college)
        self.assertEqual([p["caption"] for p in photos], ["First", "Second"])
        self.assertEqual(photos[0]["url"], reverse("campus_photo", args=[first.id]))
        self.assertEqual(photos[0]["size"], (800, 600))
        response = self.client.get(reverse("campus_page", args=[self.college.id]))
        self.assertContains(response, reverse("campus_photo", args=[second.id]))
        self.assertNotContains(response, BVB_PHOTO)
        self.assertContains(response, 'class="gallery"')

    def test_five_photos_at_most(self):
        for i in range(7):
            self.add(order=i)
        self.assertEqual(len(photos_for(College.objects.get(pk=self.college.pk))), 5)

    def test_falls_back_to_the_campus_photo(self):
        with mock.patch("scholars.campus.photo_available", return_value=True), \
                mock.patch("scholars.campus._static_photo", return_value={"url": "/static.jpg"}):
            self.assertEqual(photos_for(self.college), [{"url": "/static.jpg"}])

    def test_row_whose_file_has_gone_is_skipped(self):
        photo = self.add()
        photo.image.storage.delete(photo.image.name)
        self.assertEqual([p for p in photos_for(self.college) if "/campus/photo/" in p["url"]], [])

    def test_photo_is_public_and_served(self):
        photo = self.add()
        response = self.client.get(reverse("campus_photo", args=[photo.id]))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(b"".join(response.streaming_content), self.PNG)
        self.assertEqual(response["Content-Type"], "image/png")
        self.assertEqual(self.client.get(reverse("campus_photo", args=[99999])).status_code, 404)

    def test_only_real_images_are_accepted(self):
        for name, content in (("a.pdf", self.PNG), ("a.png", b"<script>alert(1)</script>"), ("a.jpg", b"hello")):
            photo = CampusPhoto(college=self.college, image=SimpleUploadedFile(name, content))
            with self.assertRaises(ValidationError, msg=name):
                photo.full_clean()
        CampusPhoto(college=self.college, image=SimpleUploadedFile("a.jpg", self.JPEG)).full_clean()


class LoadCampusContentTests(TestCase):
    EXAMPLE = str(Path(settings.BASE_DIR) / "docs" / "campus_content.example.json")

    @classmethod
    def setUpTestData(cls):
        cls.bvb = College.objects.create(name="BVB HUBLI")
        cls.belagavi = College.objects.create(name="SHESHGIRI BELGAUM")
        cls.bengaluru = College.objects.create(name="KLE SOCIETY BANGLORE")

    def load(self, path=None):
        out = io.StringIO()
        call_command("load_campus_content", path or self.EXAMPLE, stdout=out)
        return out.getvalue()

    def load_content(self, content):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            handle.write(content if isinstance(content, str) else json.dumps(content))
        self.addCleanup(os.unlink, handle.name)
        return self.load(handle.name)

    def test_matches_all_three_colleges_and_prints_them(self):
        output = self.load()
        for college in (self.bvb, self.belagavi, self.bengaluru):
            self.assertIn("%s: created" % college.name, output)
            self.assertTrue(CampusProfile.objects.filter(college=college).exists())
        self.assertEqual(CampusProfile.objects.get(college=self.bvb).short_name, "BVB Campus")
        self.assertNotIn("ignored", output)

    def test_match_ignores_case(self):
        self.load_content({"campuses": [{"match": "bvb", "short_name": "Lower"}]})
        self.assertEqual(CampusProfile.objects.get(college=self.bvb).short_name, "Lower")

    def test_safe_to_run_twice(self):
        self.load()
        CampusProfile.objects.filter(college=self.bvb).update(short_name="Changed")
        output = self.load()
        self.assertIn("BVB HUBLI: updated", output)
        self.assertEqual(CampusProfile.objects.count(), 3)
        self.assertEqual(UniversityInfo.objects.count(), 1)
        self.assertEqual(CampusProfile.objects.get(college=self.bvb).short_name, "BVB Campus")

    def test_university_block_is_one_row(self):
        self.load()
        info = UniversityInfo.objects.get()
        self.assertEqual(info.pk, 1)
        self.assertEqual(info.phd_entrance_test, "[Sample entrance test]")
        self.assertEqual(info.phd_modes, "[Sample mode A], [Sample mode B]")
        self.assertEqual(info.email, "phd-help@example.com")

    def test_a_mistake_saves_nothing(self):
        for campuses, message in (
            ([{"match": "BVB"}, {"match": "NOWHERE"}], "fits 0 colleges"),
            ([{"match": "BVB"}, {"match": ""}], "fits 0 colleges"),
            ([{"match": "L"}], "fits 3 colleges"),
            ([{"match": "BVB"}, {"match": "HUBLI"}], "more than one campus"),
            ([{"match": "BVB", "facts": [{"value": "1"}]}], "facts"),
            ([{"match": "BVB", "email": "not an email"}], "email"),
        ):
            with self.assertRaisesMessage(CommandError, message):
                self.load_content({"university": {"help_desk": "x"}, "campuses": campuses})
            self.assertEqual(CampusProfile.objects.count(), 0)
            self.assertEqual(UniversityInfo.objects.count(), 0)

    def test_missing_or_broken_file_is_a_clear_error(self):
        with self.assertRaisesMessage(CommandError, "Cannot read"):
            self.load("/nonexistent/campus_content.json")
        with self.assertRaisesMessage(CommandError, "not valid JSON"):
            self.load_content("{not json")
        with self.assertRaisesMessage(CommandError, '"campuses" list'):
            self.load_content({"university": {}})

    def test_unknown_fields_are_reported_not_silently_dropped(self):
        output = self.load_content({"university": {"motto": "x", "phd": {"stipend": "y"}},
                                    "campuses": [{"match": "BVB", "nickname": "z"}]})
        self.assertIn('BVB HUBLI: ignored unknown field "nickname"', output)
        self.assertIn('university: ignored unknown field "motto"', output)
        self.assertIn('university.phd: ignored unknown field "stipend"', output)
        self.assertIn("No content for SHESHGIRI BELGAUM.", output)


class SmsBackendTests(SimpleTestCase):
    @override_settings(SMS_BACKEND="console")
    def test_console_prints_to_the_terminal(self):
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            self.assertTrue(send_sms("9876543210", "Hello"))
        self.assertIn("[SMS to 9876543210] Hello", out.getvalue())

    @override_settings(SMS_BACKEND="twilio", TWILIO_ACCOUNT_SID="ACtest", TWILIO_AUTH_TOKEN="tok", TWILIO_FROM="+15550001111")
    def test_twilio_posts_to_the_rest_api(self):
        with mock.patch("scholars.sms.requests.post", return_value=mock.Mock(ok=True)) as post:
            self.assertTrue(send_sms("9876543210", "Hello"))
        args, kwargs = post.call_args
        self.assertEqual(args[0], "https://api.twilio.com/2010-04-01/Accounts/ACtest/Messages.json")
        self.assertEqual(kwargs["auth"], ("ACtest", "tok"))
        self.assertEqual(kwargs["data"], {"To": "+919876543210", "From": "+15550001111", "Body": "Hello"})
        self.assertEqual(kwargs["timeout"], 10)

    @override_settings(SMS_BACKEND="twilio", TWILIO_ACCOUNT_SID="ACtest", TWILIO_AUTH_TOKEN="tok", TWILIO_FROM="+1555")
    def test_twilio_failures_are_reported_without_the_text_or_token(self):
        with self.assertLogs("scholars.sms", "ERROR") as logs, \
                mock.patch("scholars.sms.requests.post", return_value=mock.Mock(ok=False, status_code=400)):
            self.assertFalse(send_sms("9876543210", "SECRET-LINK"))
        with self.assertLogs("scholars.sms", "ERROR") as more, \
                mock.patch("scholars.sms.requests.post", side_effect=requests.ConnectionError("tok SECRET-LINK")):
            self.assertFalse(send_sms("9876543210", "SECRET-LINK"))
        output = " ".join(logs.output + more.output)
        self.assertNotIn("SECRET-LINK", output)
        self.assertNotIn("tok", output)

    @override_settings(SMS_BACKEND="twilio", TWILIO_ACCOUNT_SID="", TWILIO_AUTH_TOKEN="", TWILIO_FROM="")
    def test_twilio_without_settings_sends_nothing(self):
        with self.assertLogs("scholars.sms", "ERROR"), mock.patch("scholars.sms.requests.post") as post:
            self.assertFalse(send_sms("9876543210", "Hello"))
        post.assert_not_called()

    @override_settings(SMS_BACKEND="pigeon")
    def test_unknown_backend_is_reported(self):
        with self.assertLogs("scholars.sms", "ERROR"):
            self.assertFalse(send_sms("9876543210", "Hello"))


class DeliveryCommandTests(SimpleTestCase):
    def test_send_test_email(self):
        out = io.StringIO()
        call_command("send_test_email", "you@example.com", stdout=out)
        self.assertIn("Sent to you@example.com", out.getvalue())
        message = mail.outbox[-1]
        self.assertEqual(message.to, ["you@example.com"])
        self.assertIn("settings work", message.body)
        html_part, kind = message.alternatives[0]
        self.assertEqual(kind, "text/html")
        self.assertIn("#0b0b0d", html_part)

    def test_send_test_email_failure_names_no_secret(self):
        with mock.patch("django.core.mail.EmailMultiAlternatives.send", side_effect=OSError("password=hunter2")):
            with self.assertRaises(CommandError) as caught:
                call_command("send_test_email", "you@example.com")
        self.assertNotIn("hunter2", str(caught.exception))

    def test_send_test_sms(self):
        out = io.StringIO()
        with mock.patch("scholars.management.commands.send_test_sms.send_sms", return_value=True) as send:
            call_command("send_test_sms", "9876543210", stdout=out)
        self.assertEqual(send.call_args.args[0], "9876543210")
        with mock.patch("scholars.management.commands.send_test_sms.send_sms", return_value=False):
            with self.assertRaises(CommandError):
                call_command("send_test_sms", "9876543210")


class DeliverySettingsTests(SimpleTestCase):
    def settings_with(self, **env):
        """The email settings a fresh process gets from these environment variables (no .env is read in tests)."""
        clean = {k: v for k, v in os.environ.items() if not k.startswith(("EMAIL_", "DJANGO_EMAIL", "DEFAULT_FROM"))}
        code = ("import django.conf, json; from portal import settings as s; "
                "print(json.dumps([s.EMAIL_MODE, s.MAILERS['default'].get('OPTIONS', {}).get('host'), s.DEFAULT_FROM_EMAIL]))")
        result = subprocess.run([sys.executable, "-c", code, "test"], cwd=settings.BASE_DIR, env=dict(clean, **env),
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_console_without_email_host(self):
        self.assertEqual(self.settings_with()[:2], ["console", None])

    def test_smtp_with_email_host(self):
        mode, host, sender = self.settings_with(EMAIL_HOST="smtp.gmail.com", DEFAULT_FROM_EMAIL="me@example.com")
        self.assertEqual((mode, host, sender), ("smtp", "smtp.gmail.com", "me@example.com"))

    def test_env_file_is_git_ignored_and_settings_hold_no_password(self):
        self.assertIn(".env", (Path(settings.BASE_DIR) / ".gitignore").read_text().split())
        source = (Path(settings.BASE_DIR) / "portal" / "settings.py").read_text()
        self.assertNotRegex(source, r"EMAIL_HOST_PASSWORD['\"]?\s*[:=,]\s*['\"][^'\"]+['\"]\s*[,)]?\s*$")
        self.assertIn("os.environ.get('EMAIL_HOST_PASSWORD', '')", source)


class ProfileMobileTests(ReviewTestCase):
    def test_validated_on_the_model(self):
        for bad in ("12345", "98765432100", "98765abcde"):
            with self.assertRaises(ValidationError, msg=bad):
                Profile(user=self.student, role="student", college=self.college, mobile=bad).clean_fields(exclude=["user"])

    def test_admin_sets_it_on_the_supervisor_page_and_it_is_masked_in_the_audit(self):
        self.client.force_login(self.admin)
        url = reverse("supervisor_edit", args=[self.supervisor.id])
        data = {"first_name": "A", "last_name": "B", "email": "s@example.com"}
        self.assertContains(self.client.post(url, dict(data, mobile="12345")), "10-digit")
        self.client.post(url, dict(data, mobile="9876543210"))
        self.supervisor.profile.refresh_from_db()
        self.assertEqual(self.supervisor.profile.mobile, "9876543210")
        details = AuditLog.objects.filter(action="supervisor.edit").first().details
        self.assertIn("******3210", details)
        self.assertNotIn("9876543210", details)

    def test_admin_sets_it_on_the_scholar_page(self):
        self.client.force_login(self.admin)
        url = reverse("scholar_edit", args=[self.scholar.id])
        response = self.client.post(url, {"first_name": "A", "registration_number": "M1", "current_semester": 1,
                                          "mobile": "9123456780"})
        self.assertRedirects(response, reverse("update_stage", args=[self.scholar.id]))
        self.student.profile.refresh_from_db()
        self.assertEqual(self.student.profile.mobile, "9123456780")

    def test_new_supervisor_can_have_one(self):
        self.client.force_login(self.admin)
        self.client.post(reverse("supervisor_add"), {"first_name": "T", "email": "t@example.com", "username": "tara",
                                                     "password": STRONG, "mobile": "9000000001"})
        self.assertEqual(User.objects.get(username="tara").profile.mobile, "9000000001")

    def test_registration_copies_the_candidate_mobile(self):
        response = self.client.post(reverse("register", args=[self.college.id]), {
            "registration_type": "fresh", "full_name": "New Person", "aadhaar": "234123412346", "mobile": "9000000002",
            "email": "new@example.com", "programme_type": "full", "programme_applied": "phd",
            "password": STRONG, "confirm_password": STRONG,
        })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(User.objects.get(username="new@example.com").profile.mobile, "9000000002")

    def test_scholar_created_from_an_application_gets_the_mobile(self):
        Profile.objects.filter(user=self.candidate).update(mobile="")
        self.approve()
        self.candidate.profile.refresh_from_db()
        self.assertEqual(self.candidate.profile.mobile, self.application.mobile)

    def test_migration_copies_existing_application_mobiles(self):
        Profile.objects.filter(user=self.candidate).update(mobile="")
        migration = importlib.import_module("scholars.migrations.0014_profile_mobile")
        migration.copy_candidate_mobiles(django_apps, None)
        self.candidate.profile.refresh_from_db()
        self.assertEqual(self.candidate.profile.mobile, self.application.mobile)


class LoginPageTests(BaseTestCase):
    def url(self, role="supervisor", college=None):
        return reverse("login", args=[(college or self.college).id, role])

    def attempt(self, username="sup1", password=PASSWORD, role="supervisor", college=None, **extra):
        return self.client.post(self.url(role, college), dict({"username": username, "password": password}, **extra))

    def test_old_login_urls_redirect(self):
        for role in ("student", "supervisor", "admin"):
            response = self.client.get("/college/%d/%s/" % (self.college.id, role))
            self.assertRedirects(response, "/campus/%d/login/%s/" % (self.college.id, role))

    def test_unknown_role_goes_back_to_the_start(self):
        self.assertRedirects(self.client.get(self.url("janitor")), reverse("choose_college"))

    def test_each_role_has_its_accent_and_name(self):
        for role, accent, title in (("student", "scholar", "Scholar"), ("supervisor", "supervisor", "Supervisor"),
                                    ("admin", "admin", "Admin")):
            response = self.client.get(self.url(role))
            self.assertContains(response, "auth-page auth-%s" % accent)
            self.assertContains(response, '<h1 id="auth-title">%s sign in</h1>' % title)
            self.assertContains(response, '<p class="auth-eyebrow">%s</p>' % title)

    def test_campus_name_and_photo_on_the_left(self):
        College.objects.filter(pk=self.college.pk).update(photo=BVB_PHOTO, short_label="BVB Campus")
        with mock.patch("scholars.campus.photos_for", return_value=[
                {"url": "/x.jpg", "caption": "", "size": (4, 3), "key": "bvb"}]):
            response = self.client.get(self.url())
        self.assertContains(response, '<p class="auth-campus">BVB Campus</p>')
        self.assertContains(response, 'src="/x.jpg" width="4" height="3"')

    def test_form_parts(self):
        response = self.client.get(self.url())
        self.assertContains(response, ">Username or email</label>")
        self.assertContains(response, 'data-password-toggle aria-controls="password" aria-pressed="false" hidden')
        self.assertContains(response, 'id="caps-warning"')
        self.assertContains(response, 'name="keep_signed_in"')
        self.assertContains(response, 'data-loading-text="Signing in&hellip;"')
        self.assertContains(response, "Forgot password?")
        self.assertContains(response, "Back to campus")
        self.assertNotContains(response, "<script>")
        self.assertNotContains(response, ' style="')

    def test_every_failure_has_the_same_message(self):
        responses = [
            self.attempt(password="wrong-password"),      # right account, wrong password
            self.attempt(username="nobody"),              # no such account
            self.attempt(role="admin"),                   # right password, wrong role
            self.attempt(college=self.other_college),     # right password, wrong college
        ]
        for response in responses:
            self.assertContains(response, '<div class="auth-error" role="alert">Incorrect username or password</div>')
            self.assertNotContains(response, self.college.name + " college")
            self.assertNotIn("_auth_user_id", self.client.session)

    def test_sign_in_with_email_any_case(self):
        User.objects.filter(pk=self.supervisor.pk).update(email="Sup.One@example.com")
        response = self.attempt(username="sup.one@EXAMPLE.com")
        self.assertRedirects(response, reverse("dashboard"), fetch_redirect_response=False)
        self.assertEqual(int(self.client.session["_auth_user_id"]), self.supervisor.id)

    def test_shared_email_needs_the_right_campus_and_role(self):
        User.objects.filter(pk__in=[self.supervisor.pk, self.student.pk]).update(email="shared@example.com")
        self.assertRedirects(self.attempt(username="shared@example.com"), reverse("dashboard"),
                             fetch_redirect_response=False)
        self.assertEqual(int(self.client.session["_auth_user_id"]), self.supervisor.id)

    def test_blank_username_never_matches_accounts_without_email(self):
        self.assertIsNone(find_account(""))
        self.assertContains(self.attempt(username="  ", password=PASSWORD), "Incorrect username or password")

    def test_case_of_username_still_signs_in(self):
        self.assertRedirects(self.attempt(username="SUP1"), reverse("dashboard"), fetch_redirect_response=False)

    def test_session_ends_with_the_browser_when_not_kept(self):
        self.attempt()
        session = self.client.session
        self.assertTrue(session.get_expire_at_browser_close())
        self.assertEqual(session.get_expiry_age(), 1800)  # the 30-minute idle limit still applies
        self.assertEqual(self.client.cookies["sessionid"]["max-age"], "")

    def test_keep_me_signed_in_is_14_days_and_does_not_slide(self):
        self.attempt(keep_signed_in="on")
        session = self.client.session
        self.assertFalse(session.get_expire_at_browser_close())
        self.assertAlmostEqual(session.get_expiry_age(), 14 * 24 * 3600, delta=5)
        self.assertAlmostEqual(self.client.cookies["sessionid"]["max-age"], 14 * 24 * 3600, delta=5)
        later = timezone.now() + timedelta(days=7)
        with mock.patch("django.utils.timezone.now", return_value=later):
            self.client.get(reverse("dashboard"))
            self.assertAlmostEqual(self.client.session.get_expiry_age(), 7 * 24 * 3600, delta=5)

    def test_form_keeps_the_username_and_choice_but_not_the_password(self):
        response = self.attempt(password="SECRET-TYPED", keep_signed_in="on")
        self.assertContains(response, 'value="sup1"')
        self.assertContains(response, 'name="keep_signed_in" checked')
        self.assertNotContains(response, "SECRET-TYPED")

    def test_client_ip_trusts_only_our_own_proxies(self):
        factory = RequestFactory()
        forged = factory.get("/", REMOTE_ADDR="10.0.0.1", HTTP_X_FORWARDED_FOR="1.1.1.1, 2.2.2.2")
        self.assertEqual(client_ip(forged), "10.0.0.1")
        with override_settings(TRUSTED_PROXY_HOPS=1):
            self.assertEqual(client_ip(forged), "2.2.2.2")
        with override_settings(TRUSTED_PROXY_HOPS=5):
            self.assertEqual(client_ip(forged), "10.0.0.1")
        self.assertIsNone(client_ip(factory.get("/", REMOTE_ADDR="not-an-ip")))


class LockAlertTests(BaseTestCase):
    def setUp(self):
        User.objects.filter(pk=self.supervisor.pk).update(email="owner@example.com")
        User.objects.filter(pk=self.admin.pk).update(email="admin@example.com")
        self.url = reverse("login", args=[self.college.id, "supervisor"])
        self.ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36"

    def attempt(self, username="sup1", password="ATTEMPTED-PASSWORD-xyz", url=None):
        return self.client.post(url or self.url, {"username": username, "password": password},
                                headers={"user-agent": self.ua}, REMOTE_ADDR="203.0.113.9")

    def lock(self, **extra):
        for _ in range(5):
            response = self.attempt(**extra)
        return response

    def to(self, address):
        return [m for m in mail.outbox if m.to == [address]]

    def test_page_has_a_live_countdown_and_minutes_without_js(self):
        response = self.lock()
        self.assertRegex(response.content.decode(), r'Try again in <span data-countdown="(899|900)">15 minutes</span>')
        self.assertContains(response, 'data-countdown-spoken>Too many attempts. Try again in 15 minutes.')

    def test_countdown_counts_from_the_fifth_failure(self):
        start = timezone.now()
        with mock.patch("django.utils.timezone.now", return_value=start):
            self.lock()
        for minutes, words, seconds in ((1, "14 minutes", 840), (14.5, "1 minute", 30)):
            with mock.patch("django.utils.timezone.now", return_value=start + timedelta(minutes=minutes)):
                response = self.attempt(password=PASSWORD)
            self.assertContains(response, 'data-countdown="%d">%s</span>' % (seconds, words))

    def test_tries_during_a_lock_do_not_extend_it(self):
        start = timezone.now()
        with mock.patch("django.utils.timezone.now", return_value=start):
            self.lock()
        with mock.patch("django.utils.timezone.now", return_value=start + timedelta(minutes=14)):
            self.attempt()
        with mock.patch("django.utils.timezone.now", return_value=start + timedelta(minutes=15, seconds=1)):
            self.assertRedirects(self.attempt(password=PASSWORD), reverse("dashboard"), fetch_redirect_response=False)

    def test_sixth_try_with_the_right_password_is_refused(self):
        self.lock()
        response = self.attempt(password=PASSWORD)
        self.assertContains(response, "Too many attempts")
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_owner_is_emailed_exactly_once_without_the_password(self):
        self.lock()
        for _ in range(3):
            self.attempt()
        owner = self.to("owner@example.com")
        self.assertEqual(len(owner), 1)
        message = owner[0]
        self.assertEqual(message.subject, "Security alert: sign-in blocked on your PhD Portal account")
        html_part = message.alternatives[0][0]
        for text in (message.body, html_part):
            self.assertIn("IST", text)
            self.assertIn(self.college.label, text)
            self.assertIn("Supervisor", text)
            self.assertIn("203.0.113.9", text)
            self.assertIn("Chrome on Windows", text)
            self.assertIn("If this was you, wait 15 minutes. If not, reset your password now", text)
            self.assertIn("http://testserver/", text)
            self.assertNotIn("ATTEMPTED", text)
            self.assertNotIn("PASSWORD-xyz", text)

    def test_time_is_in_india_time(self):
        moment = datetime(2026, 11, 4, 5, 0, tzinfo=dt_timezone.utc)
        with mock.patch("django.utils.timezone.now", return_value=moment):
            self.lock()
        self.assertIn("04 Nov 2026, 10:30 IST", self.to("owner@example.com")[0].body)

    def test_college_admins_are_emailed_once_with_one_line(self):
        second = make_user("admin2", "admin", self.college, email="admin2@example.com")
        make_user("admin3", "admin", self.other_college, email="elsewhere@example.com")
        make_user("gone", "admin", self.college, email="gone@example.com", is_active=False)
        self.lock()
        self.attempt()
        for address in ("admin@example.com", second.email):
            found = self.to(address)
            self.assertEqual(len(found), 1, address)
            self.assertEqual(found[0].body.strip().count("\n"), 0)
            self.assertIn("sup1", found[0].body)
            self.assertNotIn("ATTEMPTED", found[0].body)
        self.assertEqual(self.to("elsewhere@example.com"), [])
        self.assertEqual(self.to("gone@example.com"), [])

    def test_owner_admin_is_not_also_emailed_as_an_admin(self):
        other_admin = make_user("admin2", "admin", self.college, email="admin2@example.com")
        self.lock(username="admin1", url=reverse("login", args=[self.college.id, "admin"]))
        self.assertEqual([m.subject for m in self.to("admin@example.com")],
                         ["Security alert: sign-in blocked on your PhD Portal account"])
        self.assertEqual(len(self.to(other_admin.email)), 1)

    def test_unknown_usernames_get_the_same_delay_but_no_email(self):
        response = self.lock(username="nobody")
        self.assertContains(response, "Too many attempts. Try again in 15 minutes.")
        self.assertEqual(mail.outbox, [])
        entry = AuditLog.objects.get(action="login.locked")
        self.assertIn("unknown username", entry.details)
        self.assertNotIn("nobody", entry.details)  # typed text can be a mistyped password

    def test_account_with_no_email_still_alerts_its_admins(self):
        User.objects.filter(pk=self.supervisor.pk).update(email="")
        self.lock()
        self.assertEqual([m.to for m in mail.outbox], [["admin@example.com"]])

    def test_audit_entry_and_security_filter(self):
        self.lock()
        entry = AuditLog.objects.get(action="login.locked")
        self.assertEqual((entry.target_id, entry.college), (self.supervisor.id, self.college))
        self.assertIn("203.0.113.9", entry.details)
        self.assertIn("Chrome on Windows", entry.details)
        self.assertNotIn("ATTEMPTED", entry.details)
        log_event("message.send", "not security", college=self.college)
        self.client.force_login(self.admin)
        response = self.client.get(reverse("audit_log"), {"action": "security"})
        self.assertContains(response, "<td>login.locked</td>")
        self.assertNotContains(response, "not security")
        self.assertContains(response, '<option value="security" selected>Security</option>')
        self.assertContains(self.client.get(reverse("audit_log")), "not security")

    def test_lock_from_another_campus_alerts_the_accounts_own_college(self):
        self.lock(url=reverse("login", args=[self.other_college.id, "supervisor"]))
        entry = AuditLog.objects.get(action="login.locked")
        self.assertEqual(entry.college, self.college)
        self.assertIn(self.other_college.label, entry.details)
        self.assertEqual(len(self.to("admin@example.com")), 1)

    def test_same_account_by_username_or_email(self):
        for _ in range(3):
            self.attempt(username="sup1")
        for _ in range(2):
            response = self.attempt(username="OWNER@example.com")
        self.assertContains(response, "Too many attempts")
        self.assertContains(self.attempt(username="sup1", password=PASSWORD), "Too many attempts")

    def test_mail_failure_does_not_break_the_page(self):
        with mock.patch("django.core.mail.EmailMultiAlternatives.send", side_effect=OSError("smtp down")), \
                self.assertLogs("scholars.notify", "ERROR"):
            response = self.lock()
        self.assertContains(response, "Too many attempts")

    def test_successful_sign_in_clears_the_count(self):
        for _ in range(4):
            self.attempt()
        self.assertRedirects(self.attempt(password=PASSWORD), reverse("dashboard"), fetch_redirect_response=False)
        self.client.logout()
        for _ in range(4):
            self.assertContains(self.attempt(), "Incorrect username or password")
        self.assertEqual(mail.outbox, [])


class DescribeDeviceTests(SimpleTestCase):
    def test_simple_words(self):
        for user_agent, words in (
            ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36", "Chrome on Windows"),
            ("Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/130.0 Safari/537.36 Edg/130.0", "Edge on Windows"),
            ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/17.0 Safari/605.1.15", "Safari on Mac"),
            ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Version/17.0 Mobile Safari/604.1", "Safari on iPhone"),
            ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) CriOS/130.0 Mobile Safari/604.1", "Chrome on iPhone"),
            ("Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/130.0 Mobile Safari/537.36", "Chrome on Android"),
            ("Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0", "Firefox on Linux"),
            ("Mozilla/5.0 (X11; CrOS x86_64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36", "Chrome on ChromeOS"),
            ("Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 SamsungBrowser/24.0 Chrome/117.0 Mobile Safari/537.36", "Samsung Internet on Android"),
            ("curl/8.0", "Unknown browser on an unknown device"),
            ("", "Unknown browser on an unknown device"),
            (None, "Unknown browser on an unknown device"),
        ):
            self.assertEqual(describe_device(user_agent), words)


class TwoStepTests(BaseTestCase):
    def setUp(self):
        User.objects.filter(pk=self.admin.pk).update(email="admin@example.com")
        self.admin.refresh_from_db()
        self.url = reverse("login", args=[self.college.id, "admin"])
        self.step = reverse("two_step")

    def sign_in(self, **extra):
        return self.client.post(self.url, dict({"username": "admin1", "password": PASSWORD}, **extra))

    def code(self):
        return re.search(r"\b(\d{6})\b", mail.outbox[-1].body).group(1)

    def enter(self, code, **extra):
        return self.client.post(self.step, dict({"code": code}, **extra))

    def wrong(self):
        right = self.code()
        return "000000" if right != "000000" else "000001"

    def assert_signed_in(self, expected=True):
        self.assertEqual("_auth_user_id" in self.client.session, expected)

    def test_right_password_only_leads_to_the_code_page(self):
        self.assertRedirects(self.sign_in(), self.step)
        self.assert_signed_in(False)
        self.assertEqual(self.client.get(reverse("dashboard")).status_code, 302)
        message = mail.outbox[-1]
        self.assertEqual(message.to, ["admin@example.com"])
        self.assertRegex(message.body, r"\b\d{6}\b")
        self.assertIn(self.code(), message.alternatives[0][0])
        response = self.client.get(self.step)
        self.assertContains(response, "a***@example.com")
        self.assertContains(response, 'autocomplete="one-time-code"')

    def test_code_is_stored_only_as_a_hash(self):
        self.sign_in()
        row = TwoStepCode.objects.get(user=self.admin)
        self.assertNotIn(self.code(), row.code_hash)
        self.assertEqual(len(row.code_hash), 64)

    def test_right_code_signs_in_once(self):
        self.sign_in()
        code = self.code()
        self.assertRedirects(self.enter(code), reverse("dashboard"), fetch_redirect_response=False)
        self.assert_signed_in()
        self.assertFalse(TwoStepCode.objects.exists())
        self.client.logout()
        self.assertRedirects(self.enter(code), reverse("choose_college"))

    def test_wrong_code_is_rejected(self):
        self.sign_in()
        response = self.enter(self.wrong())
        self.assertContains(response, "That code isn&#x27;t right.")
        self.assert_signed_in(False)
        self.assertEqual(TwoStepCode.objects.get().attempts, 1)
        self.assertEqual(LoginAttempt.objects.filter(username="admin1", success=False).count(), 1)

    def test_code_expires_after_5_minutes(self):
        self.sign_in()
        code = self.code()
        with mock.patch("django.utils.timezone.now", return_value=timezone.now() + timedelta(minutes=5, seconds=1)):
            response = self.enter(code)
        self.assertContains(response, "That code has expired.")
        self.assert_signed_in(False)
        self.assertEqual(LoginAttempt.objects.filter(success=False).count(), 0)

    def test_password_step_expires(self):
        self.sign_in()
        code = self.code()
        with mock.patch("django.utils.timezone.now", return_value=timezone.now() + timedelta(minutes=16)):
            self.assertRedirects(self.enter(code), reverse("choose_college"), fetch_redirect_response=False)
        self.assert_signed_in(False)

    def test_page_needs_the_password_step(self):
        self.assertRedirects(self.client.get(self.step), reverse("choose_college"))

    def test_changed_password_ends_the_step(self):
        self.sign_in()
        code = self.code()
        self.admin.set_password(STRONG)
        self.admin.save()
        self.assertRedirects(self.enter(code), reverse("choose_college"))
        self.assert_signed_in(False)

    def test_five_wrong_codes_lock_and_alert_once(self):
        other = make_user("admin2", "admin", self.college, email="admin2@example.com")
        self.sign_in()
        wrong = self.wrong()
        mail.outbox = []
        for _ in range(4):
            self.assertContains(self.enter(wrong), "That code isn&#x27;t right.")
        response = self.enter(wrong)
        self.assertContains(response, "Too many attempts. Try again in 15 minutes.")
        self.assert_signed_in(False)
        self.assertEqual(sorted(m.to[0] for m in mail.outbox), ["admin2@example.com", "admin@example.com"])
        self.assertEqual(AuditLog.objects.filter(action="login.locked").count(), 1)
        self.assertEqual(other.email, "admin2@example.com")
        # The step has ended, and the password alone can't get back in
        self.assertRedirects(self.client.get(self.step), reverse("choose_college"), fetch_redirect_response=False)
        self.assertContains(self.sign_in(), "Too many attempts")

    def test_earlier_password_failures_and_wrong_codes_add_up(self):
        for _ in range(4):
            self.client.post(self.url, {"username": "admin1", "password": "bad"})
        self.sign_in()
        self.assertContains(self.enter(self.wrong()), "Too many attempts")

    def test_right_code_while_locked_is_refused(self):
        self.sign_in()
        code = self.code()
        for _ in range(5):
            LoginAttempt.objects.create(username="admin1", success=False)
        self.assertContains(self.enter(code), "Too many attempts")
        self.assert_signed_in(False)

    def test_five_tries_spend_a_code_even_if_failures_have_aged_out(self):
        self.sign_in()
        TwoStepCode.objects.update(attempts=5)
        response = self.enter(self.code())
        self.assertContains(response, "Too many wrong codes.")
        self.assert_signed_in(False)

    def test_resend_waits_60_seconds(self):
        self.sign_in()
        first = self.code()
        count = len(mail.outbox)
        self.assertContains(self.client.post(self.step, {"resend": "1"}), "Please wait")
        self.assertEqual(len(mail.outbox), count)
        with mock.patch("django.utils.timezone.now", return_value=timezone.now() + timedelta(seconds=61)):
            self.assertContains(self.client.post(self.step, {"resend": "1"}), "new code")
        self.assertEqual(len(mail.outbox), count + 1)
        self.assertEqual(TwoStepCode.objects.get().attempts, 0)
        if self.code() != first:
            self.assertContains(self.enter(first), "isn&#x27;t right")

    def test_signing_in_again_does_not_send_a_flood_of_codes(self):
        self.sign_in()
        self.sign_in()
        self.sign_in()
        self.assertEqual(len(mail.outbox), 1)

    def test_keep_signed_in_survives_the_step(self):
        self.sign_in(keep_signed_in="on")
        self.enter(self.code())
        self.assertFalse(self.client.session.get_expire_at_browser_close())
        self.assertAlmostEqual(self.client.session.get_expiry_age(), 14 * 24 * 3600, delta=5)

    def test_step_session_is_removed(self):
        self.sign_in()
        self.enter(self.code())
        self.assertNotIn("two_step_pending", self.client.session)

    def test_trusted_device_cookie_skips_the_step(self):
        self.sign_in()
        response = self.enter(self.code(), trust_device="on")
        cookie = response.cookies["trusted_device"]
        self.assertTrue(cookie["httponly"])
        self.assertEqual(cookie["samesite"], "Lax")
        self.assertEqual(cookie["max-age"], 30 * 24 * 3600)
        self.client.logout()  # the test client forgets all cookies here; a browser keeps this one
        self.client.cookies["trusted_device"] = cookie.value
        count = len(mail.outbox)
        self.assertRedirects(self.sign_in(), reverse("dashboard"), fetch_redirect_response=False)
        self.assert_signed_in()
        self.assertEqual(len(mail.outbox), count)

    def test_no_cookie_without_the_tick(self):
        self.sign_in()
        self.assertNotIn("trusted_device", self.enter(self.code()).cookies)

    def test_tampered_cookie_does_not_skip_the_step(self):
        self.client.cookies["trusted_device"] = trusted_device_cookie(self.admin)[:-1] + "x"
        self.assertRedirects(self.sign_in(), self.step)
        self.client.cookies["trusted_device"] = "not-signed"
        self.assertRedirects(self.sign_in(), self.step)

    def test_cookie_of_another_user_does_not_skip_the_step(self):
        other = make_user("admin2", "admin", self.college, email="admin2@example.com")
        self.client.cookies["trusted_device"] = trusted_device_cookie(other)
        self.assertRedirects(self.sign_in(), self.step)

    def test_cookie_expires_after_30_days(self):
        self.client.cookies["trusted_device"] = trusted_device_cookie(self.admin)
        with mock.patch("time.time", return_value=time.time() + 31 * 24 * 3600):
            self.assertRedirects(self.sign_in(), self.step, fetch_redirect_response=False)

    def test_password_change_ends_trust(self):
        cookie = trusted_device_cookie(self.admin)
        self.admin.set_password(STRONG)
        self.admin.save()
        self.client.cookies["trusted_device"] = cookie
        response = self.client.post(self.url, {"username": "admin1", "password": STRONG})
        self.assertRedirects(response, self.step)

    def test_other_roles_have_no_step(self):
        response = self.client.post(reverse("login", args=[self.college.id, "supervisor"]),
                                    {"username": "sup1", "password": PASSWORD})
        self.assertRedirects(response, reverse("dashboard"), fetch_redirect_response=False)

    @override_settings(ADMIN_TWO_STEP=False)
    def test_setting_turns_it_off(self):
        self.assertRedirects(self.sign_in(), reverse("dashboard"), fetch_redirect_response=False)
        self.assertEqual(mail.outbox, [])

    def test_admin_without_an_email_is_told_and_not_signed_in(self):
        User.objects.filter(pk=self.admin.pk).update(email="")
        response = self.sign_in()
        self.assertContains(response, "no email address")
        self.assert_signed_in(False)
        self.assertEqual(self.client.get(self.step).status_code, 302)
        self.assertTrue(AuditLog.objects.filter(action="login.two_step_no_email").exists())

    def test_wrong_password_never_reveals_the_missing_email(self):
        User.objects.filter(pk=self.admin.pk).update(email="")
        response = self.client.post(self.url, {"username": "admin1", "password": "bad"})
        self.assertNotContains(response, "no email address")

    def test_cookie_page_lists_the_cookie(self):
        self.assertContains(self.client.get(reverse("cookie_policy")), "<code>trusted_device</code>")


class AfterLoginTests(BaseTestCase):
    CHROME_WINDOWS = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36"
    FIREFOX_LINUX = "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0"
    SAFARI_IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Version/17.0 Mobile Safari/604.1"

    def setUp(self):
        User.objects.filter(pk=self.supervisor.pk).update(email="sup@example.com")
        self.url = reverse("login", args=[self.college.id, "supervisor"])

    def sign_in(self, user_agent=None, ip="203.0.113.5"):
        self.client.logout()
        return self.client.post(self.url, {"username": "sup1", "password": PASSWORD}, REMOTE_ADDR=ip,
                                headers={"user-agent": user_agent or self.CHROME_WINDOWS})

    def new_device_emails(self):
        return [m for m in mail.outbox if m.subject == "New sign-in to your account"]

    def test_ip_and_device_are_stored(self):
        self.sign_in()
        self.supervisor.profile.refresh_from_db()
        profile = self.supervisor.profile
        self.assertEqual((profile.last_login_ip, profile.last_login_device), ("203.0.113.5", "Chrome on Windows"))

    def test_dashboard_shows_the_previous_sign_in_not_this_one(self):
        self.sign_in(self.FIREFOX_LINUX)
        self.assertNotContains(self.client.get(reverse("dashboard")), "Last signed in")  # the very first sign-in
        User.objects.filter(pk=self.supervisor.pk).update(last_login=timezone.make_aware(datetime(2026, 1, 2, 9, 30)))
        self.sign_in()
        response = self.client.get(reverse("dashboard"))
        self.assertContains(response, "Last signed in: 02 Jan 2026, 09:30 from Firefox on Linux")
        self.assertNotContains(response, "from Chrome on Windows")

    def test_every_dashboard_shows_it(self):
        moment = timezone.now()
        for user in (self.admin, self.supervisor, self.student):
            Profile.objects.filter(user=user).update(previous_login_at=moment, previous_login_device="Edge on Mac")
            self.client.force_login(user)
            self.assertContains(self.client.get(reverse("dashboard")), "from Edge on Mac")

    def test_candidate_home_shows_it(self):
        candidate = make_user("cand@example.com", "student", self.college)
        make_application(candidate, self.college)
        Profile.objects.filter(user=candidate).update(previous_login_at=timezone.now(), previous_login_device="Edge on Mac")
        self.client.force_login(candidate)
        self.assertContains(self.client.get(reverse("dashboard")), "from Edge on Mac")

    def test_first_ever_sign_in_sends_no_email(self):
        self.sign_in()
        self.assertEqual(self.new_device_emails(), [])

    def test_known_device_sends_no_email(self):
        self.sign_in()
        self.sign_in()
        self.assertEqual(self.new_device_emails(), [])

    def test_new_device_emails_the_owner_once(self):
        self.sign_in()
        self.sign_in(self.FIREFOX_LINUX, ip="198.51.100.3")
        found = self.new_device_emails()
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].to, ["sup@example.com"])
        for text in (found[0].body, found[0].alternatives[0][0]):
            self.assertIn("Firefox on Linux", text)
            self.assertIn("198.51.100.3", text)
            self.assertIn("IST", text)
            self.assertIn("/password/forgot/", text)
            self.assertNotIn(PASSWORD, text)
        self.sign_in(self.FIREFOX_LINUX)
        self.assertEqual(len(self.new_device_emails()), 1)

    def test_only_the_last_5_sign_ins_count(self):
        self.sign_in(self.CHROME_WINDOWS)
        for _ in range(5):
            self.sign_in(self.FIREFOX_LINUX)
        mail.outbox = []
        self.sign_in(self.CHROME_WINDOWS)
        self.assertEqual(len(self.new_device_emails()), 1)

    def test_failed_sign_ins_do_not_count_as_history(self):
        self.client.post(self.url, {"username": "sup1", "password": "bad"}, headers={"user-agent": self.FIREFOX_LINUX})
        self.sign_in(self.FIREFOX_LINUX)
        self.assertEqual(self.new_device_emails(), [])
        self.sign_in(self.SAFARI_IPHONE)
        self.assertEqual(len(self.new_device_emails()), 1)

    def test_sign_ins_from_before_this_feature_do_not_count_as_a_device(self):
        LoginAttempt.objects.create(username="sup1", success=True)
        self.sign_in()
        self.assertEqual(self.new_device_emails(), [])

    def test_trusted_device_sends_no_new_device_email(self):
        User.objects.filter(pk=self.admin.pk).update(email="admin@example.com")
        self.admin.refresh_from_db()
        url = reverse("login", args=[self.college.id, "admin"])
        LoginAttempt.objects.create(username="admin1", success=True, device="Edge on Mac")
        self.client.cookies["trusted_device"] = trusted_device_cookie(self.admin)
        self.client.post(url, {"username": "admin1", "password": PASSWORD}, headers={"user-agent": self.FIREFOX_LINUX})
        self.assertEqual(self.new_device_emails(), [])
        self.assertIn("_auth_user_id", self.client.session)

    def test_admin_new_device_email_comes_after_the_code(self):
        User.objects.filter(pk=self.admin.pk).update(email="admin@example.com")
        LoginAttempt.objects.create(username="admin1", success=True, device="Edge on Mac")
        url = reverse("login", args=[self.college.id, "admin"])
        self.client.post(url, {"username": "admin1", "password": PASSWORD}, headers={"user-agent": self.FIREFOX_LINUX})
        self.assertEqual(self.new_device_emails(), [])
        code = re.search(r"\b(\d{6})\b", mail.outbox[-1].body).group(1)
        self.client.post(reverse("two_step"), {"code": code}, headers={"user-agent": self.FIREFOX_LINUX})
        self.assertEqual(len(self.new_device_emails()), 1)
        self.assertEqual(User.objects.get(pk=self.admin.pk).profile.last_login_device, "Firefox on Linux")

    def test_account_with_no_email_signs_in_without_trouble(self):
        User.objects.filter(pk=self.supervisor.pk).update(email="")
        self.sign_in()
        self.assertRedirects(self.sign_in(self.FIREFOX_LINUX), reverse("dashboard"), fetch_redirect_response=False)
        self.assertEqual(mail.outbox, [])


class AuthJourneyTests(BaseTestCase):
    """Whole journeys across the sections, as one person would meet them."""
    SECRET = "Typed-Secret-Attempt-77"

    def setUp(self):
        User.objects.filter(pk=self.supervisor.pk).update(email="sup@example.com")
        User.objects.filter(pk=self.admin.pk).update(email="admin@example.com")
        self.sup_login = reverse("login", args=[self.college.id, "supervisor"])
        self.admin_login = reverse("login", args=[self.college.id, "admin"])

    def link_in(self, message):
        return "/" + message.body.split("http://testserver/")[1].split()[0]

    def test_locked_owner_follows_the_alert_resets_and_is_back_in(self):
        for _ in range(5):
            self.client.post(self.sup_login, {"username": "sup1", "password": self.SECRET})
        alert = next(m for m in mail.outbox if m.to == ["sup@example.com"])
        self.assertContains(self.client.post(self.sup_login, {"username": "sup1", "password": PASSWORD}), "Too many attempts")
        forgot = self.link_in(alert)
        self.assertEqual(forgot, reverse("password_forgot"))
        self.client.post(forgot, {"username": "sup1", "channel": "email"})
        response = self.client.post(self.link_in(mail.outbox[-1]), {"new_password1": STRONG, "new_password2": STRONG})
        self.assertContains(response, "Password changed")
        response = self.client.post(self.sup_login, {"username": "sup1", "password": STRONG})
        self.assertRedirects(response, reverse("dashboard"))
        actions = list(AuditLog.objects.order_by("id").values_list("action", flat=True))
        self.assertEqual(actions, ["login.locked", "password.reset_request", "password.reset"])

    def test_admin_journey_password_code_trust_reset_ends_trust(self):
        self.client.post(self.admin_login, {"username": "admin1", "password": PASSWORD})
        code = re.search(r"\b(\d{6})\b", mail.outbox[-1].body).group(1)
        cookie = self.client.post(reverse("two_step"), {"code": code, "trust_device": "on"}).cookies["trusted_device"].value
        self.client.logout()
        self.client.cookies["trusted_device"] = cookie
        self.assertRedirects(self.client.post(self.admin_login, {"username": "admin1", "password": PASSWORD}),
                             reverse("dashboard"))
        self.client.logout()
        self.client.post(reverse("password_forgot"), {"username": "admin1", "channel": "email"})
        self.client.post(self.link_in(mail.outbox[-1]), {"new_password1": STRONG, "new_password2": STRONG})
        self.client.cookies["trusted_device"] = cookie
        self.assertRedirects(self.client.post(self.admin_login, {"username": "admin1", "password": STRONG}),
                             reverse("two_step"))

    def test_candidate_registers_activates_forgets_and_resets(self):
        self.client.post(reverse("register", args=[self.college.id]), {
            "registration_type": "fresh", "full_name": "Asha Patil", "aadhaar": "234123412346", "mobile": "9000000003",
            "email": "asha@example.com", "programme_type": "full", "programme_applied": "phd",
            "password": STRONG, "confirm_password": STRONG,
        })
        candidate = User.objects.get(username="asha@example.com")
        # Not activated yet: no reset link, and the right password says why
        self.client.post(reverse("password_forgot"), {"username": "asha@example.com", "channel": "email"})
        self.assertFalse(ResetRequest.objects.filter(user=candidate).exists())
        response = self.client.post(reverse("login", args=[self.college.id, "student"]),
                                    {"username": "asha@example.com", "password": STRONG})
        self.assertContains(response, "not activated yet")
        User.objects.filter(pk=candidate.pk).update(is_active=True)
        with mock.patch("scholars.notify.sms.send_sms", return_value=True) as send:
            self.client.post(reverse("password_forgot"), {"username": "asha@example.com", "channel": "sms"})
        self.assertEqual(send.call_args.args[0], "9000000003")
        short = re.search(r"/r/[\w-]+/", send.call_args.args[1]).group(0)
        page = self.client.get(short, follow=True)
        new = "N3w-Candidate-Pass!"
        self.assertContains(self.client.post(page.redirect_chain[-1][0], {"new_password1": new, "new_password2": new}),
                            reverse("login", args=[self.college.id, "student"]))
        response = self.client.post(reverse("login", args=[self.college.id, "student"]),
                                    {"username": "ASHA@example.com", "password": new})
        self.assertRedirects(response, reverse("dashboard"), fetch_redirect_response=False)

    def test_no_password_or_code_reaches_any_mail_log_or_record(self):
        with self.assertLogs("scholars", "ERROR") as logs:
            logging.getLogger("scholars").error("marker")
            for _ in range(5):
                self.client.post(self.sup_login, {"username": "sup1", "password": self.SECRET})
                self.client.post(self.sup_login, {"username": "nobody", "password": self.SECRET})
            self.client.post(self.admin_login, {"username": "admin1", "password": PASSWORD})
            code = re.search(r"\b(\d{6})\b", mail.outbox[-1].body).group(1)
            self.client.post(reverse("two_step"), {"code": code})
            self.client.logout()
            self.client.post(reverse("password_forgot"), {"username": "sup1", "channel": "email"})
            link = self.link_in(mail.outbox[-1])
            token = link.rstrip("/").split("/")[-1]
            self.client.post(link, {"new_password1": STRONG, "new_password2": STRONG})
        rows = [AuditLog.objects.values_list("details", flat=True), LoginAttempt.objects.values_list("username", "device"),
                ResetRequest.objects.values_list("token_hash", "short_code_hash", "short_token")]
        stored = " ".join(str(list(query)) for query in rows)
        for secret in (self.SECRET, PASSWORD, STRONG, code, token):
            self.assertNotIn(secret, stored)
            self.assertNotIn(secret, " ".join(logs.output))
        for message in mail.outbox:
            everything = message.body + message.alternatives[0][0]
            for secret in (self.SECRET, PASSWORD, STRONG):
                self.assertNotIn(secret, everything, message.subject)

    def test_pages_hold_no_inline_code(self):
        self.client.post(reverse("password_forgot"), {"username": "sup1", "channel": "email"})
        link = self.link_in(mail.outbox[-1])
        self.client.post(self.admin_login, {"username": "admin1", "password": PASSWORD})
        for url in (self.sup_login, reverse("password_forgot"), link, reverse("two_step")):
            text = self.client.get(url).content.decode()
            self.assertNotIn("<script>", text, url)
            self.assertNotIn("<style", text, url)
            self.assertNotIn(' style="', text, url)
            self.assertIsNone(re.search(r"""\son[a-z]+=["']""", text), url)

    def test_every_field_on_the_new_pages_has_a_label(self):
        self.client.post(reverse("password_forgot"), {"username": "sup1", "channel": "email"})
        link = self.link_in(mail.outbox[-1])
        self.client.post(self.admin_login, {"username": "admin1", "password": PASSWORD})
        for url in (self.sup_login, reverse("password_forgot"), link, reverse("two_step")):
            parser = _FieldCollector()
            parser.feed(self.client.get(url).content.decode())
            self.assertTrue(parser.fields, url)
            for name, field_id, wrapped in parser.fields:
                self.assertTrue(wrapped or field_id in parser.label_for, "%s: %s" % (url, name))

    def test_accent_colours_meet_wcag_aa_with_white_text(self):
        def luminance(colour):
            channels = [int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
            r, g, b = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
            return 0.2126 * r + 0.7152 * g + 0.0722 * b

        def contrast(a, b):
            high, low = sorted((luminance(a), luminance(b)), reverse=True)
            return (high + 0.05) / (low + 0.05)

        for accent in ("#1e7f4f", "#25935c", "#2563c9", "#2f71df", "#b3121f", "#c9162a"):
            self.assertGreaterEqual(contrast("#ffffff", accent), 3.0 if accent in ("#25935c", "#2f71df") else 4.5, accent)
        self.assertGreaterEqual(contrast("#ffdfe2", "#2a1114"), 4.5)
        self.assertGreaterEqual(contrast("#ffcf7a", "#0b0b0d"), 4.5)


class BackgroundDeliveryTests(SimpleTestCase):
    @override_settings(DELIVERY_IN_BACKGROUND=True)
    def test_runs_on_its_own_thread_so_the_page_never_waits(self):
        done, main = threading.Event(), threading.current_thread()
        seen = []

        def send():
            seen.append(threading.current_thread())
            done.set()
        deliver(send)
        self.assertTrue(done.wait(5))
        self.assertIsNot(seen[0], main)

    @override_settings(DELIVERY_IN_BACKGROUND=True)
    def test_a_failure_on_the_thread_is_logged_without_details(self):
        done = threading.Event()

        def send():
            done.set()
            raise OSError("smtp password=hunter2")
        with self.assertLogs("scholars.notify", "ERROR") as logs:
            deliver(send)
            self.assertTrue(done.wait(5))
            for thread in threading.enumerate():
                if thread is not threading.current_thread() and not thread.daemon:
                    thread.join(5)
        self.assertNotIn("hunter2", " ".join(logs.output))

    def test_no_email_address_sends_nothing(self):
        send_email("", "Subject", "test_message", {"when": "now"})
        self.assertEqual(mail.outbox, [])

