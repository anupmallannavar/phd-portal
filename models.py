# Engine E2 – Database Management Systems (Appu): ER/3NF schema, constraints, indexes, append-only history.
import uuid
from urllib.parse import urlencode, urlsplit

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import RegexValidator
from django.db import models
from django.utils import timezone

User = settings.AUTH_USER_MODEL


class College(models.Model):
    name = models.CharField(max_length=100, unique=True)
    photo = models.CharField(max_length=200, blank=True)  # static path, e.g. "scholars/img/campus/bvb-web.jpg"
    short_label = models.CharField(max_length=60, blank=True)  # shown on the campus picker; falls back to name

    @property
    def label(self):
        return self.short_label or self.name

    def __str__(self):
        return self.name


def _require_list_of_objects(value, keys):
    if not isinstance(value, list) or not all(isinstance(item, dict) and all(item.get(k) for k in keys) for item in value):
        raise ValidationError("Enter a list of objects, each with: %s." % ", ".join(keys))


def validate_facts(value):
    _require_list_of_objects(value, ("value", "label"))


def validate_chapters(value):
    _require_list_of_objects(value, ("title", "text"))


def validate_centres(value):
    _require_list_of_objects(value, ("code", "name"))


def validate_text_list(value):
    if not isinstance(value, list) or not all(isinstance(item, str) and item.strip() for item in value):
        raise ValidationError("Enter a list of text values.")


def _source_url(item):
    return item if isinstance(item, str) else item.get("url", "") if isinstance(item, dict) else ""


def validate_sources(value):
    """Each source is a link, or {"url": link, "label": text}. Only web links can reach the page."""
    if not isinstance(value, list) or not all(urlsplit(_source_url(i)).scheme in ("http", "https") for i in value):
        raise ValidationError('Enter a list of http(s) links, or objects with "url" and "label".')


class CampusProfile(models.Model):
    """Everything the campus page says. Loaded by load_campus_content and editable in the admin site."""
    college = models.OneToOneField(College, on_delete=models.CASCADE, related_name="campus_profile")
    official_name = models.CharField(max_length=200, blank=True)
    short_name = models.CharField(max_length=60, blank=True)
    tagline = models.CharField(max_length=300, blank=True)
    intro = models.TextField(blank=True)
    facts = models.JSONField(default=list, blank=True, validators=[validate_facts])
    chapters = models.JSONField(default=list, blank=True, validators=[validate_chapters])
    phd_disciplines = models.JSONField(default=list, blank=True, validators=[validate_text_list])
    research_centres = models.JSONField(default=list, blank=True, validators=[validate_centres])
    recognitions = models.JSONField(default=list, blank=True, validators=[validate_text_list])
    address = models.TextField(blank=True)
    phone = models.CharField(max_length=100, blank=True)
    email = models.EmailField(blank=True)
    map_query = models.CharField(max_length=300, blank=True)
    sources = models.JSONField(default=list, blank=True, validators=[validate_sources])

    class Meta:
        # Not the default table name: the Phase 8 branch created scholars_campusprofile with other columns,
        # and a shared development database may still have it.
        db_table = "scholars_campus_page_profile"

    @property
    def maps_url(self):
        query = urlencode({"api": 1, "query": self.map_query})
        return "https://www.google.com/maps/search/?%s" % query if self.map_query else ""

    @property
    def source_links(self):
        links = []
        for item in self.sources:
            url = _source_url(item)
            label = item.get("label") if isinstance(item, dict) else ""
            links.append({"url": url, "label": label or urlsplit(url).netloc.removeprefix("www.")})
        return links

    def __str__(self):
        return "Campus page: %s" % self.college


def campus_photo_path(instance, filename):
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else "jpg"
    return "campus/%s/%s.%s" % (instance.college_id, uuid.uuid4().hex, ext)


def validate_campus_image(value):
    """Checks new uploads only (a stored file is already committed). No Pillow here: extension, size and header."""
    if getattr(value, "_committed", False):
        return
    if value.name.rsplit(".", 1)[-1].lower() not in ("jpg", "jpeg", "png"):
        raise ValidationError("A campus photo must be a JPG or PNG file.")
    if value.size > 5 * 1024 * 1024:
        raise ValidationError("A campus photo must be under 5 MB.")
    value.seek(0)
    header = value.read(8)
    value.seek(0)
    if not header.startswith((b"\xff\xd8", b"\x89PNG\r\n\x1a\n")):
        raise ValidationError("This file is not a real JPG or PNG image.")


class CampusPhoto(models.Model):
    college = models.ForeignKey(College, on_delete=models.CASCADE, related_name="photos")
    image = models.FileField(upload_to=campus_photo_path, validators=[validate_campus_image],
                             help_text="JPG or PNG, under 5 MB. Use a web-sized copy.")
    caption = models.CharField(max_length=200, blank=True)
    order = models.PositiveSmallIntegerField(default=0)

    class Meta:
        db_table = "scholars_campus_page_photo"  # see CampusProfile.Meta
        ordering = ["order", "id"]

    def __str__(self):
        return "%s photo %s" % (self.college, self.order)


class UniversityInfo(models.Model):
    """One row: the details shared by every campus page."""
    accreditation = models.CharField(max_length=300, blank=True)
    phd_entrance_test = models.TextField(blank=True)
    phd_modes = models.TextField(blank=True)
    phd_fellowship = models.TextField(blank=True)
    phd_eligibility = models.TextField(blank=True)
    help_desk = models.CharField(max_length=200, blank=True)
    email = models.EmailField(blank=True)

    class Meta:
        verbose_name_plural = "university info"

    def save(self, *args, **kwargs):
        self.pk = 1
        super().save(*args, **kwargs)

    def __str__(self):
        return "University info"


mobile_validator = RegexValidator(r"^\d{10}$", "Enter a 10-digit mobile number.")


class Profile(models.Model):
    ROLES = [
        ("admin", "Admin"),
        ("supervisor", "Supervisor"),
        ("student", "Student"),
    ]
    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name="profile")
    role = models.CharField(max_length=20, choices=ROLES)
    college = models.ForeignKey(College, on_delete=models.PROTECT)
    must_change_password = models.BooleanField(default=False)  # set for accounts with a temporary password
    mobile = models.CharField(max_length=10, blank=True, validators=[mobile_validator])
    reset_limit_cleared_at = models.DateTimeField(null=True, blank=True)  # resets before this no longer count
    last_login_ip = models.GenericIPAddressField(null=True, blank=True)
    last_login_device = models.CharField(max_length=60, blank=True)
    previous_login_at = models.DateTimeField(null=True, blank=True)  # what "Last signed in" shows on the dashboard
    previous_login_device = models.CharField(max_length=60, blank=True)

    def __str__(self):
        return f"{self.user.username} ({self.role}, {self.college})"


class Scholar(models.Model):
    STAGES = [
        ("coursework", "Coursework"),
        ("comprehensive", "Comprehensive Exam"),
        ("research", "Research Work"),
        ("writing", "Thesis Writing"),
        ("submitted", "Submitted"),
    ]
    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name="scholar")
    supervisor = models.ForeignKey(
        User, on_delete=models.SET_NULL, null=True, blank=True, related_name="scholars"
    )
    registration_number = models.CharField(max_length=30, unique=True)
    current_semester = models.PositiveSmallIntegerField(default=1)
    research_topic = models.CharField(max_length=255, blank=True)
    stage = models.CharField(max_length=20, choices=STAGES, default="coursework", db_index=True)
    joined_on = models.DateField(null=True, blank=True)
    application = models.OneToOneField(
        "Application", on_delete=models.SET_NULL, null=True, blank=True, related_name="scholar"
    )

    def __str__(self):
        return f"{self.user.get_full_name() or self.user.username} ({self.registration_number})"


class ProgressUpdate(models.Model):
    scholar = models.ForeignKey(Scholar, on_delete=models.CASCADE, related_name="updates")
    stage = models.CharField(max_length=20, choices=Scholar.STAGES)
    remark = models.TextField(blank=True)
    updated_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]


class Deadline(models.Model):
    scholar = models.ForeignKey(Scholar, on_delete=models.CASCADE, related_name="deadlines")
    title = models.CharField(max_length=200)
    due_date = models.DateField()
    is_done = models.BooleanField(default=False)
    created_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name="+")
    done_at = models.DateTimeField(null=True, blank=True)
    done_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name="+")
    last_reminded_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["due_date"]
        indexes = [models.Index(fields=["is_done", "due_date"], name="deadline_pending_due_idx")]

    def __str__(self):
        return f"{self.title} - {self.due_date}"


class LoginAttempt(models.Model):
    """One portal login attempt; used for the 5-failures-in-15-minutes lockout."""
    username = models.CharField(max_length=150)  # lower-cased as typed, may not exist
    ip = models.GenericIPAddressField(null=True, blank=True)
    success = models.BooleanField(default=False)
    device = models.CharField(max_length=60, blank=True)  # in simple words, kept for successful sign-ins
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [models.Index(fields=["username", "created_at"], name="loginattempt_user_time_idx")]


class TwoStepCode(models.Model):
    """The current sign-in code of one admin. Only an HMAC of the code is stored."""
    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name="two_step_code")
    code_hash = models.CharField(max_length=64)
    sent_at = models.DateTimeField()
    attempts = models.PositiveSmallIntegerField(default=0)


class ResetRequest(models.Model):
    """One "forgot password" request. user is empty when nothing matched, so the per-address limit still counts it."""
    CHANNELS = [("email", "Email"), ("sms", "SMS")]
    user = models.ForeignKey(User, on_delete=models.CASCADE, null=True, blank=True, related_name="reset_requests")
    channel = models.CharField(max_length=5, choices=CHANNELS, default="email")
    created_at = models.DateTimeField(auto_now_add=True)
    used_at = models.DateTimeField(null=True, blank=True)
    ip = models.GenericIPAddressField(null=True, blank=True)
    token_hash = models.CharField(max_length=64, blank=True)  # SHA-256: the database alone can't rebuild a link
    short_code_hash = models.CharField(max_length=64, blank=True)
    short_token = models.CharField(max_length=100, blank=True)  # what /r/<code>/ opens; blanked once used

    class Meta:
        indexes = [
            models.Index(fields=["user", "created_at"], name="resetrequest_user_time_idx"),
            models.Index(fields=["ip", "created_at"], name="resetrequest_ip_time_idx"),
            models.Index(fields=["token_hash"], name="resetrequest_token_idx"),
            models.Index(fields=["short_code_hash"], name="resetrequest_short_idx"),
        ]


class AuditLog(models.Model):
    """Who changed what and when (NFR-7). college scopes the log to one admin's view."""
    user = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, related_name="+")
    college = models.ForeignKey(College, on_delete=models.SET_NULL, null=True, blank=True)
    action = models.CharField(max_length=40)
    target_type = models.CharField(max_length=40)
    target_id = models.PositiveIntegerField(null=True)
    details = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-id"]

    def __str__(self):
        return f"{self.action} {self.target_type}#{self.target_id}"


class Broadcast(models.Model):
    """One admin message sent to a group; each recipient gets a Message row."""
    sender = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, related_name="+")
    college = models.ForeignKey(College, on_delete=models.CASCADE)
    group_label = models.CharField(max_length=120)
    body = models.TextField()
    recipient_count = models.PositiveIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]


class Message(models.Model):
    sender = models.ForeignKey(User, on_delete=models.CASCADE, related_name="sent_messages")
    recipient = models.ForeignKey(User, on_delete=models.CASCADE, related_name="received_messages")
    body = models.TextField()
    is_broadcast = models.BooleanField(default=False)
    broadcast = models.ForeignKey(Broadcast, on_delete=models.SET_NULL, null=True, blank=True,
                                  related_name="messages")
    is_read = models.BooleanField(default=False)
    read_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["created_at"]
        indexes = [
            models.Index(fields=["recipient", "is_read"], name="message_unread_idx"),
            models.Index(fields=["sender", "recipient", "created_at"], name="message_thread_idx"),
        ]

class Application(models.Model):
    REG_TYPES = [
        ("fresh", "Fresh Registration"),
        ("exempt", "Registration (Candidate Exempt from Entrance Test)"),
    ]
    PROGRAMME_TYPES = [("full", "Full Time"), ("part", "Part Time")]
    PROGRAMMES = [
        ("phd", "Ph.D"),
        ("msc", "M.Sc (Engg.) by Research"),
        ("integrated", "Integrated Degree"),
        ("aicte", "AICTE National Doctoral Fellowship"),
    ]
    STATUS = [
        ("draft", "Draft"),
        ("submitted", "Submitted"),
        ("approved", "Approved"),
        ("rejected", "Rejected"),
    ]
    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name="application")
    college = models.ForeignKey(College, on_delete=models.PROTECT)
    registration_id = models.CharField(max_length=20, unique=True)
    registration_type = models.CharField(max_length=10, choices=REG_TYPES)
    aadhaar = models.CharField(max_length=12, blank=True)  # no longer filled; see aadhaar_hash / aadhaar_last4
    aadhaar_hash = models.CharField(max_length=64, blank=True, db_index=True)  # HMAC-SHA256, for duplicate checks
    aadhaar_last4 = models.CharField(max_length=4, blank=True)
    mobile = models.CharField(max_length=10)
    programme_type = models.CharField(max_length=10, choices=PROGRAMME_TYPES)
    programme_applied = models.CharField(max_length=12, choices=PROGRAMMES)
    mobile_verified = models.BooleanField(default=False)
    otp_code = models.CharField(max_length=6, blank=True)
    otp_created = models.DateTimeField(null=True, blank=True)
    otp_attempts = models.PositiveSmallIntegerField(default=0)  # wrong tries for the current OTP
    otp_sends = models.PositiveSmallIntegerField(default=0)  # OTPs sent in the current hourly window
    otp_window_start = models.DateTimeField(null=True, blank=True)
    status = models.CharField(max_length=12, choices=STATUS, default="draft")
    created_at = models.DateTimeField(auto_now_add=True)
    submitted_at = models.DateTimeField(null=True, blank=True)
    reviewed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        indexes = [models.Index(fields=["college", "status"], name="application_college_status_idx")]

    def __str__(self):
        return f"{self.registration_id} ({self.user.username})"
class ApplicationReview(models.Model):
    """Audit log of admin decisions on an application."""
    ACTIONS = [("approved", "Approved"), ("rejected", "Rejected")]
    application = models.ForeignKey(Application, on_delete=models.CASCADE, related_name="reviews")
    action = models.CharField(max_length=10, choices=ACTIONS)
    remark = models.TextField(blank=True)
    by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]


# ---------------------------------------------------------------
# Application form sections
# ---------------------------------------------------------------

DEPARTMENTS = [(d, d) for d in [
    "Computer Science and Engineering", "Information Science and Engineering",
    "Electronics and Communication Engineering", "Electrical and Electronics Engineering",
    "Mechanical Engineering", "Civil Engineering", "Biotechnology",
    "Mathematics", "Physics", "Chemistry", "Management Studies",
]]
TEST_CENTRES = [(c, c) for c in [
    "Belagavi", "Bengaluru", "Hubballi", "Mysuru", "Kalaburagi", "Mangaluru",
]]


def _application_file(instance, name, filename):
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else "bin"
    return "applications/%s/%s.%s" % (instance.application_id, name, ext)


def document_path(instance, filename):
    return _application_file(instance, instance.doc_type, filename)


def receipt_path(instance, filename):
    return _application_file(instance, "payment_receipt", filename)


class PersonalDetails(models.Model):
    GENDERS = [("male", "Male"), ("female", "Female"), ("other", "Other")]
    CATEGORIES = [(c, c) for c in ["GM", "SC", "ST", "Cat-1", "2A", "2B", "3A", "3B", "OBC", "Other"]]
    application = models.OneToOneField(Application, on_delete=models.CASCADE, related_name="personal")
    father_name = models.CharField(max_length=100)
    gender = models.CharField(max_length=10, choices=GENDERS)
    date_of_birth = models.DateField()
    nationality = models.CharField(max_length=50, default="Indian")
    category = models.CharField(max_length=10, choices=CATEGORIES)
    permanent_address = models.TextField()
    correspondence_address = models.TextField()


class AcademicRecord(models.Model):
    LEVELS = [("ug", "UG"), ("pg", "PG"), ("other", "Other")]
    DEGREE_TYPES = [("full", "Full Time"), ("part", "Part Time")]
    RESULTS = [
        ("distinction", "First Class with Distinction"), ("first", "First Class"),
        ("second", "Second Class"), ("pass", "Pass"),
    ]
    application = models.ForeignKey(Application, on_delete=models.CASCADE, related_name="academic_records")
    level = models.CharField(max_length=6, choices=LEVELS)
    degree = models.CharField(max_length=100)
    specialization = models.CharField(max_length=100)
    university = models.CharField(max_length=150)
    degree_type = models.CharField(max_length=6, choices=DEGREE_TYPES)
    result = models.CharField(max_length=12, choices=RESULTS)
    passing_year = models.PositiveSmallIntegerField()

    class Meta:
        unique_together = ("application", "level")


class ProfessionalDetails(models.Model):
    application = models.OneToOneField(Application, on_delete=models.CASCADE, related_name="professional")
    teaching_years = models.DecimalField(max_digits=4, decimal_places=1, default=0)
    industrial_years = models.DecimalField(max_digits=4, decimal_places=1, default=0)
    research_years = models.DecimalField(max_digits=4, decimal_places=1, default=0)
    research_papers = models.PositiveIntegerField(default=0)
    patents = models.PositiveIntegerField(default=0)
    awards = models.PositiveIntegerField(default=0)


class ExaminationDetails(models.Model):
    application = models.OneToOneField(Application, on_delete=models.CASCADE, related_name="examination")
    department = models.CharField(max_length=100, choices=DEPARTMENTS)
    faculty = models.CharField(max_length=100)
    academic_year = models.PositiveSmallIntegerField()
    test_centre_1 = models.CharField(max_length=30, choices=TEST_CENTRES)
    test_centre_2 = models.CharField(max_length=30, choices=TEST_CENTRES, blank=True)
    test_centre_3 = models.CharField(max_length=30, choices=TEST_CENTRES, blank=True)


class ExemptionDetails(models.Model):
    CRITERIA = [
        ("qip", "Faculty selected under QIP / FIP"), ("mphil", "Completed M.Phil degree"),
        ("net", "Completed NET exam"), ("slet", "Completed SLET exam"),
        ("gate", "Completed GATE exam"), ("etr", "Previous ETR cleared"),
    ]
    application = models.OneToOneField(Application, on_delete=models.CASCADE, related_name="exemption")
    criterion = models.CharField(max_length=10, choices=CRITERIA)
    qip_faculty = models.CharField(max_length=100, blank=True)
    qip_centre = models.CharField(max_length=100, blank=True)


class UploadedDocument(models.Model):
    application = models.ForeignKey(Application, on_delete=models.CASCADE, related_name="documents")
    doc_type = models.CharField(max_length=20)
    file = models.FileField(upload_to=document_path)
    uploaded_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = ("application", "doc_type")


class Declaration(models.Model):
    application = models.OneToOneField(Application, on_delete=models.CASCADE, related_name="declaration")
    agreed = models.BooleanField(default=False)
    place = models.CharField(max_length=60)
    declared_on = models.DateField(default=timezone.localdate)


class Payment(models.Model):
    MODES = [("upi", "UPI"), ("netbanking", "Net Banking"), ("challan", "Bank Challan")]
    application = models.OneToOneField(Application, on_delete=models.CASCADE, related_name="payment")
    amount = models.DecimalField(max_digits=8, decimal_places=2)
    mode = models.CharField(max_length=12, choices=MODES)
    transaction_ref = models.CharField(max_length=30, unique=True)
    paid_on = models.DateField()
    receipt = models.FileField(upload_to=receipt_path)
    created_at = models.DateTimeField(auto_now_add=True)
