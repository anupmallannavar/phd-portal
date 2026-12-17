# Engine E1 – Web Technologies (Ashok): server-side form validation.
import re

from django import forms
from django.contrib.auth.models import User
from django.contrib.auth.password_validation import validate_password
from django.contrib.auth.validators import UnicodeUsernameValidator
from django.core.exceptions import ValidationError
from django.utils import timezone

from .models import (
    mobile_validator,
    AcademicRecord, Deadline, Declaration, ExaminationDetails, ExemptionDetails, Payment, PersonalDetails,
    ProfessionalDetails, Scholar,
)


class PersonalForm(forms.ModelForm):
    class Meta:
        model = PersonalDetails
        fields = ["father_name", "gender", "date_of_birth", "nationality", "category",
                  "permanent_address", "correspondence_address"]
        labels = {
            "father_name": "Father / husband name",
            "date_of_birth": "Date of birth",
            "permanent_address": "Permanent address",
            "correspondence_address": "Correspondence address",
        }
        widgets = {
            "date_of_birth": forms.DateInput(attrs={"type": "date"}, format="%Y-%m-%d"),
            "permanent_address": forms.Textarea(attrs={"rows": 3}),
            "correspondence_address": forms.Textarea(attrs={"rows": 3}),
        }

    def clean_date_of_birth(self):
        dob = self.cleaned_data["date_of_birth"]
        today = timezone.localdate()
        age = today.year - dob.year - ((today.month, today.day) < (dob.month, dob.day))
        if dob >= today or age < 18:
            raise ValidationError("Enter a valid date of birth (age must be at least 18).")
        return dob


class AcademicForm(forms.ModelForm):
    class Meta:
        model = AcademicRecord
        fields = ["degree", "specialization", "university", "degree_type", "result", "passing_year"]
        labels = {
            "degree": "Degree", "specialization": "Specialization",
            "university": "University name", "degree_type": "Degree type",
            "result": "Result", "passing_year": "Passing year",
        }

    def clean_passing_year(self):
        year = self.cleaned_data["passing_year"]
        if year < 1970 or year > timezone.localdate().year:
            raise ValidationError("Enter a valid passing year.")
        return year


class ProfessionalForm(forms.ModelForm):
    class Meta:
        model = ProfessionalDetails
        fields = ["teaching_years", "industrial_years", "research_years",
                  "research_papers", "patents", "awards"]
        labels = {
            "teaching_years": "Teaching experience (in years)",
            "industrial_years": "Industrial experience (in years)",
            "research_years": "Research experience (in years)",
            "research_papers": "No. of research papers",
            "patents": "No. of patents",
            "awards": "No. of awards",
        }
        widgets = {
            "teaching_years": forms.NumberInput(attrs={"step": "0.5", "min": "0"}),
            "industrial_years": forms.NumberInput(attrs={"step": "0.5", "min": "0"}),
            "research_years": forms.NumberInput(attrs={"step": "0.5", "min": "0"}),
        }


class ExaminationForm(forms.ModelForm):
    class Meta:
        model = ExaminationDetails
        fields = ["department", "faculty", "academic_year",
                  "test_centre_1", "test_centre_2", "test_centre_3"]
        labels = {
            "department": "Department applied for ETR", "faculty": "Faculty",
            "academic_year": "Academic year",
            "test_centre_1": "Test centre 1", "test_centre_2": "Test centre 2 (optional)",
            "test_centre_3": "Test centre 3 (optional)",
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["academic_year"].initial = timezone.localdate().year

    def clean(self):
        data = super().clean()
        centres = [data.get(k) for k in ("test_centre_1", "test_centre_2", "test_centre_3") if data.get(k)]
        if len(centres) != len(set(centres)):
            raise ValidationError("Choose different test centres.")
        return data


class ExemptionForm(forms.ModelForm):
    class Meta:
        model = ExemptionDetails
        fields = ["criterion", "qip_faculty", "qip_centre"]
        labels = {
            "criterion": "ETR exemption criteria",
            "qip_faculty": "Faculty under QIP / FIP (only for QIP / FIP)",
            "qip_centre": "QIP / FIP centre (only for QIP / FIP)",
        }

    def clean(self):
        data = super().clean()
        if data.get("criterion") == "qip" and not (data.get("qip_faculty") and data.get("qip_centre")):
            raise ValidationError("Enter the QIP / FIP faculty and centre.")
        return data


class DeclarationForm(forms.ModelForm):
    class Meta:
        model = Declaration
        fields = ["agreed", "place"]
        labels = {"agreed": "I agree to the above declaration", "place": "Place"}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["agreed"].required = True
        self.fields["agreed"].error_messages["required"] = "You must agree to the declaration."

    def save(self, commit=True):
        # The declaration is dated the day it is (re)saved
        self.instance.declared_on = timezone.localdate()
        return super().save(commit)


class PaymentForm(forms.ModelForm):
    """The receipt file is checked in the view with _check_upload; amount is set by the view."""

    class Meta:
        model = Payment
        fields = ["mode", "transaction_ref", "paid_on"]
        labels = {
            "mode": "Payment mode", "transaction_ref": "Transaction reference",
            "paid_on": "Payment date",
        }
        widgets = {"paid_on": forms.DateInput(attrs={"type": "date"}, format="%Y-%m-%d")}
        error_messages = {
            "transaction_ref": {"unique": "This transaction reference has already been used."},
        }

    def __init__(self, *args, application=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.application = application

    def clean_transaction_ref(self):
        ref = self.cleaned_data["transaction_ref"].upper()
        if not re.fullmatch(r"[A-Z0-9]{6,30}", ref):
            raise ValidationError("Transaction reference must be 6 to 30 letters or digits.")
        return ref

    def clean_paid_on(self):
        paid_on = self.cleaned_data["paid_on"]
        if paid_on > timezone.localdate():
            raise ValidationError("Payment date cannot be in the future.")
        if self.application:
            created = timezone.localdate(self.application.created_at)
            if paid_on < created:
                raise ValidationError("Payment date cannot be before the application was created (%s)."
                                      % created.strftime("%d %b %Y"))
        return paid_on


def active_supervisors(college):
    return User.objects.filter(
        profile__role="supervisor", profile__college=college, is_active=True
    ).order_by("first_name", "username")


def _user_label(user):
    return user.get_full_name() or user.username


class RejectForm(forms.Form):
    remark = forms.CharField(label="Reason for rejection", widget=forms.Textarea(attrs={"rows": 3}))


class ApproveForm(forms.Form):
    supervisor = forms.ModelChoiceField(queryset=User.objects.none(), empty_label="Select supervisor")
    registration_number = forms.CharField(max_length=30, label="Scholar registration number")
    research_topic = forms.CharField(max_length=255, required=False, label="Research topic (optional)")
    remark = forms.CharField(required=False, label="Remark (optional)",
                             widget=forms.Textarea(attrs={"rows": 2}))

    def __init__(self, *args, college, **kwargs):
        super().__init__(*args, **kwargs)
        field = self.fields["supervisor"]
        field.queryset = active_supervisors(college)
        field.label_from_instance = _user_label

    def clean_registration_number(self):
        number = self.cleaned_data["registration_number"]
        if Scholar.objects.filter(registration_number=number).exists():
            raise ValidationError("A scholar with this registration number already exists.")
        return number


class DeadlineForm(forms.ModelForm):
    class Meta:
        model = Deadline
        fields = ["title", "due_date"]
        labels = {"title": "Deadline", "due_date": "Due date"}
        widgets = {"due_date": forms.DateInput(attrs={"type": "date"}, format="%Y-%m-%d")}

    def clean_due_date(self):
        due = self.cleaned_data["due_date"]
        if self.instance.pk is None and due < timezone.localdate():
            raise ValidationError("The due date cannot be in the past.")
        return due


class ScholarEditForm(forms.Form):
    first_name = forms.CharField(max_length=150)
    last_name = forms.CharField(max_length=150, required=False)
    email = forms.EmailField(required=False)
    registration_number = forms.CharField(max_length=30)
    current_semester = forms.IntegerField(min_value=1, max_value=12, label="Current semester")
    research_topic = forms.CharField(max_length=255, required=False)
    supervisor = forms.ModelChoiceField(queryset=User.objects.none(), required=False, empty_label="Not assigned")
    joined_on = forms.DateField(required=False, label="Joined on",
                                widget=forms.DateInput(attrs={"type": "date"}, format="%Y-%m-%d"))
    mobile = forms.CharField(max_length=10, required=False, validators=[mobile_validator], label="Mobile number",
                             widget=forms.TextInput(attrs={"inputmode": "numeric", "autocomplete": "off"}))

    def __init__(self, *args, scholar, college, **kwargs):
        super().__init__(*args, **kwargs)
        self.scholar = scholar
        queryset = active_supervisors(college)
        if scholar.supervisor_id:
            # Keep the current supervisor selectable even if deactivated meanwhile
            queryset = (queryset | User.objects.filter(pk=scholar.supervisor_id)).distinct()
        self.fields["supervisor"].queryset = queryset
        self.fields["supervisor"].label_from_instance = _user_label

    def clean_registration_number(self):
        number = self.cleaned_data["registration_number"].strip()
        if Scholar.objects.filter(registration_number=number).exclude(pk=self.scholar.pk).exists():
            raise ValidationError("A scholar with this registration number already exists.")
        return number


class SupervisorForm(forms.Form):
    first_name = forms.CharField(max_length=150)
    last_name = forms.CharField(max_length=150, required=False)
    email = forms.EmailField()
    mobile = forms.CharField(max_length=10, required=False, validators=[mobile_validator], label="Mobile number",
                             widget=forms.TextInput(attrs={"inputmode": "numeric", "autocomplete": "off"}))
    username = forms.CharField(max_length=150, validators=[UnicodeUsernameValidator()],
                               label="Username for login")
    password = forms.CharField(label="Temporary password", strip=False,
                               widget=forms.PasswordInput(render_value=True, attrs={"autocomplete": "new-password"}))

    def __init__(self, *args, editing=False, **kwargs):
        super().__init__(*args, **kwargs)
        if editing:
            del self.fields["username"]
            del self.fields["password"]

    def clean_username(self):
        username = self.cleaned_data["username"]
        if User.objects.filter(username__iexact=username).exists():
            raise ValidationError("That username is already taken.")
        return username

    def clean(self):
        data = super().clean()
        password = data.get("password")
        if password and "username" in self.fields:
            candidate = User(username=data.get("username", ""), first_name=data.get("first_name", ""),
                             last_name=data.get("last_name", ""), email=data.get("email", ""))
            try:
                validate_password(password, user=candidate)
            except ValidationError as e:
                self.add_error("password", e)
        return data


class BroadcastForm(forms.Form):
    GROUPS = [("all", "All scholars"), ("stage", "By stage"), ("supervisor", "By supervisor"),
              ("semester", "By semester")]
    group = forms.ChoiceField(choices=GROUPS, label="Send to")
    stage = forms.ChoiceField(choices=[("", "Select stage")] + Scholar.STAGES, required=False)
    supervisor = forms.ModelChoiceField(queryset=User.objects.none(), required=False, empty_label="Select supervisor")
    semester = forms.IntegerField(min_value=1, max_value=12, required=False)
    body = forms.CharField(label="Message", strip=False,
                           widget=forms.Textarea(attrs={"rows": 4, "maxlength": 2000}))

    def __init__(self, *args, college, **kwargs):
        super().__init__(*args, **kwargs)
        self.college = college
        field = self.fields["supervisor"]
        field.queryset = User.objects.filter(profile__role="supervisor", profile__college=college).order_by(
            "first_name", "username")
        field.label_from_instance = _user_label

    def clean_body(self):
        from .messaging import clean_body
        body, error = clean_body(self.cleaned_data["body"])
        if error:
            raise ValidationError(error)
        return body

    def clean(self):
        data = super().clean()
        group = data.get("group")
        if group in ("stage", "supervisor", "semester") and not data.get(group):
            self.add_error(group, "Choose a %s." % group)
        return data

    def recipients(self):
        """(queryset of recipient users, group label) for the chosen group in this college."""
        data = self.cleaned_data
        scholars = Scholar.objects.filter(user__profile__college=self.college, user__is_active=True)
        group = data["group"]
        if group == "stage":
            scholars = scholars.filter(stage=data["stage"])
            label = "Stage: %s" % dict(Scholar.STAGES)[data["stage"]]
        elif group == "supervisor":
            scholars = scholars.filter(supervisor=data["supervisor"])
            label = "Scholars of %s" % _user_label(data["supervisor"])
        elif group == "semester":
            scholars = scholars.filter(current_semester=data["semester"])
            label = "Semester %d" % data["semester"]
        else:
            label = "All scholars"
        return User.objects.filter(scholar__in=scholars).order_by("id"), label
