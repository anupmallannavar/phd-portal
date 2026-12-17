from django.contrib import admin
from .models import (
    AcademicRecord, Application, ApplicationReview, AuditLog, Broadcast, CampusPhoto, CampusProfile, College, Deadline,
    Declaration, ExaminationDetails, ExemptionDetails, Message, Payment, PersonalDetails, ProfessionalDetails,
    Profile, ProgressUpdate, Scholar, UniversityInfo, UploadedDocument,
)

for model in (
    College, Profile, Scholar, ProgressUpdate, Deadline, Message, Application,
    PersonalDetails, AcademicRecord, ProfessionalDetails, ExaminationDetails,
    ExemptionDetails, UploadedDocument, Declaration, Payment, ApplicationReview,
    AuditLog, Broadcast, CampusProfile, CampusPhoto,
):
    admin.site.register(model)


@admin.register(UniversityInfo)
class UniversityInfoAdmin(admin.ModelAdmin):
    def has_add_permission(self, request):
        return not UniversityInfo.objects.exists()  # a single row