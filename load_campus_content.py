# Engine E2 – Database Management Systems (Appu): loads the campus page content into the database.
import json
from pathlib import Path

from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from scholars.models import CampusProfile, College, UniversityInfo

CAMPUS_FIELDS = (
    "official_name", "short_name", "tagline", "intro", "facts", "chapters", "phd_disciplines", "research_centres",
    "recognitions", "address", "phone", "email", "map_query", "sources",
)
UNIVERSITY_FIELDS = {"accreditation": "accreditation", "help_desk": "help_desk", "email": "email"}
PHD_FIELDS = {"entrance_test": "phd_entrance_test", "modes": "phd_modes", "fellowship": "phd_fellowship",
              "eligibility": "phd_eligibility"}


def _text(value):
    return ", ".join(value) if isinstance(value, list) else value


def _invalid(error):
    return "; ".join("%s: %s" % (field, " ".join(messages)) for field, messages in error.message_dict.items())


class Command(BaseCommand):
    help = "Creates or updates campus profiles and the university info from a JSON file. Safe to run again."

    def add_arguments(self, parser):
        parser.add_argument("path", help="for example docs/campus_content.json")

    def handle(self, *args, **options):
        path = Path(options["path"])
        try:
            content = json.loads(path.read_text(encoding="utf-8"))
        except OSError as error:
            raise CommandError("Cannot read %s: %s" % (path, error))
        except ValueError as error:
            raise CommandError("%s is not valid JSON: %s" % (path, error))
        if not isinstance(content, dict) or not isinstance(content.get("campuses"), list):
            raise CommandError('%s needs a "campuses" list.' % path)

        # All or nothing: a mistake anywhere in the file leaves the database as it was.
        with transaction.atomic():
            problems = self._load_campuses(content["campuses"])
            self._load_university(content.get("university") or {}, problems)
            if problems:
                raise CommandError("Nothing was saved:\n  " + "\n  ".join(problems))

    def _load_campuses(self, campuses):
        problems, seen = [], set()
        colleges = list(College.objects.all())
        for campus in campuses:
            match = str(campus.get("match", "")).strip()
            found = [c for c in colleges if match and match.lower() in c.name.lower()]
            if len(found) != 1:
                problems.append('"match": "%s" fits %d colleges, it must fit exactly one.' % (match, len(found)))
                continue
            college = found[0]
            if college.pk in seen:
                problems.append('%s is matched by more than one campus (again by "%s").' % (college.name, match))
                continue
            seen.add(college.pk)
            self._warn_unknown(college.name, set(campus) - set(CAMPUS_FIELDS) - {"match"})
            profile = CampusProfile.objects.filter(college=college).first() or CampusProfile(college=college)
            created = profile.pk is None
            for field in CAMPUS_FIELDS:
                if field in campus:
                    setattr(profile, field, campus[field])
            try:
                profile.full_clean()
            except ValidationError as error:
                problems.append("%s: %s" % (college.name, _invalid(error)))
                continue
            profile.save()
            self.stdout.write('"%s" matched %s: %s' % (match, college.name, "created" if created else "updated"))
        for college in colleges:
            if college.pk not in seen:
                self.stdout.write(self.style.WARNING("No content for %s." % college.name))
        return problems

    def _load_university(self, block, problems):
        info = UniversityInfo.objects.first() or UniversityInfo()
        phd = block.get("phd") or {}
        self._warn_unknown("university", set(block) - set(UNIVERSITY_FIELDS) - {"phd"})
        self._warn_unknown("university.phd", set(phd) - set(PHD_FIELDS))
        for fields, source in ((UNIVERSITY_FIELDS, block), (PHD_FIELDS, phd)):
            for key, field in fields.items():
                if key in source:
                    setattr(info, field, _text(source[key]))
        try:
            info.full_clean()
        except ValidationError as error:
            problems.append("university: %s" % _invalid(error))
            return
        info.save()
        self.stdout.write("University info saved.")

    def _warn_unknown(self, where, keys):
        for key in sorted(k for k in keys if not k.startswith("_")):
            self.stdout.write(self.style.WARNING('%s: ignored unknown field "%s".' % (where, key)))
