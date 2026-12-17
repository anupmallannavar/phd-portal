# Engine E5 – Design & Analysis of Algorithms (Anup): load data for the NFR3 performance check.
from datetime import timedelta

from django.contrib.auth.hashers import make_password
from django.contrib.auth.models import User
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils import timezone

from scholars.audit import log_event
from scholars.models import College, Deadline, Profile, Scholar

REMINDER = "Run seed_bulk only on a COPY of the database: it adds demo accounts and scholars."
SCHOLARS_PER_SUPERVISOR = 10
STAGES = [key for key, _ in Scholar.STAGES]
# (title, days from today): one overdue, one due soon and one on track per scholar
DEADLINES = [("Demo progress report", -3), ("Demo seminar", 5), ("Demo thesis chapter", 40)]


class Command(BaseCommand):
    help = "Create demo scholars with supervisors and 3 deadlines each, for performance tests. " + REMINDER

    def add_arguments(self, parser):
        parser.add_argument("--scholars", type=int, default=500)
        parser.add_argument("--college", required=True, help='College name, e.g. "BVB HUBLI"')
        parser.add_argument("--yes", action="store_true", help="Confirm that this is a copy of the database")

    def handle(self, *args, **options):
        self.stdout.write(REMINDER)
        if not options["yes"]:
            raise CommandError("Refusing to run without --yes.")
        college = College.objects.filter(name=options["college"]).first()
        if not college:
            raise CommandError('College "%s" not found.' % options["college"])
        count = options["scholars"]
        if count < 1:
            raise CommandError("--scholars must be at least 1.")

        today = timezone.localdate()
        unusable = make_password(None)  # demo accounts cannot log in
        start = User.objects.filter(username__startswith="demo_stu").count()
        supervisor_total = (count + SCHOLARS_PER_SUPERVISOR - 1) // SCHOLARS_PER_SUPERVISOR
        sup_start = User.objects.filter(username__startswith="demo_sup").count()
        with transaction.atomic():
            supervisors = User.objects.bulk_create([
                User(username="demo_sup%05d" % (sup_start + i), first_name="Demo", last_name="Supervisor %d" % (sup_start + i),
                     password=unusable)
                for i in range(supervisor_total)
            ])
            Profile.objects.bulk_create([Profile(user=u, role="supervisor", college=college) for u in supervisors])
            students = User.objects.bulk_create([
                User(username="demo_stu%05d" % (start + i), first_name="Demo", last_name="Scholar %d" % (start + i),
                     password=unusable)
                for i in range(count)
            ])
            Profile.objects.bulk_create([Profile(user=u, role="student", college=college) for u in students])
            scholars = Scholar.objects.bulk_create([
                Scholar(user=u, supervisor=supervisors[i // SCHOLARS_PER_SUPERVISOR],
                        registration_number="DEMO-%05d" % (start + i), current_semester=i % 8 + 1,
                        stage=STAGES[i % len(STAGES)], research_topic="[demo data]")
                for i, u in enumerate(students)
            ])
            Deadline.objects.bulk_create([
                Deadline(scholar=s, title=title, due_date=today + timedelta(days=offset))
                for s in scholars for title, offset in DEADLINES
            ])
            log_event("demo.seed", "%d scholars, %d supervisors" % (count, supervisor_total), college=college)
        self.stdout.write("Created %d demo scholars, %d supervisors and %d deadlines in %s." % (
            count, supervisor_total, count * len(DEADLINES), college.name))
