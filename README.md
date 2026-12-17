# Centralized PhD Scholar Management System – Team 17

A Django web portal for managing PhD scholars across multiple colleges.

- **Admins** see every scholar in their college, filter by research stage, track deadlines, add scholars and update stages.
- **Supervisors** see the scholars assigned to them and record stage changes with remarks.
- **Scholars** see their details, deadlines and progress history.
- **Candidates** register online, activate their account by email link and mobile OTP, and fill in the multi-tab PhD application form (personal, academic, professional, examination, ETR exemption and document uploads).

Everyone signs in by choosing their campus, then their role, with a username or email. Admins also confirm each sign-in with a code sent by email. Anyone can reset a forgotten password by email or SMS.

## Requirements

- Python 3.14 (developed on 3.14.8)
- Django 6.1.1 (see `requirements.txt`)
- SQLite (built into Python)

## Setup

```bash
python3 -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt
python manage.py migrate
python manage.py runserver
```

Open http://127.0.0.1:8000/.

### Environment variables (optional)

Development defaults are built in. Set these for any non-local deployment:

| Variable | Default | Purpose |
|---|---|---|
| `DJANGO_SECRET_KEY` | insecure dev key | Django secret key |
| `DJANGO_DEBUG` | `True` | Set to `False` in production |
| `DJANGO_ALLOWED_HOSTS` | empty | Comma-separated host names |
| `AADHAAR_HMAC_KEY` | dev key | Secret for Aadhaar hashes. Set once and keep it: changing it breaks the duplicate check for existing applications |
| `DJANGO_HTTPS` | `True` | With `DEBUG=False`: HTTPS redirect, secure cookies, HSTS. Set `False` only for a local production-mode test over http |
| `EMAIL_HOST`, `EMAIL_PORT`, `EMAIL_HOST_USER`, `EMAIL_HOST_PASSWORD`, `EMAIL_USE_TLS` | empty, `587`, empty, empty, `True` | SMTP settings. **Without `EMAIL_HOST`, emails only print to the terminal**, including in production |
| `DEFAULT_FROM_EMAIL` | `noreply@phd-portal.local` | Sender address |
| `DJANGO_EMAIL` | `smtp` if `EMAIL_HOST` is set, else `console` | Forces one email backend |
| `SMS_BACKEND` | `console` | `console` prints to the terminal, `twilio` sends real SMS |
| `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_FROM` | empty | Twilio account, used when `SMS_BACKEND=twilio` |
| `SMS_COUNTRY_CODE` | `+91` | Added to 10-digit numbers for Twilio |
| `ADMIN_TWO_STEP` | `True` | Admins confirm sign-in with an emailed code. **An admin account with no email can't sign in while this is on** |
| `DJANGO_TRUSTED_PROXY_HOPS` | `0` | Number of reverse proxies in front of Django. Set it on a server behind nginx, or every visitor counts as one address for the sign-in limits and alerts |

In development, put these in a `.env` file in the project root (git-ignored; start from `.env.example`). See [Email and SMS](#email-and-sms).

## Email and SMS

Secrets go in `.env` (git-ignored) in development and in real environment variables on a server. Never put a password in code, settings or git.

```bash
cp .env.example .env
```

### Email through Gmail

Gmail needs an App Password; your normal password won't work.

1. Open your Google Account at <https://myaccount.google.com/security> and turn on **2-Step Verification**.
2. Go to <https://myaccount.google.com/apppasswords>, or search for "App passwords" in your Google Account.
3. Create an app password, for example named "PhD Portal". Google shows a **16-character password** once.
4. Put it in `.env`, without spaces:

   ```
   EMAIL_HOST=smtp.gmail.com
   EMAIL_PORT=587
   EMAIL_USE_TLS=True
   EMAIL_HOST_USER=your.address@gmail.com
   EMAIL_HOST_PASSWORD=abcdabcdabcdabcd
   DEFAULT_FROM_EMAIL=your.address@gmail.com
   ```
5. Check it:

   ```bash
   python manage.py send_test_email you@example.com
   ```

### SMS through a Twilio trial

Without Twilio, messages print to the terminal (`[SMS to 9876543210] ...`).

1. Sign up at <https://www.twilio.com/try-twilio>. A trial account can only send to numbers you verify.
2. In the Twilio Console, go to **Phone Numbers → Verified Caller IDs** and verify your own mobile number.
3. In the Console, get a trial phone number. Copy it, the **Account SID** and the **Auth Token** from the dashboard.
4. Put them in `.env`:

   ```
   SMS_BACKEND=twilio
   TWILIO_ACCOUNT_SID=ACxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
   TWILIO_AUTH_TOKEN=your-auth-token
   TWILIO_FROM=+15551234567
   ```
5. Check it with your verified number:

   ```bash
   python manage.py send_test_sms 9876543210
   ```

Ten-digit numbers get `SMS_COUNTRY_CODE` (default `+91`) added. Twilio charges for each message once you leave the trial, and the registration OTP also uses this backend.

## Running in production mode

Static files are served by WhiteNoise when `DEBUG=False`; collect them first (and after every CSS change):

```bash
python manage.py collectstatic --noinput
export DJANGO_DEBUG=False DJANGO_SECRET_KEY='<long random value>' DJANGO_ALLOWED_HOSTS=portal.example.edu \
       AADHAAR_HMAC_KEY='<another long random value>' EMAIL_HOST=smtp.example.edu ...
python manage.py check --deploy
```

`check --deploy` should only report `security.W005` (HSTS for subdomains) and `security.W021` (HSTS preload).
Both are left off on purpose until HTTPS is confirmed for the college's domain and all its subdomains; then set
`SECURE_HSTS_INCLUDE_SUBDOMAINS`, `SECURE_HSTS_PRELOAD` and a longer `SECURE_HSTS_SECONDS`.

Uploaded documents in `media/` are never served directly; they are only available through the permission-checked
document and receipt views. Sessions expire after 30 minutes without activity.

## Creating a superuser and a portal Profile

Portal logins need a `Profile` (role + college). A plain superuser can use `/admin/` but cannot sign in through the portal until it has one.

1. `python manage.py createsuperuser`
2. Sign in at http://127.0.0.1:8000/admin/.
3. Under **Scholars → Colleges**, add at least one college (for example `BVB HUBLI`).
4. Under **Scholars → Profiles**, add a profile: pick the user, role `admin` (or `supervisor`), and the college.
5. Go to http://127.0.0.1:8000/, choose the college, choose the role, and sign in.

## Campus photos on the first page

The first page shows a circle split into three campus photos (BVB Hubballi, Bengaluru, Belagavi) with a
full-photo preview next to it. Put the original photos in `scholars/static/scholars/img/campus/` as `bvb.jpg`,
`bengaluru.jpg` and `belagavi.jpg` (ideally 2400 px wide or more; anything under 1500 px looks blurry), then make
the web copies the page uses (max 2400 px wide, JPEG quality 85, never upscaled; originals are kept):

```bash
scripts/optimize_campus_photos.sh
```

Which college gets which photo is stored in `College.photo` and `College.short_label` (editable in the admin
panel; migration 0011 fills them by college name). How each photo sits in its sector (focus point and zoom) is
set in `PHOTO_SETTINGS` in `scholars/campus.py`. Until all three photo files exist, or if there are not
exactly three colleges, the page shows a simple grid of campus cards instead. Run `collectstatic` again after
adding photos in production mode.

## Demo data (`seed.py`)

`seed.py` creates one supervisor (`sup1`) and three scholars (`stu1`, `stu2`, `stu3`) with deadlines, all in the college named `BVB HUBLI`. All demo accounts use the password `demo1234`.

The college `BVB HUBLI` must already exist (step 3 above). Then run:

```bash
python manage.py shell < seed.py
```

It is safe to run more than once; existing users are left alone.

## Activation links and OTPs

Email and SMS are not connected yet. While `runserver` is running, look in **that terminal** for:

- the account activation link sent after candidate registration (printed as an email),
- the 6-digit mobile OTP (`[SMS to ...] KLE PhD Portal: your OTP is ...`), valid for 10 minutes.

## Tests

```bash
python manage.py test scholars
```

## Deadline reminders

Scholars get a reminder (email + a portal message from their supervisor) for every pending
deadline due within the next 7 days. Each deadline is reminded at most once every 24 hours, so the
command is safe to run as often as you like.

Run it by hand:

```bash
python manage.py send_deadline_reminders
# prints e.g. "3 reminders sent (3 emails, 3 portal messages)"
```

Run it every day at 8 AM with cron (`crontab -e`; adjust the paths):

```cron
0 8 * * * cd /path/to/phd-portal && /path/to/phd-portal/venv/bin/python manage.py send_deadline_reminders >> /path/to/phd-portal/reminders.log 2>&1
```

Admins can also press **Send reminders now** on their dashboard; it does the same for their college only.
While the console email backend is configured, reminder emails appear in the terminal or log, not in real inboxes.

## Backup and restore

`backup_data` copies the SQLite database with SQLite's online backup API (safe while the server is running)
and zips `media/`. Files go to `backups/` (git-ignored; override with `DJANGO_BACKUP_DIR`) and only the newest
7 of each are kept.

```bash
python manage.py backup_data
# backups/db-20261029-0200.sqlite3  412.0 KB
# backups/media-20261029-0200.zip  18.3 KB
```

Daily at 2 AM with cron (`crontab -e`; adjust the paths). Copy `backups/` to another machine as well:

```cron
0 2 * * * cd /path/to/phd-portal && /path/to/phd-portal/venv/bin/python manage.py backup_data >> /path/to/phd-portal/backup.log 2>&1
```

To restore:

1. Stop the web server (so nobody writes during the restore).
2. Run:
   ```bash
   python manage.py restore_data --db backups/db-20261029-0200.sqlite3 --media backups/media-20261029-0200.zip --yes
   ```
   Without `--yes` it refuses. It first saves the current state as `backups/pre-restore-db-...` /
   `pre-restore-media-...`, then restores, runs `PRAGMA integrity_check` and prints row counts for
   Scholar, ProgressUpdate, Application, Message and AuditLog.
3. Check that the integrity check says `ok`, then start the server again.

Backups contain personal data: keep the folder readable only by the server account. Note that backups taken
before Phase 6 (the `db.backup-phase*.sqlite3` files) still contain plain Aadhaar numbers.

## Performance test data

`seed_bulk` creates demo scholars (registration numbers `DEMO-00001` and so on) with supervisors and 3 deadlines
each. Demo accounts cannot log in. Run it only on a **copy** of the database; it refuses to run without `--yes`.

```bash
python manage.py seed_bulk --scholars 500 --college "BVB HUBLI" --yes
```
