# Engine E1 – Web Technologies (Ashok): campus cards on the first page and what each campus page shows.
"""Which photos a campus has, the order campuses appear in, and the sections of its page."""
import struct

from django.contrib.staticfiles import finders
from django.templatetags.static import static
from django.urls import reverse

from .models import CampusProfile, UniversityInfo

# Campuses appear in this photo order (not by database id). Keys match the .campus-photo-* rules in front.css.
PHOTO_ORDER = ("bvb", "bengaluru", "belagavi")
LOGO_PATH = "scholars/img/kle-logo.png"
MAX_PHOTOS = 5
CHAPTER_CROPS = 3  # .chapter-crop-1 to -3 in campus_page.css
JPEG_SIZE_MARKERS = (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF)
ROLE_TILES = (
    {"key": "student", "title": "Scholar", "accent": "scholar",
     "text": "Follow your progress and deadlines, and message your supervisor."},
    {"key": "supervisor", "title": "Supervisor", "accent": "supervisor",
     "text": "See your scholars and record their progress."},
    {"key": "admin", "title": "Admin", "accent": "admin",
     "text": "Review applications and manage scholars and supervisors."},
)


def photo_available(path):
    """True if the static file exists, so a missing photo never shows as a broken image."""
    return bool(path) and finders.find(path) is not None


def photo_key(path):
    path = (path or "").lower()
    for key in PHOTO_ORDER:
        if "/%s" % key in path:
            return key
    return ""


def campus_order(college):
    key = photo_key(college.photo)
    return (PHOTO_ORDER.index(key) if key else len(PHOTO_ORDER), college.label)


def image_size(stream):
    """(width, height) of an open JPEG or PNG file, read from its header without Pillow; None if unknown."""
    try:
        header = stream.read(24)
        if header.startswith(b"\x89PNG\r\n\x1a\n"):
            return struct.unpack(">II", header[16:24])
        if not header.startswith(b"\xff\xd8"):
            return None
        stream.seek(2)
        while True:
            marker = stream.read(2)
            if len(marker) < 2 or marker[0] != 0xFF:
                return None
            length = struct.unpack(">H", stream.read(2))[0]
            if marker[1] in JPEG_SIZE_MARKERS:
                height, width = struct.unpack(">xHH", stream.read(5))
                return width, height
            stream.seek(length - 2, 1)
    except (OSError, struct.error):
        return None


def _static_photo(path):
    with open(finders.find(path), "rb") as stream:
        size = image_size(stream)
    return {"url": static(path), "caption": "", "size": size, "key": photo_key(path)}


def _uploaded_photo(photo):
    """None if the row's file has gone from disk, so it never shows as a broken image."""
    try:
        with photo.image.open("rb") as stream:
            size = image_size(stream)
    except OSError:
        return None
    return {"url": reverse("campus_photo", args=[photo.id]), "caption": photo.caption, "size": size, "key": ""}


def photos_for(college):
    """Uploaded CampusPhotos if there are any, otherwise the existing campus photo, otherwise nothing."""
    photos = [slide for slide in map(_uploaded_photo, college.photos.all()) if slide][:MAX_PHOTOS]
    if not photos and photo_available(college.photo):
        photos = [_static_photo(college.photo)]
    return photos


def profile_for(college):
    """The saved profile, or an empty one: a campus with no content yet shows only the sections it can."""
    try:
        return college.campus_profile
    except CampusProfile.DoesNotExist:
        return CampusProfile(college=college)


def chapters_with_images(chapters, photos):
    """One image per chapter. When photos run out they are reused with a different crop."""
    result = []
    for i, chapter in enumerate(chapters):
        photo = photos[i % len(photos)] if photos else None
        crop = "chapter-crop-%d" % ((i - len(photos)) % CHAPTER_CROPS + 1) if photos and i >= len(photos) else ""
        result.append({"title": chapter["title"], "text": chapter["text"], "photo": photo, "crop": crop})
    return result


def login_page_context(college, role):
    tile = next((t for t in ROLE_TILES if t["key"] == role), {"title": role.title(), "accent": "neutral"})
    photos = photos_for(college)
    return {
        "college": college, "role": role, "role_title": tile["title"], "accent": tile["accent"],
        "campus_name": profile_for(college).short_name or college.label,
        "photo": photos[0] if photos else None,
    }


def role_tiles(college):
    return [dict(tile, url=reverse("login", args=[college.id, tile["key"]])) for tile in ROLE_TILES]


def campus_page_context(college):
    profile = profile_for(college)
    university = UniversityInfo.objects.first() or UniversityInfo()
    photos = photos_for(college)
    phd_info = [(label, value) for label, value in (
        ("Entrance test", university.phd_entrance_test), ("Modes", university.phd_modes),
        ("Fellowship", university.phd_fellowship), ("Eligibility", university.phd_eligibility),
    ) if value]
    recognitions = ([university.accreditation] if university.accreditation else []) + profile.recognitions
    return {
        "college": college,
        "profile": profile,
        "university": university,
        "campus_name": profile.short_name or college.label,
        "photos": photos,
        "chapters": chapters_with_images(profile.chapters, photos),
        "phd_info": phd_info,
        "recognitions": recognitions,
        "role_tiles": role_tiles(college),
    }
