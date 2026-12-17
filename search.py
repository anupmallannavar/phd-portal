# Engine E5 – Design & Analysis of Algorithms (Anup): O(log n) index search.
"""Prefix search by registration number / ID and name.

Each term runs up to three B-tree range scans (NOCASE indexes from migration 0012), one per indexed
column, instead of a full table scan. Results are sets of user ids: union per term, intersection across
terms. A single JOIN with OR across tables would stop SQLite from using these indexes.
"""
from django.contrib.auth.models import User

from .models import Application, Scholar


def _name_ids(term):
    return (set(User.objects.filter(first_name__istartswith=term).values_list("pk", flat=True))
            | set(User.objects.filter(last_name__istartswith=term).values_list("pk", flat=True)))


def _search(query, ids_for_term):
    result = None
    for term in query.split():
        ids = _name_ids(term) | ids_for_term(term)
        result = ids if result is None else result & ids
    return result or set()


def scholar_user_ids(query):
    """Users whose Scholar registration number or name starts with every term of `query`."""
    return _search(query, lambda term: set(
        Scholar.objects.filter(registration_number__istartswith=term).values_list("user_id", flat=True)))


def application_user_ids(query):
    """Users whose Application registration ID or name starts with every term of `query`."""
    return _search(query, lambda term: set(
        Application.objects.filter(registration_id__istartswith=term).values_list("user_id", flat=True)))
