# Engine E5 – Design & Analysis of Algorithms (Anup): O(1) deadline classification.
STATUS_LABELS = {"overdue": "Overdue", "soon": "Due soon", "ok": "On track"}


def deadline_status(due_date, today):
    """The single deadline rule: past due -> overdue, due within 7 days (incl. today) -> soon, else ok."""
    days = (due_date - today).days
    if days < 0:
        return "overdue"
    if days <= 7:
        return "soon"
    return "ok"
