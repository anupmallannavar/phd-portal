# Engine E4 – Data Structures & Algorithms (Anup): finite state machines for stage and status.
"""Allowed moves, kept as adjacency dicts (directed graphs). Lookups are O(1) hash-map reads."""

# Scholar stage: a straight line; one step forward, or one step back as a correction.
STAGE_TRANSITIONS = {
    "coursework": ("comprehensive",),
    "comprehensive": ("research",),
    "research": ("writing",),
    "writing": ("submitted",),
    "submitted": (),
}
STAGE_BACK = {after: before for before, nexts in STAGE_TRANSITIONS.items() for after in nexts}

# Application status: draft -> submitted -> approved or rejected (both final).
APPLICATION_TRANSITIONS = {
    "draft": ("submitted",),
    "submitted": ("approved", "rejected"),
    "approved": (),
    "rejected": (),
}


def _label(stage, labels):
    return labels.get(stage, stage) if labels else stage


def check_stage_move(current, new, remark="", labels=None):
    """Error message for moving a scholar from `current` to `new`, or "" if the move is allowed.

    Forward one step: allowed. Back one step: needs a remark (a correction). Staying on the same
    stage records a progress note, so it needs a remark too. Anything else is rejected.
    """
    remark = (remark or "").strip()
    if new not in STAGE_TRANSITIONS:
        return "Please choose a valid stage."
    if new == current:
        return "" if remark else "Choose a different stage, or add a remark to record a progress note."
    if new in STAGE_TRANSITIONS.get(current, ()):
        return ""
    if STAGE_BACK.get(current) == new:
        if remark:
            return ""
        return "Moving back to %s is a correction: please add a remark explaining why." % _label(new, labels)
    allowed = [_label(s, labels) for s in STAGE_TRANSITIONS.get(current, ())]
    if current in STAGE_BACK:
        allowed.append("%s (back, with a remark)" % _label(STAGE_BACK[current], labels))
    return "A scholar can only move one stage at a time. From %s you can go to: %s." % (
        _label(current, labels), ", ".join(allowed) or "nowhere")


def stage_options(current, labels):
    """(key, text, is_default) for the stage dropdown: next step first and preselected, then back, then a note."""
    nexts = STAGE_TRANSITIONS.get(current, ())
    options = [(s, "%s (next stage)" % labels[s], True) for s in nexts]
    if current in STAGE_BACK:
        back = STAGE_BACK[current]
        options.append((back, "%s (back: correction, remark required)" % labels[back], False))
    options.append((current, "%s (no change: progress note, remark required)" % labels[current], not nexts))
    return options


def can_move_application(current, new):
    return new in APPLICATION_TRANSITIONS.get(current, ())
