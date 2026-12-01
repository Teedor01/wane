from dataclasses import dataclass
from typing import Callable, Optional

from wane.kernel.policy import Policy


def _int(v, name):
    if type(v) is not int:
        raise TypeError("%s must be an integer (got %s)" % (name, type(v).__name__))
    return v


def level_due(policy: Policy, anchor: int, now: int) -> str:
    """The level due at `now` for a schedule anchored at `anchor` (both integer seconds)."""
    _int(anchor, "anchor")
    _int(now, "now")
    due = policy.level_names[0]
    for name in policy.level_names:
        if now >= anchor + policy.offset(name):
            due = name
    return due


def next_level(policy: Policy, level: str) -> Optional[str]:
    i = policy.index(level)
    names = policy.level_names
    return names[i + 1] if i + 1 < len(names) else None


def effective_anchor(policy: Policy, target_level: str, restoration_time: int) -> int:
    """After a restoration to `target_level` at `restoration_time`, the schedule continues from that level.

    Decision recorded in docs/IMPLEMENTATION_NOTES.md: restoring re-anchors the schedule so that
    level_due(effective_anchor, restoration_time) == target_level and later levels fall due after the same
    spacing as in the signed ladder.
    """
    return _int(restoration_time, "restoration_time") - policy.offset(target_level)


def check_decay_transition(policy: Policy, eff_anchor: int, from_level: str, to_level: str, due_time: int, effective_time: int) -> list:
    errors = []
    for name in (from_level, to_level):
        if not isinstance(name, str) or not policy.has_level(name):
            errors.append("unknown level %r" % (name,))
    if errors:
        return errors
    if next_level(policy, from_level) != to_level:
        errors.append("to_level is not the next level after from_level")
        return errors
    if due_time != eff_anchor + policy.offset(to_level):
        errors.append("due time %d does not match the schedule (due at %d)" % (due_time, eff_anchor + policy.offset(to_level)))
    if effective_time < due_time:
        errors.append("transition took effect before it is due (%d < %d)" % (effective_time, due_time))
    return errors


def check_restoration(policy: Policy, from_level: str, target_level: str) -> list:
    errors = []
    for name in (from_level, target_level):
        if not isinstance(name, str) or not policy.has_level(name):
            errors.append("unknown level %r" % (name,))
    if errors:
        return errors
    if policy.index(target_level) >= policy.index(from_level):
        errors.append("target level %s is not more powerful than the current level %s" % (target_level, from_level))
    if policy.index(target_level) < policy.index(policy.restoration_ceiling):
        errors.append("target level %s is above the restoration ceiling %s" % (target_level, policy.restoration_ceiling))
    return errors


@dataclass(frozen=True)
class Decision:
    accept: bool
    reasons: tuple


def decide(policy: Policy, level: str, attrs: dict, reader: Optional[Callable[[str], None]] = None) -> Decision:
    """Accept or refuse a request at `level`. Reads limits only through policy.limits(), so every read is observable."""
    lim = policy.limits(level, reader)
    reasons = []
    min_amount = policy.per_action.get("min_amount")
    if min_amount is not None:
        amt = attrs.get("amount")
        if type(amt) is not int or amt < min_amount:
            reasons.append("min_amount: amount must be an integer >= %d" % min_amount)
    dims = policy.dimensions
    for name in sorted(dims):
        spec = dims[name]
        attr = attrs.get(spec["applies_to"])
        if spec["applies_to"] not in attrs:
            reasons.append("%s: missing attribute %s" % (name, spec["applies_to"]))
        elif spec["type"] == "max":
            if type(attr) is not int:
                reasons.append("%s: attribute %s must be an integer" % (name, spec["applies_to"]))
            elif attr > lim[name]:
                reasons.append("%s: %d exceeds the limit %d" % (name, attr, lim[name]))
        else:
            if not isinstance(attr, str):
                reasons.append("%s: attribute %s must be a string" % (name, spec["applies_to"]))
            elif attr not in lim[name]:
                reasons.append("%s: %r is not permitted at this level" % (name, attr))
    return Decision(accept=not reasons, reasons=tuple(reasons))
