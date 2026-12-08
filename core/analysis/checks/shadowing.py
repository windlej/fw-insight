"""FW-005 / FW-007: shadowed rules.

A rule is shadowed when an earlier, enabled rule in the same rulebase matches
every packet it would match: under first-match evaluation the later rule can
never fire.

- FW-005: the covering rule has the same action. Traffic is handled the same
  way, so the later rule is dead weight (cleanup).
- FW-007: the covering rule has a different action. The later rule's intent is
  silently overridden, which is usually a real policy bug.

Exact duplicates are reported by FW-006 instead and skipped here.
"""

from __future__ import annotations

from core.analysis.matching import RuleMatch, compile_rule, rulebases
from core.analysis.registry import check
from core.models import Finding, SecurityPolicy, Session

_REFS = ["RFC 2196 - Section 3.3.2: Rule ordering should be reviewed for conflicts"]


def _label(p: SecurityPolicy) -> str:
    return f"'{p.name or p.id}' at position {p.position}"


def find_shadowing(
    session: Session,
) -> list[tuple[SecurityPolicy, SecurityPolicy, bool]]:
    """Return (shadowed, covering, same_action) for every shadowed enabled rule.

    Cached per session so FW-005 and FW-007 share one pass.
    """
    cached = session.analysis_cache.get("shadowing")
    if cached is not None:
        return cached

    results: list[tuple[SecurityPolicy, SecurityPolicy, bool]] = []
    for rules in rulebases(session.security_policies).values():
        active = [p for p in rules if p.enabled]
        compiled: list[RuleMatch] = [compile_rule(p) for p in active]
        # Prefilter on the bounding range of source and destination: a covering
        # rule's hull must enclose the covered rule's hull. This cuts the
        # quadratic pair scan to a handful of exact checks per rule.
        hulls = [(m.src.hull, m.dst.hull) for m in compiled]

        for j in range(1, len(active)):
            (sl, sh), (dl, dh) = hulls[j]
            mj = compiled[j]
            for i in range(j):
                (esl, esh), (edl, edh) = hulls[i]
                if esl > sl or esh < sh or edl > dl or edh < dh:
                    continue
                mi = compiled[i]
                if not mi.contains(mj):
                    continue
                same_action = active[i].action == active[j].action
                if same_action and mi == mj:
                    break  # exact duplicate: FW-006's job
                results.append((active[j], active[i], same_action))
                break

    session.analysis_cache["shadowing"] = results
    return results


@check(
    id="FW-005",
    severity="low",
    title="Shadowed Rule (Redundant)",
    description=(
        "Rule can never match because an earlier rule with the same action "
        "covers all of its traffic."
    ),
    category="operational",
    references=_REFS,
)
def check_shadowing(session: Session) -> list[Finding]:
    return [
        Finding(
            description=(
                f"Rule {_label(later)} can never match: {_label(earlier)} matches all of the same "
                f"traffic first with the same action ({earlier.action}). It can likely be removed."
            ),
            entity_id=later.id,
            entity_type="security_policy",
            related_entity_ids=[earlier.id],
        )
        for later, earlier, same in find_shadowing(session)
        if same
    ]


@check(
    id="FW-007",
    severity="medium",
    title="Shadowed Rule (Conflicting Action)",
    description=(
        "Rule can never match because an earlier rule with a different action "
        "covers all of its traffic."
    ),
    category="security",
    references=_REFS,
)
def check_conflicting_shadow(session: Session) -> list[Finding]:
    return [
        Finding(
            description=(
                f"Rule {_label(later)} ({later.action}) never takes effect: {_label(earlier)} "
                f"matches all of the same traffic first and applies '{earlier.action}' instead. "
                f"Reorder the rules or remove the dead one."
            ),
            entity_id=later.id,
            entity_type="security_policy",
            related_entity_ids=[earlier.id],
        )
        for later, earlier, same in find_shadowing(session)
        if not same
    ]
