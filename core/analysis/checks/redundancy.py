"""FW-006: Redundant/Duplicate Rule detection."""

from core.analysis.matching import RuleMatch, compile_rule, rulebases
from core.analysis.registry import check
from core.models import Finding, SecurityPolicy, Session


@check(
    id="FW-006",
    severity="low",
    title="Redundant Rule",
    description="Rule is an exact duplicate of another rule in the policy.",
    category="operational",
    references=[
        "RFC 2196 - Section 3.3.2: Rules should be reviewed for redundancy",
    ],
)
def check_redundancy(session: Session) -> list[Finding]:
    findings = []
    for rules in rulebases(session.security_policies).values():
        seen: dict[tuple[RuleMatch, str], SecurityPolicy] = {}
        for policy in rules:
            if not policy.enabled:
                continue
            key = (compile_rule(policy), policy.action)
            first = seen.get(key)
            if first is None:
                seen[key] = policy
                continue
            findings.append(
                Finding(
                    description=(
                        f"Rule '{policy.name or policy.id}' at position {policy.position} "
                        f"is an exact duplicate of '{first.name or first.id}' "
                        f"at position {first.position} (same traffic match and action)."
                    ),
                    entity_id=policy.id,
                    entity_type="security_policy",
                    related_entity_ids=[first.id],
                )
            )
    return findings
