import hashlib

from app.models.events import Finding, Incident
from app.services.detector import severity_for_score


CORRELATION_WINDOW_MINUTES = 30


def correlate(findings: list[Finding]) -> list[Incident]:
    """
    Group findings by account and actor within a fixed 30-minute window.

    Each group is anchored to its earliest finding.
    This is an investigation aid, not proof of malicious activity.
    """

    identity_groups = {}

    for finding in findings:
        key = (finding.account_id, finding.actor)
        identity_groups.setdefault(key, []).append(finding)

    incidents = []

    for (account_id, actor), identity_findings in identity_groups.items():

        identity_findings.sort(key=lambda f: f.first_seen)

        groups = []
        current_group = []
        window_start = None

        for finding in identity_findings:

            if not current_group:
                current_group = [finding]
                window_start = finding.first_seen
                continue

            elapsed = finding.first_seen - window_start

            if elapsed <= __import__("datetime").timedelta(
                minutes=CORRELATION_WINDOW_MINUTES
            ):
                current_group.append(finding)
            else:
                groups.append(current_group)
                current_group = [finding]
                window_start = finding.first_seen

        if current_group:
            groups.append(current_group)

        for group in groups:

            evidence_ids = list(dict.fromkeys(
                event_id
                for finding in group
                for event_id in finding.evidence_event_ids
            ))

            max_score = max(f.risk_score for f in group)

            bonus = min(15, max(0, (len(group) - 1) * 5))
            score = min(100, max_score + bonus)

            seed = (
                account_id
                + actor
                + "|".join(sorted(f.finding_id for f in group))
            )

            incident_id = (
                "INC-" + hashlib.sha1(seed.encode()).hexdigest()[:8].upper()
            )

            factors = [
                f"{f.rule_id}: {f.title} (score {f.risk_score}/100)"
                for f in group
            ]

            if len(group) > 1:
                factors.append(
                    f"Correlation bonus: +{bonus} for {len(group)} related findings"
                )

            if all(
                any("approved-change marker" in x for x in f.risk_factors)
                for f in group
            ):
                factors.append(
                    "Approval marker present; independently verify the ticket "
                    "in an authorized change-management system"
                )

            incidents.append(Incident(
                incident_id=incident_id,
                title="Related identity and resource activity requires investigation",
                severity=severity_for_score(score),
                summary=(
                    f"{len(group)} finding(s) were associated with identity "
                    f"'{actor}' in account {account_id}. "
                    "Correlation is an investigation lead, not proof of malicious activity."
                ),
                actor=actor,
                account_id=account_id,
                finding_ids=[f.finding_id for f in group],
                evidence_event_ids=evidence_ids,
                timeline=sorted({f.first_seen for f in group}),
                recommended_next_steps=[
                    "Verify the identity owner and whether the activity was expected.",
                    "Validate the change-ticket reference with the organization's change system.",
                    "Review CloudTrail records, policy diffs and the resource access context.",
                    "Check whether the activity falls within the approved maintenance window.",
                    "Require a security administrator to approve any containment action.",
                ],
                risk_score=score,
                confidence=round(
                    sum(f.confidence for f in group) / len(group), 2
                ),
                risk_factors=factors,
            ))

    return incidents