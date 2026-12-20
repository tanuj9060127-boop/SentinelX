from collections import defaultdict
import hashlib
from app.models.events import SecurityEvent, Finding

SEVERITY_BASE = {"low": 15, "medium": 35, "high": 60, "critical": 80}


def severity_for_score(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 35:
        return "medium"
    return "low"


def detect(events: list[SecurityEvent]) -> list[Finding]:
    """Explainable starter heuristics; findings are investigation leads, not verdicts."""
    by_actor = defaultdict(list)
    for event in events:
        by_actor[(event.account_id, event.actor)].append(event)

    findings: list[Finding] = []
    for (account_id, actor), actor_events in by_actor.items():
        actor_events.sort(key=lambda e: e.timestamp)
        failed_logins = [e for e in actor_events if e.event_name == "ConsoleLogin" and e.outcome == "failure"]
        if failed_logins:
            findings.append(_finding(
                "F-LOGIN-001", "Failed console sign-in activity", "medium",
                "At least one failed console sign-in occurred. A single failure is weak evidence and should be reviewed in context.",
                failed_logins, actor, account_id, confidence=0.45,
                factors=["Failed console sign-in observed", "A single failure alone is not proof of compromise"]
            ))

        credential_events = [e for e in actor_events if e.event_name == "CreateAccessKey"]
        if credential_events:
            findings.append(_finding(
                "F-CRED-001", "Access-key creation requires review", "high",
                "A new access key was created. Verify the owner, purpose, rotation record and change approval.",
                credential_events, actor, account_id, confidence=0.65,
                factors=["Access-key creation observed", "Authorization context must be verified"]
            ))

        policy_events = [e for e in actor_events if e.event_name in {"PutUserPolicy", "AttachUserPolicy"}]
        if policy_events:
            findings.append(_finding(
                "F-IAM-001", "IAM permission change requires review", "high",
                "An IAM policy change occurred. Review the policy diff, privilege impact and change approval.",
                policy_events, actor, account_id, confidence=0.70,
                factors=["IAM policy mutation observed", "Policy contents and approval status are not yet validated"]
            ))

        data_events = [
            e for e in actor_events
            if e.event_name in {"GetObject", "GetObjectAttributes"}
        ]

        permission_change_events = credential_events + policy_events

        relevant_pairs = [
            (change_event, data_event)
            for change_event in permission_change_events
            for data_event in data_events
            if data_event.timestamp > change_event.timestamp
        ]

        if relevant_pairs:
            evidence_by_id = {}

            for change_event, data_event in relevant_pairs:
                evidence_by_id[change_event.event_id] = change_event
                evidence_by_id[data_event.event_id] = data_event

            evidence = list(evidence_by_id.values())

            findings.append(_finding(
                "F-DATA-001",
                "Data access followed identity or permission changes",
                "critical",
                "Object access occurred after a credential or permission change "
                "for the same identity. Temporal order alone does not establish causation.",
                evidence,
                actor,
                account_id,
                confidence=0.78,
                factors=[
                    "Credential or permission change observed",
                    "Object access occurred later",
                    "Same account and actor link the events"
                ]
            ))
    return findings


def _finding(
    rule_id,
    title,
    severity,
    explanation,
    evidence,
    actor,
    account_id,
    confidence,
    factors,
):
    ordered = sorted(evidence, key=lambda e: e.timestamp)

    seed = rule_id + ":" + ",".join(
        e.event_id for e in ordered
    )

    finding_id = "f-" + hashlib.sha1(
        seed.encode()
    ).hexdigest()[:10]

    # Risk is calculated independently of approval metadata.
    score = SEVERITY_BASE[severity]

    adjusted_factors = list(factors)

    # Approval claims are recorded but never treated as verified.
    approval_claims = [
        e for e in ordered
        if e.metadata.get("approved_change") is True
        and e.metadata.get("change_ticket")
    ]

    if approval_claims:
        adjusted_factors.append(
            "Approval claim present; change ticket requires independent verification. "
            "No risk reduction applied."
        )

    return Finding(
        finding_id=finding_id,
        rule_id=rule_id,
        title=title,
        severity=severity_for_score(score),
        explanation=explanation,
        evidence_event_ids=[
            e.event_id for e in ordered
        ],
        actor=actor,
        account_id=account_id,
        first_seen=ordered[0].timestamp,
        last_seen=ordered[-1].timestamp,
        risk_score=score,
        confidence=confidence,
        risk_factors=adjusted_factors,
    )