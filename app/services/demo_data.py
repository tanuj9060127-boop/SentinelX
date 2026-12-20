from datetime import datetime, timedelta, timezone
from app.models.events import SecurityEvent


def _event(event_id, now, minutes_ago, event_name, actor, source_ip,
           outcome="success", resource_id=None, metadata=None):
    return SecurityEvent(
        event_id=event_id,
        timestamp=now - timedelta(minutes=minutes_ago),
        account_id="111122223333",
        region="ap-south-1",
        actor=actor,
        source_ip=source_ip,
        event_name=event_name,
        outcome=outcome,
        resource_id=resource_id,
        metadata=metadata or {},
    )


def build_demo_events() -> list[SecurityEvent]:
    """Fabricated suspicious sequence; TEST-NET address is documentation-only."""
    now = datetime.now(timezone.utc)
    actor = "developer-role-demo"
    ip = "198.51.100.24"
    return [
        _event("evt-001", now, 12, "ConsoleLogin", actor, ip, "failure",
               metadata={"scenario": "synthetic suspicious sequence"}),
        _event("evt-002", now, 8, "CreateAccessKey", actor, ip,
               metadata={"scenario": "synthetic suspicious sequence"}),
        _event("evt-003", now, 5, "PutUserPolicy", actor, ip,
               metadata={"scenario": "synthetic suspicious sequence"}),
        _event("evt-004", now, 2, "GetObject", actor, ip,
               resource_id="s3://demo-sensitive-bucket/customer-export.csv",
               metadata={"data_sensitivity": "high"}),
    ]


def build_approved_change_events() -> list[SecurityEvent]:
    """Fabricated approved maintenance; approval is a demo marker, not verified."""
    now = datetime.now(timezone.utc)
    actor = "platform-admin-demo"
    ip = "203.0.113.10"  # documentation-only TEST-NET address
    approved = {
        "approved_change": True,
        "change_ticket": "CHG-DEMO-1042",
        "change_owner": "platform-team",
    }
    return [
        _event("ok-001", now, 6, "CreateAccessKey", actor, ip,
               metadata={**approved, "purpose": "scheduled key rotation"}),
        _event("ok-002", now, 4, "PutUserPolicy", actor, ip,
               metadata={**approved, "purpose": "approved deployment permission"}),
        _event("ok-003", now, 2, "GetObject", actor, ip,
               resource_id="s3://demo-release-bucket/release-manifest.json",
               metadata={"data_sensitivity": "low", **approved}),
    ]
