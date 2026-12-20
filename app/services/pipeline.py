from app.models.events import SecurityEvent
from app.services.detector import detect
from app.services.correlator import correlate


def analyze_events(events: list[SecurityEvent]):
    findings = detect(events)
    incidents = correlate(findings)
    return findings, incidents
