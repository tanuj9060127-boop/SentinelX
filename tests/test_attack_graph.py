from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_health_reports_v040():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["version"] == "0.6.0"


def test_suspicious_graph_contains_evidence_relationships():
    response = client.get("/api/v1/demo/attack-graph?scenario=suspicious")
    assert response.status_code == 200
    data = response.json()
    assert data["scenario"] == "suspicious"
    assert data["summary"]["nodes"] > 0
    assert data["summary"]["edges"] > 0
    relationships = {edge["relationship"] for edge in data["edges"]}
    assert "PERFORMED_EVENT" in relationships
    assert "RECORDED_POLICY_CHANGE" in relationships
    assert "ACCESSED_RESOURCE" in relationships
    assert "SUPPORTS_FINDING" in relationships
    assert "GROUPED_IN_INCIDENT" in relationships


def test_approved_graph_discloses_demo_approval_limitation():
    response = client.get("/api/v1/demo/attack-graph?scenario=approved")
    assert response.status_code == 200
    data = response.json()
    assert data["scenario"] == "approved"
    assert any("not independently verified" in item for item in data["limitations"])


def test_graph_does_not_claim_policy_grants_resource_access():
    response = client.get("/api/v1/demo/attack-graph?scenario=suspicious")
    data = response.json()
    relationships = {edge["relationship"] for edge in data["edges"]}
    assert "GRANTS_ACCESS_TO" not in relationships
