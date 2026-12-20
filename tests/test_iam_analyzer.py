from app.models.iam import PermissionRequest
from app.services.iam_analyzer import evaluate_policy


def test_explicit_deny_overrides_allow():
    policy = {"Statement": [
        {"Sid": "AllowAllS3", "Effect": "Allow", "Action": "s3:*", "Resource": "*"},
        {"Sid": "DenyWrites", "Effect": "Deny", "Action": "s3:PutObject", "Resource": "arn:aws:s3:::bucket/*"},
    ]}
    decisions, _ = evaluate_policy(policy, [
        PermissionRequest(action="s3:PutObject", resource="arn:aws:s3:::bucket/file.txt")
    ])
    assert decisions[0].decision == "explicit_deny"
    assert "DenyWrites" in decisions[0].matched_statements


def test_approved_policy_is_resource_scoped():
    policy = {"Statement": [
        {"Sid": "ReadManifest", "Effect": "Allow", "Action": "s3:GetObject",
         "Resource": "arn:aws:s3:::release/manifest.json"}
    ]}
    decisions, _ = evaluate_policy(policy, [
        PermissionRequest(action="s3:GetObject", resource="arn:aws:s3:::release/manifest.json"),
        PermissionRequest(action="s3:GetObject", resource="arn:aws:s3:::release/other.json"),
    ])
    assert [d.decision for d in decisions] == ["allowed", "not_covered"]


def test_condition_is_indeterminate_not_optimistically_allowed():
    policy = {"Statement": [{"Sid": "ConditionalRead", "Effect": "Allow",
        "Action": "s3:GetObject", "Resource": "*",
        "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-demo"}}}]}
    decisions, findings = evaluate_policy(policy, [
        PermissionRequest(action="s3:GetObject", resource="arn:aws:s3:::bucket/file")
    ])
    assert decisions[0].decision == "indeterminate"
    assert any(f.code == "IAM-CONDITION-REVIEW" for f in findings)


def test_demo_iam_endpoint_and_dashboard():
    from fastapi.testclient import TestClient
    from app.main import app
    client = TestClient(app)
    response = client.get("/api/v1/demo/iam-analysis?scenario=suspicious")
    assert response.status_code == 200
    data = response.json()
    assert data["scenario"] == "suspicious"
    assert any(x["decision"] == "explicit_deny" for x in data["decisions"])
    assert any(x["code"] == "IAM-WILDCARD-ALLOW" for x in data["findings"])
    page = client.get("/iam")
    assert page.status_code == 200
    assert "IAM Policy Explorer" in page.text


def test_resource_matching_is_case_sensitive():
    policy = {"Statement": [{"Sid": "CaseSensitiveResource", "Effect": "Allow",
        "Action": "s3:GetObject", "Resource": "arn:aws:s3:::CaseBucket/*"}]}
    decisions, _ = evaluate_policy(policy, [
        PermissionRequest(action="s3:GetObject", resource="arn:aws:s3:::CaseBucket/file"),
        PermissionRequest(action="s3:GetObject", resource="arn:aws:s3:::casebucket/file"),
    ])
    assert [d.decision for d in decisions] == ["allowed", "not_covered"]
