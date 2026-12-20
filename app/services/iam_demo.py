from app.models.iam import PermissionRequest

SUSPICIOUS_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Sid": "BroadDataAccess", "Effect": "Allow",
         "Action": ["s3:GetObject", "s3:PutObject"], "Resource": "*"},
        {"Sid": "CredentialAdmin", "Effect": "Allow",
         "Action": "iam:CreateAccessKey", "Resource": "*"},
        {"Sid": "BlockSensitiveWrites", "Effect": "Deny",
         "Action": "s3:PutObject", "Resource": "arn:aws:s3:::demo-sensitive-bucket/*"}
    ]
}

APPROVED_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Sid": "ReadReleaseManifest", "Effect": "Allow",
         "Action": "s3:GetObject",
         "Resource": "arn:aws:s3:::demo-release-bucket/release-manifest.json"},
        {"Sid": "DenyReleaseWrites", "Effect": "Deny",
         "Action": "s3:PutObject", "Resource": "arn:aws:s3:::demo-release-bucket/*"}
    ]
}

REQUESTS = [
    PermissionRequest(action="s3:GetObject", resource="arn:aws:s3:::demo-sensitive-bucket/customer-export.csv"),
    PermissionRequest(action="s3:PutObject", resource="arn:aws:s3:::demo-sensitive-bucket/customer-export.csv"),
    PermissionRequest(action="iam:CreateAccessKey", resource="arn:aws:iam::111122223333:user/demo-user"),
    PermissionRequest(action="s3:GetObject", resource="arn:aws:s3:::demo-release-bucket/release-manifest.json"),
    PermissionRequest(action="s3:PutObject", resource="arn:aws:s3:::demo-release-bucket/release-manifest.json"),
]

def get_demo_policy(scenario: str):
    if scenario == "suspicious":
        return "DeveloperAttachedPolicy-Demo", SUSPICIOUS_POLICY
    return "ReleaseReadOnlyPolicy-Demo", APPROVED_POLICY
