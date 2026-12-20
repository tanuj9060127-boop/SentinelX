# SentinelX — Cloud Security Investigation Platform

**Current Version: v0.6.0 | Python 3.11 | FastAPI**

SentinelX is a cloud-security investigation platform designed to help security analysts detect suspicious activity, correlate related security findings, investigate potential incidents, analyze IAM policy behavior, and manage investigation cases.

The project currently operates using synthetic security events and demonstration policies. It provides an end-to-end demonstration of a security investigation workflow without requiring access to a live AWS account.

## 1. Core Features

### v0.3 — Attack Relationship Graph
- Detects suspicious security events.
- Correlates findings associated with the same identity.
- Builds relationships between findings and security events.
- Visualizes suspicious activity through an attack relationship graph.

### v0.4 — IAM Permission Intelligence
- Browser-based IAM Policy Explorer.
- Action and resource matching with wildcard patterns.
- Explicit Deny precedence over matching Allow statements.
- Detection of broad wildcard permissions and sensitive actions.
- Conservative handling of unsupported policy constructs.

### v0.5 — Evidence-Based Threat Investigation
- Generates structured investigation reports.
- Provides incident risk assessments.
- Builds chronological event timelines.
- Distinguishes observed activity from inferred relationships.
- Identifies investigation gaps and recommends next steps.
- Saves investigation history for later retrieval.
- Identifies approval claims as unverified when independent verification is unavailable.

### v0.6 — Case Management System
- Creates cases from saved investigations.
- Assigns cases to analysts.
- Tracks case status:
  - Open
  - In Progress
  - Closed
- Supports investigation notes.
- Maintains case activity history.
- Provides a browser-based analyst dashboard.

## 2. Technology Stack

| Component | Technology |
|---|---|
| Programming language | Python 3.11 |
| Backend framework | FastAPI |
| API server | Uvicorn |
| Data validation | Pydantic |
| Testing | Pytest |
| Frontend | HTML, CSS, JavaScript |
| Data storage | JSON-based local storage |

## 3. Project Structure

```text
sentinelx/
│
├── app/
│   ├── main.py
│   ├── __init__.py
│   ├── iam_dashboard.html
│   ├── analyst_dashboard.html
│   │
│   ├── api/
│   │   ├── routes.py
│   │   └── __init__.py
│   │
│   ├── models/
│   │   ├── events.py
│   │   ├── iam.py
│   │   └── __init__.py
│   │
│   └── services/
│       ├── detector.py
│       ├── correlator.py
│       ├── pipeline.py
│       ├── demo_data.py
│       ├── attack_graph.py
│       ├── iam_analyzer.py
│       ├── iam_demo.py
│       ├── investigation_report.py
│       ├── investigation_storage.py
│       ├── case_management.py
│       └── __init__.py
│
├── data/
│   ├── investigation_history.json
│   └── case_management.json
│
├── tests/
│   ├── test_attack_graph.py
│   ├── test_detector.py
│   ├── test_correlator.py
│   ├── test_iam_analyzer.py
│   └── test_investigation_report.py
│
├── requirements.txt
├── README.md
└── .gitignore
```

## 4. Installation and Setup

### Requirements

- Python 3.11 or later
- Windows PowerShell
- Visual Studio Code (recommended)

### Step 1: Create a virtual environment

```powershell
python -m venv .venv
```

### Step 2: Activate the environment

```powershell
.venv\Scripts\Activate.ps1
```

If activation is blocked, use the virtual environment's Python executable directly.

### Step 3: Install dependencies

```powershell
python -m pip install -r requirements.txt
```

### Step 4: Start the application

Run the following command from the folder containing `app` and `requirements.txt`:

```powershell
python -m uvicorn app.main:app --reload
```

## 5. Access the Application

Once the server starts, open:

| Component | URL |
|---|---|
| Main Dashboard | http://127.0.0.1:8000/ |
| IAM Policy Explorer | http://127.0.0.1:8000/iam |
| Analyst Dashboard | http://127.0.0.1:8000/analyst |
| API Documentation | http://127.0.0.1:8000/docs |
| Health Check | http://127.0.0.1:8000/health |

## 6. API Endpoints

### Security Analysis

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/v1/demo/analyze` | Analyze synthetic security events |
| POST | `/api/v1/demo/approved-change` | Analyze a synthetic approved-change scenario |
| GET | `/api/v1/demo/attack-graph` | Retrieve the attack relationship graph |

### IAM Intelligence

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/demo/iam-analysis` | Analyze demonstration IAM policies |

Supported scenarios: `suspicious` and `approved`.

### Investigation Management

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/demo/investigation-report` | Generate an investigation report |
| POST | `/api/v1/demo/investigations` | Save an investigation |
| GET | `/api/v1/demo/investigations` | List saved investigations |
| GET | `/api/v1/demo/investigations/{history_id}` | Retrieve an investigation |

### Case Management

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/demo/investigations/{history_id}/case` | Retrieve case details |
| PATCH | `/api/v1/demo/investigations/{history_id}/case` | Update analyst assignment or status |
| POST | `/api/v1/demo/investigations/{history_id}/notes` | Add an investigation note |

## 7. Running Tests

Run the active automated test suite from the project root:

```powershell
python -m pytest tests -q --ignore=tests/test_attack_graph_pre_v060_backup.py
```

The tests cover:

- Security event detection.
- Incident correlation.
- Attack relationship graph generation.
- IAM policy evaluation.
- Explicit Deny precedence.
- Resource scoping.
- Conservative handling of unsupported IAM constructs.
- Investigation report generation.
- Evidence classification.
- Approval verification limitations.

## 8. Security Scope and Limitations

SentinelX is currently a local demonstration platform.

Important limitations:

- Security events and IAM policies are synthetic.
- No live AWS account or CloudTrail integration is connected.
- IAM evaluation covers only a limited subset of identity-based policies.
- Investigation correlation is heuristic and does not establish causation.
- Approval metadata is not independently verified.
- Local JSON files are used for persistence.
- Case assignment and analyst notes are not protected by authentication.
- No automated containment or remediation is performed.

The application should not be treated as a production cloud-security monitoring or authorization system.

## 9. Future Development

Potential next milestones include:

1. Read-only AWS CloudTrail ingestion.
2. Retrieval and versioning of actual IAM policies.
3. Validation against AWS IAM Access Analyzer and the IAM policy simulator.
4. Persistent database storage.
5. Analyst authentication and role-based access control.
6. Improved audit integrity and investigation traceability.
7. Independent testing of approval, authorization, and rollback controls.

Automated containment should remain out of scope until the required security and operational controls have been independently designed and tested.

---

**SentinelX — From Security Event Detection to Evidence-Based Investigation.**