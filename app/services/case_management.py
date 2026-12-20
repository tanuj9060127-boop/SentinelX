import json
from pathlib import Path
from datetime import datetime, timezone
from uuid import uuid4


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = PROJECT_ROOT / "data"
CASE_FILE = DATA_DIR / "case_management.json"

VALID_STATUSES = {"Open", "In Progress", "Closed"}


def _now():
    return datetime.now(timezone.utc).isoformat()


def _read_cases():
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    if not CASE_FILE.exists():
        return {}

    try:
        with CASE_FILE.open("r", encoding="utf-8") as file:
            data = json.load(file)

        if not isinstance(data, dict):
            raise RuntimeError("Case management data must be a JSON object.")

        return data

    except json.JSONDecodeError as exc:
        raise RuntimeError(
            "Case management file contains invalid JSON."
        ) from exc


def _write_cases(cases):
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    temporary_file = CASE_FILE.with_suffix(".tmp")

    with temporary_file.open("w", encoding="utf-8") as file:
        json.dump(cases, file, indent=2)

    temporary_file.replace(CASE_FILE)


def _new_case(history_id):
    return {
        "history_id": history_id,
        "assigned_analyst": None,
        "status": "Open",
        "notes": [],
        "activity": [
            {
                "activity_id": str(uuid4()),
                "action": "case_created",
                "description": "Case management record created.",
                "timestamp": _now(),
            }
        ],
        "created_at": _now(),
        "updated_at": _now(),
    }


def get_case(history_id):
    cases = _read_cases()

    if history_id not in cases:
        return None

    return cases[history_id]


def get_or_create_case(history_id):
    cases = _read_cases()

    if history_id not in cases:
        cases[history_id] = _new_case(history_id)
        _write_cases(cases)

    return cases[history_id]


def update_case(history_id, assigned_analyst=None, status=None):
    cases = _read_cases()

    if history_id not in cases:
        cases[history_id] = _new_case(history_id)

    case = cases[history_id]

    if assigned_analyst is not None:
        analyst = assigned_analyst.strip()

        if not analyst:
            raise ValueError("Analyst name cannot be empty.")

        old_analyst = case["assigned_analyst"]
        case["assigned_analyst"] = analyst

        case["activity"].append({
            "activity_id": str(uuid4()),
            "action": "analyst_assigned",
            "description": f"Analyst assignment changed from {old_analyst or 'Unassigned'} to {analyst}.",
            "timestamp": _now(),
        })

    if status is not None:
        if status not in VALID_STATUSES:
            raise ValueError("Invalid case status.")

        old_status = case["status"]
        case["status"] = status

        if old_status != status:
            case["activity"].append({
                "activity_id": str(uuid4()),
                "action": "status_changed",
                "description": f"Status changed from {old_status} to {status}.",
                "timestamp": _now(),
            })

    case["updated_at"] = _now()
    _write_cases(cases)

    return case


def add_case_note(history_id, author, content):
    author = author.strip()
    content = content.strip()

    if not author:
        raise ValueError("Note author cannot be empty.")

    if not content:
        raise ValueError("Note content cannot be empty.")

    cases = _read_cases()

    if history_id not in cases:
        cases[history_id] = _new_case(history_id)

    case = cases[history_id]

    note = {
        "note_id": str(uuid4()),
        "author": author,
        "content": content,
        "created_at": _now(),
    }

    case["notes"].append(note)

    case["activity"].append({
        "activity_id": str(uuid4()),
        "action": "note_added",
        "description": f"Investigation note added by {author}.",
        "timestamp": _now(),
    })

    case["updated_at"] = _now()

    _write_cases(cases)

    return note
