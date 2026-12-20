import json
from pathlib import Path
from uuid import uuid4
from datetime import datetime, timezone


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = PROJECT_ROOT / "data"
HISTORY_FILE = DATA_DIR / "investigation_history.json"


def _read_history():
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    if not HISTORY_FILE.exists():
        return []

    try:
        with HISTORY_FILE.open("r", encoding="utf-8") as file:
            return json.load(file)
    except json.JSONDecodeError:
        raise RuntimeError("Investigation history file contains invalid JSON.")


def save_investigation(scenario: str, report: dict) -> dict:
    history = _read_history()

    record = {
        "history_id": str(uuid4()),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "scenario": scenario,
        "incident_id": report["incident"]["incident_id"],
        "risk_score": report["incident"]["risk_score"],
        "severity": report["incident"]["severity"],
        "status": report["incident"]["status"],
        "report": report,
    }

    history.insert(0, record)

    DATA_DIR.mkdir(parents=True, exist_ok=True)

    temporary_file = HISTORY_FILE.with_suffix(".tmp")

    with temporary_file.open("w", encoding="utf-8") as file:
        json.dump(history, file, indent=2, default=str)

    temporary_file.replace(HISTORY_FILE)

    return record


def list_investigations() -> list[dict]:
    return [
        {
            key: record[key]
            for key in (
                "history_id",
                "created_at",
                "scenario",
                "incident_id",
                "risk_score",
                "severity",
                "status",
            )
        }
        for record in _read_history()
    ]


def get_investigation(history_id: str):
    for record in _read_history():
        if record["history_id"] == history_id:
            return record

    return None
