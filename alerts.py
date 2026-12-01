from datetime import datetime, timezone
import json

def create_alert(flow_id, flow, result):
    timestamp = datetime.now(timezone.utc).isoformat()

    return {
        "timestamp": timestamp,
        "flow_id": flow_id,
        "event_type": "suspected_intrusion",
        "prediction": result["prediction"],
        "attack_score": result["attack_score"],
        "features": flow
    }
    


def write_alert(alert):
    with open("alerts.jsonl", "a", encoding="utf-8") as file:
        file.write(json.dumps(alert) + "\n")