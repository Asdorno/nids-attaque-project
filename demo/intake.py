"""Build labeled, inert documents for the lab's Logstash HTTP intake."""

SQL_TYPES = {
    "error-based": "Error-based",
    "union-based": "Union-based",
    "boolean-based": "Boolean-based",
    "time-based": "Time-based",
    "out-of-band": "Out-of-band",
    "second-order": "Second-order",
}

SCENARIOS = {"http": "Benign HTTP", "sql": "Synthetic SQL injection alerts"}


def sql_document(category, path, timestamp):
    return {
        "nids_source": "university-nids",
        "nids": {
            "action": "alert",
            "classification": "suspicious",
            "synthetic": True,
            "detectors": ["sqli-demo"],
            "reasons": [f"synthetic_{category}"],
            "sql_category": category,
            "capture_timestamp": timestamp,
            "path": path,
        },
    }
