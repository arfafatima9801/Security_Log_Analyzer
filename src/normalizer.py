
def normalize_record(record):
    """
    Convert one parser record tuple into a standard dictionary.
    """

    if len(record) != 5:
        raise ValueError("Record must contain exactly 5 fields.")

    timestamp, event_type, username, source_ip, message = record

    normalized_event = {
        "timestamp": timestamp,
        "source": "unknown",
        "event_type": event_type.upper(),
        "username": username,
        "source_ip": source_ip,
        "message": message or "No message available"
    }

    return normalized_event


def normalize_all(records):
    """
    Normalize all valid records returned by parser.py.
    """

    normalized_records = []

    for record in records:
        normalized_records.append(normalize_record(record))

    return normalized_records
