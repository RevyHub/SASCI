from brain.storage import load_json
from brain.logs.logger import log

TYPES = {"str": str, "int": int, "float": float, "list": list, "dict": dict, "bool": bool}


def load_blueprint(path):
    """Missing or empty blueprint -> {} (validates anything) instead of crashing."""
    return load_json(path, {})


def _type_ok(value, type_name):
    expected = TYPES.get(type_name)
    if expected is None:
        return True
    if isinstance(value, bool):          # True/False are ints in Python - don't allow them as numbers
        return type_name == "bool"
    if type_name == "float":             # 1 is a fine confidence value
        return isinstance(value, (int, float))
    return isinstance(value, expected)


def validate(data, blueprint):
    for field in blueprint.get("required_fields", []):
        if field not in data:
            log(f"Missing required field: {field}", "WARN")
            return False
    for field, type_name in blueprint.get("field_types", {}).items():
        if field in data and not _type_ok(data[field], type_name):
            log(f"{field} must be {type_name}", "WARN")
            return False
    limits = blueprint.get("confidence_range")
    if limits and "confidence" in data:
        value = data["confidence"]
        if not isinstance(value, (int, float)) or not limits["min"] <= value <= limits["max"]:
            log(f"Confidence must be between {limits['min']} and {limits['max']}", "WARN")
            return False
    return True
