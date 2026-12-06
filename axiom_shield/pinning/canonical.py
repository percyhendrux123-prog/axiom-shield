"""Canonical UTF-8 JSON for version 1 of the pin format."""
import hashlib
import json
import math


def normalize(value):
    if isinstance(value, dict):
        if any(not isinstance(k, str) for k in value):
            raise TypeError("JSON object keys must be strings")
        return {k: normalize(v) for k, v in value.items()}
    if isinstance(value, list):
        return [normalize(v) for v in value]
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite JSON number")
        return int(value) if value.is_integer() else value
    if value is None or isinstance(value, (str, int)):
        return value
    raise TypeError("Not a JSON value")


def canonical(value):
    return json.dumps(normalize(value), sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def fingerprint(value):
    return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()


def server_fingerprint(tools):
    return fingerprint([[name, tools[name]["fingerprint"]] for name in sorted(tools)])
