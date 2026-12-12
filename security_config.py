"""Process-only secret configuration. Never include supplied values in errors."""
import os


def required_secret(name: str, minimum: int = 1) -> str:
    value = os.environ.get(name, "")
    if (len(value) < minimum or not value.isascii() or not value.isprintable()
            or any(c.isspace() for c in value)):
        raise RuntimeError(f"Missing or invalid configuration: {name}")
    return value
