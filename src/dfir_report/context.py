"""Read small, local business context files before creating any output."""

import json
from pathlib import Path
import stat
import unicodedata

from .ingest import reparse


MAX_CONTEXT_BYTES = 16 * 1024
FIELDS = ("machine_label", "owner_role", "business_function", "data_held", "criticality", "org_name")


class ContextError(ValueError):
    pass


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ContextError(f"--context key {ascii(key)} is repeated.")
        result[key] = value
    return result


def read_context(path):
    if path is None:
        return {}
    absolute = Path.cwd() / path
    try:
        if any(reparse(part) for part in (*reversed(absolute.parents), absolute)):
            raise ContextError("--context must be a local file without links or reparse points.")
        if not stat.S_ISREG(path.stat().st_mode):
            raise ContextError("--context must be a regular file.")
        with path.open("rb") as stream:
            content = stream.read(MAX_CONTEXT_BYTES + 1)
    except OSError:
        raise ContextError("--context file could not be read.") from None
    if len(content) > MAX_CONTEXT_BYTES:
        raise ContextError("--context exceeds 16 KiB.")
    try:
        values = json.loads(content.decode("utf-8"), object_pairs_hook=unique_object)
    except UnicodeDecodeError:
        raise ContextError("--context must be UTF-8.") from None
    except json.JSONDecodeError as error:
        raise ContextError(f"--context invalid JSON at line {error.lineno}, column {error.colno}.") from None
    except ContextError:
        raise
    except (ValueError, RecursionError):
        raise ContextError("--context invalid JSON.") from None
    if not isinstance(values, dict):
        raise ContextError("--context must contain a JSON object with named keys.")
    for key, value in values.items():
        field = f"--context key {ascii(key)}"
        if key not in FIELDS:
            raise ContextError(f"{field} is unknown.")
        if not isinstance(value, str):
            raise ContextError(f"{field} must be a string.")
        if len(value) > 200:
            raise ContextError(f"{field} exceeds 200 characters.")
        if any(unicodedata.category(char) in {"Cc", "Cf", "Cs", "Zl", "Zp"} for char in value):
            raise ContextError(f"{field} contains a control character or invalid Unicode.")
        if key == "criticality" and value not in {"low", "medium", "high", "critical"}:
            raise ContextError(f"{field} must be low, medium, high or critical.")
    return values
