import re


def to_snake_case(value: str) -> str:
    """Normalize resource/action identifiers into strict singleton snake_case."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    # Split camelCase / PascalCase boundaries (e.g. ProjectRecords -> Project_Records, APIKey -> API_Key)
    step1 = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", raw)
    step2 = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", step1)
    # Replace non-alphanumeric separators with underscores and collapse repeats
    cleaned = re.sub(r"[^a-zA-Z0-9]+", "_", step2).lower()
    return re.sub(r"_+", "_", cleaned).strip("_")


def normalize_permission_name(value: str) -> str:
    """Normalize permission names into strict resource:action snake_case."""
    raw = str(value or "").strip()
    if ":" not in raw:
        return to_snake_case(raw)
    res_part, act_part = raw.split(":", 1)
    res = to_snake_case(res_part)
    act = to_snake_case(act_part)
    if res and act:
        return f"{res}:{act}"
    return to_snake_case(raw)


def is_snake_case_identifier(value: str) -> bool:
    return bool(re.fullmatch(r"[a-z][a-z0-9_]{0,63}", value))
