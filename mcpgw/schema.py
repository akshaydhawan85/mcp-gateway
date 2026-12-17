"""A small JSON Schema validator for tool arguments (the subset MCP tools actually use).

Supports type, enum, const, required, properties, additionalProperties (bool), items, min/max, minLength/maxLength,
minItems/maxItems, oneOf/anyOf. `pattern` and `$ref` are deliberately ignored (ReDoS and remote-fetch risk).
Unknown keywords are ignored, so a schema this does not understand never blocks a call by itself.
"""
MAX_DEPTH = 20
_TYPES = {"string": str, "boolean": bool, "object": dict, "array": list, "null": type(None)}


def _is_type(v, t):
    if t == "integer":
        return isinstance(v, int) and not isinstance(v, bool)
    if t == "number":
        return isinstance(v, (int, float)) and not isinstance(v, bool)
    return isinstance(v, _TYPES[t]) if t in _TYPES else True


def validate(value, schema, path="arguments", depth=0):
    """Return a list of human-readable problems (empty list = valid)."""
    if depth > MAX_DEPTH or not isinstance(schema, dict):
        return []
    errs = []
    t = schema.get("type")
    if t is not None:
        types = t if isinstance(t, list) else [t]
        if not any(_is_type(value, x) for x in types):
            return [f"{path}: expected {'/'.join(map(str, types))}, got {type(value).__name__}"]
    if "enum" in schema and value not in schema["enum"]:
        errs.append(f"{path}: must be one of {schema['enum']}")
    if "const" in schema and value != schema["const"]:
        errs.append(f"{path}: must equal {schema['const']!r}")
    for key, branch_ok in (("anyOf", any), ("oneOf", lambda xs: sum(xs) == 1)):
        if isinstance(schema.get(key), list):
            if not branch_ok([not validate(value, s, path, depth + 1) for s in schema[key]]):
                errs.append(f"{path}: does not match {key}")
    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errs.append(f"{path}: shorter than {schema['minLength']}")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errs.append(f"{path}: longer than {schema['maxLength']}")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errs.append(f"{path}: below minimum {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errs.append(f"{path}: above maximum {schema['maximum']}")
    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            errs.append(f"{path}: fewer than {schema['minItems']} items")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errs.append(f"{path}: more than {schema['maxItems']} items")
        if isinstance(schema.get("items"), dict):
            for i, item in enumerate(value):
                errs += validate(item, schema["items"], f"{path}[{i}]", depth + 1)
    if isinstance(value, dict):
        props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
        for name in schema.get("required", []) if isinstance(schema.get("required"), list) else []:
            if name not in value:
                errs.append(f"{path}: missing required '{name}'")
        for k, v in value.items():
            if k in props:
                errs += validate(v, props[k], f"{path}.{k}", depth + 1)
            elif schema.get("additionalProperties") is False:
                errs.append(f"{path}: unexpected property '{k}'")
    return errs
