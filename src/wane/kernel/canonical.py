import json

MAX_INT = 2**63 - 1


class CanonicalError(ValueError):
    pass


def _check(o, path="$"):
    if o is None or isinstance(o, bool):
        return
    if isinstance(o, str):
        try:
            o.encode("utf-8")
        except UnicodeEncodeError:
            raise CanonicalError("string at %s is not valid UTF-8" % path) from None
        return
    if isinstance(o, int):
        if abs(o) > MAX_INT:
            raise CanonicalError("integer at %s is outside the allowed range" % path)
        return
    if isinstance(o, float):
        raise CanonicalError("floating-point value at %s is not allowed" % path)
    if isinstance(o, (list, tuple)):
        for i, v in enumerate(o):
            _check(v, "%s[%d]" % (path, i))
        return
    if isinstance(o, dict):
        for k, v in o.items():
            if not isinstance(k, str):
                raise CanonicalError("object key at %s is not a string" % path)
            _check(k, path)
            _check(v, "%s.%s" % (path, k))
        return
    raise CanonicalError("unsupported type %s at %s" % (type(o).__name__, path))


def canonical_bytes(obj) -> bytes:
    _check(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
