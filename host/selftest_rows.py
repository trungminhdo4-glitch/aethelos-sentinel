"""Validate the complete guest report before emitting any host evidence rows."""
import json
import sys


def render(rows, status):
    expected = {f"F{i}" for i in range(1, 9)}
    if not isinstance(rows, list) or len(rows) != len(expected):
        raise ValueError("expected eight selftest rows")
    lines = []
    failed = False
    for row in rows:
        if not isinstance(row, dict) or row.get("id") not in expected:
            raise ValueError("missing, duplicate or unknown selftest id")
        expected.remove(row["id"])
        if row.get("result") not in ("PASS", "FAIL"):
            raise ValueError("unknown selftest verdict")
        if any(type(row.get(key)) is not int for key in ("exit", "exit_after")):
            raise ValueError("missing numeric selftest status")
        fields = [row[key] for key in ("id", "severity", "exit", "exit_after", "result", "desc")]
        for field in (fields[1], fields[5]):
            if not isinstance(field, str) or not field or not field.isprintable():
                raise ValueError("invalid selftest text")
        lines.append("\t".join(map(str, fields)))
        failed |= row["result"] == "FAIL"
    if status != int(failed):
        raise ValueError("guest exit disagrees with selftest verdicts")
    return "\n".join(lines)


if __name__ == "__main__":
    try:
        print(render(json.load(sys.stdin), int(sys.argv[1])))
    except (ValueError, KeyError, TypeError) as error:
        sys.exit(f"invalid selftest report: {error}")
