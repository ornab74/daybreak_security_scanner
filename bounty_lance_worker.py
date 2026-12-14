#!/usr/bin/env python3
"""Isolated LanceDB operations so a native backend stall cannot freeze Daybreak."""
from __future__ import annotations

import json
import sys


def main() -> int:
    request = json.load(sys.stdin)
    import lancedb

    database = lancedb.connect(request["path"])
    action = request["action"]
    if action == "rebuild":
        if "memories" in database.table_names():
            database.drop_table("memories")
        rows = request.get("rows", [])
        if rows:
            database.create_table("memories", data=rows)
        result = {"count": len(rows)}
    elif action == "search":
        if "memories" not in database.table_names():
            result = {"rows": []}
        else:
            rows = database.open_table("memories").search(request["vector"]).limit(request["limit"]).to_list()
            result = {"rows": rows}
    elif action == "probe":
        result = {"ready": True, "tables": list(database.table_names())}
    else:
        raise ValueError("Unsupported LanceDB worker action.")
    json.dump(result, sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
