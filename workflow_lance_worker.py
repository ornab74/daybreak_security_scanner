#!/usr/bin/env python3
"""Isolated LanceDB worker for opaque workflow IDs and keyed vectors only."""
from __future__ import annotations

import json
import os
import sys


def main() -> int:
    request = json.load(sys.stdin)
    import lancedb
    path = request["path"]
    os.makedirs(path, mode=0o700, exist_ok=True)
    database = lancedb.connect(path)
    action = request["action"]
    if action == "rebuild":
        rows = request["rows"]
        if any(set(row) != {"id", "vector"} for row in rows):
            raise ValueError("Workflow index accepts only ID and vector.")
        if "workflows" in database.table_names():
            database.drop_table("workflows")
        if rows:
            database.create_table("workflows", data=rows)
        response = {"count": len(rows)}
    elif action == "search":
        if "workflows" not in database.table_names():
            response = {"rows": []}
        else:
            rows = database.open_table("workflows").search(request["vector"]).limit(request["limit"]).to_list()
            response = {"rows": [{"id": row["id"], "_distance": row.get("_distance", 2.0)} for row in rows]}
    else:
        raise ValueError("Unsupported workflow index action.")
    json.dump(response, sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
