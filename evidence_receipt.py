"""Create and check offline integrity receipts for existing Daybreak artifacts."""

import argparse
import hashlib
import json
import sys
import os
from pathlib import Path


BLOCK = 1024 * 1024
PAGE = 12


def show_page(artifacts, page):
    color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    total = sum(len(item["blocks"]) for item in artifacts.values())
    pages = max(1, (total + PAGE - 1) // PAGE)
    if page < 1 or page > pages:
        raise ValueError(f"choose a page from 1 to {pages}")
    print(f"Page {page}/{pages}   File       Block   Bytes     SHA-256 prefix")
    index = 0
    for role, item in artifacts.items():
        for number, digest in enumerate(item["blocks"]):
            if index // PAGE == page - 1:
                size = min(BLOCK, item["bytes"] - number * BLOCK)
                line = f"           {role:<10} {number+1:>5}   {size:>7}   {digest[:16]}"
                if color:
                    code = {"report": 36, "tests": 32, "review": 35}[role]
                    line = f"\033[{code}m{line}\033[0m"
                print(line)
            index += 1
    if not total:
        print("All supplied files are empty.")


def fingerprint(path):
    if not path.is_file():
        raise ValueError("expected a regular file")
    digest = hashlib.sha256()
    size = 0
    blocks = []
    with path.open("rb") as stream:
        while chunk := stream.read(BLOCK):
            blocks.append(hashlib.sha256(chunk).hexdigest())
            digest.update(chunk)
            size += len(chunk)
    return {"blocks": blocks, "bytes": size, "sha256": digest.hexdigest()}


def receipt(report, tests=None, review=None):
    paths = {"report": report, "tests": tests, "review": review}
    artifacts = {key: fingerprint(path) for key, path in paths.items() if path is not None}
    return {"schema": "daybreak.receipt.v1", "artifacts": artifacts}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("create", "check"))
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--tests", type=Path, help="existing test results")
    parser.add_argument("--review", type=Path, help="existing review notes")
    parser.add_argument("--page", type=int, help="show a page of checked 1 MiB blocks")
    args = parser.parse_args(argv)
    if args.page is not None and args.action != "check":
        parser.error("--page requires check")
    try:
        current = receipt(args.report, args.tests, args.review)
        encoded = (json.dumps(current, indent=2, sort_keys=True) + "\n").encode()
        if args.action == "create":
            with args.receipt.open("xb") as stream:
                stream.write(encoded)
            return 0
        # Compare the exact canonical receipt, including its schema and role set.
        if not args.receipt.is_file():
            raise ValueError("expected an existing receipt file")
        with args.receipt.open("rb") as stream:
            if stream.read(len(encoded) + 1) != encoded:
                print("Receipt mismatch. Check the receipt and all supplied files.", file=sys.stderr)
                return 1
        if args.page is not None:
            show_page(current["artifacts"], args.page)
    except FileExistsError:
        print("Receipt already exists. Choose a new file.", file=sys.stderr)
        return 2
    except (OSError, ValueError) as error:
        print(f"Cannot process evidence: {error}", file=sys.stderr)
        return 2
    print("All supplied files match the receipt.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
