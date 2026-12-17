#!/usr/bin/env python3
"""Verify that bk/UPSTREAM.md's upstream src/ blob ledger is complete and matches HEAD.

Checks:
1. Every upstream src/ file listed in bk/UPSTREAM.md matches its recorded git blob SHA-1.
2. Every upstream src/ header included directly or transitively by bk/src/ (via -I../src,
   resolving bk/src/ first as the compiler does) is listed in the ledger.
"""

import hashlib
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BK_DIR = os.path.dirname(HERE)
ROOT_DIR = os.path.dirname(BK_DIR)
UPSTREAM_MD = os.path.join(BK_DIR, "UPSTREAM.md")
BK_SRC = os.path.join(BK_DIR, "src")
UP_SRC = os.path.join(ROOT_DIR, "src")
INC_RE = re.compile(r'^\s*#\s*include\s+"([^"]+)"', re.M)


def git_blob_sha1(path):
    with open(path, "rb") as f:
        data = f.read()
    header = ("blob %d\0" % len(data)).encode("ascii")
    return hashlib.sha1(header + data).hexdigest()


def collect_reused_upstream_headers():
    """Walk #include "..." from bk/src/ and transitively through ../src/."""
    reused = set()
    queue = []
    # 1. Direct includes from bk/src/**/* that resolve to ../src/ (not shadowed by bk/src/).
    for dirpath, _, filenames in os.walk(BK_SRC):
        for fn in filenames:
            if not fn.endswith((".c", ".h")):
                continue
            full = os.path.join(dirpath, fn)
            with open(full) as f:
                text = f.read()
            for inc in INC_RE.findall(text):
                if os.path.isfile(os.path.join(dirpath, inc)) or os.path.isfile(os.path.join(BK_SRC, inc)):
                    continue
                cand = os.path.normpath(os.path.join(UP_SRC, inc))
                if cand.startswith(UP_SRC + os.sep) and os.path.isfile(cand):
                    rel = os.path.relpath(cand, ROOT_DIR).replace(os.sep, "/")
                    if rel not in reused:
                        reused.add(rel)
                        queue.append(cand)
    # 2. Transitive includes from those upstream headers into ../src/ (not shadowed by bk/src/).
    while queue:
        cur = queue.pop()
        cur_dir = os.path.dirname(cur)
        with open(cur) as f:
            text = f.read()
        for inc in INC_RE.findall(text):
            if os.path.isfile(os.path.join(BK_SRC, inc)):
                continue
            for base in (cur_dir, UP_SRC):
                cand = os.path.normpath(os.path.join(base, inc))
                if cand.startswith(UP_SRC + os.sep) and os.path.isfile(cand):
                    rel = os.path.relpath(cand, ROOT_DIR).replace(os.sep, "/")
                    if rel not in reused:
                        reused.add(rel)
                        queue.append(cand)
                    break
    return reused


def main():
    with open(UPSTREAM_MD) as f:
        text = f.read()
    entries = re.findall(r"\|\s*`(src/[^`]+)`\s*\|\s*`([0-9a-f]{40})`\s*\|", text)
    if len(entries) < 40:
        print("FAIL: expected >= 40 ledger entries in %s, found %d" % (UPSTREAM_MD, len(entries)), file=sys.stderr)
        return 1
    errors = []
    recorded = set()
    for rel, want in entries:
        recorded.add(rel)
        full = os.path.join(ROOT_DIR, rel)
        if not os.path.isfile(full):
            errors.append("missing upstream file: %s" % rel)
            continue
        got = git_blob_sha1(full)
        if got != want:
            errors.append("%s: blob hash changed (recorded %s, current %s) -- review bk/ sync" % (rel, want, got))
    reused = collect_reused_upstream_headers()
    omitted = sorted(reused - recorded)
    for rel in omitted:
        errors.append("%s: reused directly/transitively by bk/src/ but missing from bk/UPSTREAM.md" % rel)
    if errors:
        for e in errors:
            print("FAIL:", e, file=sys.stderr)
        return 1
    print("check_upstream_sync: all %d upstream blob hashes match bk/UPSTREAM.md (%d reused headers verified)" % (
        len(entries), len(reused)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
