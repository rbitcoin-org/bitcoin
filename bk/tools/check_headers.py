#!/usr/bin/env python3
"""Verify parity and consistency across bk/include/bk383*.h and bk511*.h.

Checks:
1. All 9 public headers exist for both bk383 and bk511.
2. Stripping comments, every bk383*.h declaration matches its bk511*.h twin
   after curve-parameter substitution (names, byte lengths, struct sizes,
   and Schnorr extraparams magic).
3. Documented prime/curve constants in bk*_ellswift.h match tools/gen_curve.py.
4. No C++ // comments and no comment lines > 80 chars (excluding unbreakable
   hex order constants).
"""

import difflib
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BK_DIR = os.path.dirname(HERE)
INC_DIR = os.path.join(BK_DIR, "include")

sys.path.insert(0, HERE)
import reference as ref  # noqa: E402

SUFFIXES = [
    ".h",
    "_preallocated.h",
    "_ecdh.h",
    "_recovery.h",
    "_extrakeys.h",
    "_schnorrsig.h",
    "_musig.h",
    "_ellswift.h",
    "_silentpayments.h",
]


def strip_comments(text):
    return re.sub(r"/\*.*?\*/", "", text, flags=re.S)


def normalize_383_to_511(code):
    # Single-pass regex substitution prevents cascading replacements (e.g. 97 in rfc6979).
    code = code.replace("BK383", "BK511").replace("bk383", "bk511")
    code = code.replace("0xb3, 0x83", "0xb5, 0x11")
    size_map = {
        "276": "356",
        "196": "260",
        "149": "197",
        "145": "193",
        "144": "192",
        "102": "135",
        "100": "132",
        "97": "129",
        "96": "128",
        "52": "68",
        "49": "65",
        "48": "64",
    }
    pattern = re.compile(r"(?<![0-9])(" + "|".join(size_map.keys()) + r")(?![0-9])")
    code = pattern.sub(lambda m: size_map[m.group(1)], code)
    # Strip leading/trailing whitespace on each non-empty line for comparison
    # (note: comments are stripped above, so prose wording is not diffed here).
    return "\n".join(line.strip() for line in code.splitlines() if line.strip())


def check_style(path, text):
    errors = []
    for idx, line in enumerate(text.splitlines(), 1):
        if "//" in line and "https://" not in line and "http://" not in line:
            errors.append("%s:%d: C++ // comment forbidden in C89 header" % (path, idx))
        if len(line) > 80 and (line.lstrip().startswith("*") or line.lstrip().startswith("/*")):
            # Allow unbreakable hex curve-order constants (0x3FFF...).
            if not re.match(r"^\s*\*\s+0x[0-9A-Fa-f]{64,},?$", line):
                errors.append("%s:%d: comment exceeds 80 chars (%d)" % (path, idx, len(line)))
    return errors


def check_ellswift_constants():
    errors = []
    for cname, curve in [("bk383", ref.BK383), ("bk511", ref.BK511)]:
        p = curve.p
        bits = curve.bits
        b_val = curve.b
        c_val = (1 << bits) - p
        beta = curve.beta
        big_c = (2 * beta + 1) % p
        path = os.path.join(INC_DIR, "%s_ellswift.h" % cname)
        with open(path) as f:
            text = f.read()
        expected_p = "p = 2^%d - %d, b = %d" % (bits, c_val, b_val)
        if expected_p not in text:
            errors.append("%s: missing expected prime/b spec %r" % (path, expected_p))
        # Match full hex literals spanning anchored `* <hex>` continuation lines.
        hex_chunks = re.findall(r"0x[0-9a-fA-F]+(?:\n\s*\*\s+[0-9a-fA-F]+)*", text)
        parsed = set()
        for h in hex_chunks:
            digits = re.sub(r"[^0-9a-fA-F]", "", h.replace("0x", ""))
            if len(digits) >= 90:
                parsed.add(int(digits, 16))
        if beta not in parsed:
            errors.append("%s: documented beta does not match reference.py" % path)
        if big_c not in parsed:
            errors.append("%s: documented C = 2*beta+1 mod p does not match reference.py" % path)
    return errors


def declared_api_symbols(cname):
    """Extract all BK{383,511}_API symbol names declared across all 9 public headers."""
    prefix = cname.upper() + "_API"
    sym_re = re.compile(r"\b(" + cname + r"_[a-zA-Z0-9_]+)\s*(?:\(|;)")
    syms = set()
    for suf in SUFFIXES:
        path = os.path.join(INC_DIR, cname + suf)
        with open(path) as f:
            code = strip_comments(f.read())
        # Collapse multi-line declarations starting with BK{383,511}_API up to ';'.
        for m in re.finditer(r"\b" + prefix + r"\b[^;]*;", code, flags=re.S):
            decl = m.group(0)
            # Match function/object name immediately preceding '(' or ';'.
            sm = sym_re.search(decl)
            if sm:
                syms.add(sm.group(1))
    return syms


def check_archive_exports(nm_bin, lib383, lib511):
    """Verify every declared public symbol is exported and no unexpected globals exist."""
    errors = []
    for cname, lib in [("bk383", lib383), ("bk511", lib511)]:
        res = subprocess.run([nm_bin, "-g", "--defined-only", lib],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if res.returncode != 0:
            errors.append("%s failed on %s: %s" % (nm_bin, lib, res.stderr.strip()))
            continue
        exported = set()
        for line in res.stdout.splitlines():
            parts = line.split()
            if len(parts) < 3:
                continue
            sym_type, sym_name = parts[-2], parts[-1]
            if len(sym_type) != 1 or not ("A" <= sym_type <= "Z"):
                continue
            # Strip optional leading '_' (Mach-O / 32-bit COFF) and ignore PE-COFF / i686 thunks.
            if sym_name.startswith(".refptr.") or "__x86.get_pc_thunk." in sym_name:
                continue
            norm = sym_name[1:] if sym_name.startswith("_" + cname + "_") else sym_name
            if not norm.startswith(cname + "_"):
                errors.append("%s: unexpected global symbol %s (%s)" % (lib, sym_name, sym_type))
            else:
                exported.add(norm)
        declared = declared_api_symbols(cname)
        # Precomputed table arrays have hidden visibility (SECP256K1_LOCAL_VAR)
        # in shared libs and external linkage across archive members in static libs.
        internal_tables = {
            cname + "_pre_g",
            cname + "_pre_g_split",
            cname + "_ecmult_gen_prec_table",
        }
        missing = sorted(declared - exported)
        extra = sorted(exported - declared - internal_tables)
        if missing:
            errors.append("%s: missing declared API symbols: %s" % (lib, ", ".join(missing)))
        if extra:
            errors.append("%s: exported symbols not declared in public headers: %s" % (lib, ", ".join(extra)))
    return errors


def main():
    errors = []
    for suf in SUFFIXES:
        p383 = os.path.join(INC_DIR, "bk383" + suf)
        p511 = os.path.join(INC_DIR, "bk511" + suf)
        texts = {}
        for p in (p383, p511):
            if not os.path.exists(p):
                errors.append("Missing header: %s" % p)
                continue
            with open(p) as f:
                texts[p] = f.read()
            errors.extend(check_style(p, texts[p]))
        if p383 in texts and p511 in texts:
            c383 = normalize_383_to_511(strip_comments(texts[p383]))
            c511 = "\n".join(line.strip() for line in strip_comments(texts[p511]).splitlines() if line.strip())
            if c383 != c511:
                diff = "\n".join(difflib.unified_diff(c383.splitlines(), c511.splitlines(), p383, p511, n=1, lineterm=""))
                errors.append("API declaration mismatch between %s and %s:\n%s" % (p383, p511, diff))
    errors.extend(check_ellswift_constants())
    if len(sys.argv) == 5 and sys.argv[1] == "--check-exports":
        errors.extend(check_archive_exports(sys.argv[2], sys.argv[3], sys.argv[4]))
    elif len(sys.argv) > 1:
        print("Usage: check_headers.py [--check-exports <nm> <libbk383.a> <libbk511.a>]", file=sys.stderr)
        return 2
    if errors:
        for e in errors:
            print("FAIL:", e, file=sys.stderr)
        return 1
    print("check_headers: all %d public headers consistent and clean" % (len(SUFFIXES) * 2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
