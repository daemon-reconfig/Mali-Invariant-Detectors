#!/usr/bin/env python3
"""Fixture-gated detector runner.

A detector only gets to report on a real target after it has proved, on the
same run, that it fires on planted positives written in the target language's
idiom and stays silent on planted negatives. Otherwise its result on the target
is suppressed and reported as MISCALIBRATED.

This exists because a zero from a blind probe is indistinguishable from a zero
from a clean codebase, and on 2026-10-29 two of four detectors turned out to be
blind to Linux idiom after returning a confident 0 on Mali kbase.

    python3 runner.py <target-root> [<target-root> ...]
    python3 runner.py --only granule_divergence <target-root>
    python3 runner.py --profile <target-root>      # idiom profile only

Exit status: 0 if every detector that ran was validated, 1 otherwise.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

# Detectors live beside this runner. (Was "/..", from an older layout where
# the probes sat in the arm/ root; that stale path made every gate fail with
# "positive fixture did not parse" - a path error masquerading as blindness.)
ARM = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.dirname(os.path.abspath(__file__)) + "/fixtures"

# detector -> minimum number of hits its positive fixture must produce
DETECTORS = {
    "granule_divergence": 2,
    "reject_then_use": 2,
    "cond_init_uncond_free": 1,
    "false_premise": 1,
    "va_freed_census": 2,
    "latch_without_pin": 2,
    "lock_discipline_divergence": 2,
    "sidewall_taint": 6,
    "cached_ptr_across_free": 2,
    "guard_asymmetry": 2,
}

COUNT = re.compile(r'(\d+)\s+(?:candidate|divergence|site)')
NONE = re.compile(r'no file converts|^\s*0\s')


def run(det, *roots):
    """Run one detector, return (count, raw_output).

    Roots are passed through untouched; callers that want to scan a single file
    must use run_one_file(), because the detectors os.walk() their roots and a
    file path walks to nothing.
    """
    cmd = [sys.executable, os.path.join(ARM, det + ".py")] + list(roots)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
    except subprocess.TimeoutExpired:
        return None, "TIMEOUT"
    out = (p.stdout or "") + (p.stderr or "")
    if "Traceback" in out:
        return None, out
    tail = out.strip().split("\n")[-1]
    m = COUNT.search(tail)
    if m:
        return int(m.group(1)), out
    if NONE.search(tail):
        return 0, out
    return None, out


def run_one_file(det, path):
    """Scan exactly one file by isolating it in its own directory.

    The detectors enumerate sources with os.walk(), so os.walk("x.c") yields
    nothing and a file argument silently scans zero files -- which reads as a
    clean result instead of a non-run.
    """
    tmp = tempfile.mkdtemp(prefix="detfix_")
    try:
        dst = os.path.join(tmp, os.path.basename(path))
        shutil.copyfile(path, dst)
        return run(det, tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def gate(det):
    """Return (ok, detail) after running the positive and negative fixtures."""
    need = DETECTORS[det]
    pos_f = os.path.join(FIX, det + ".pos.c")
    neg_f = os.path.join(FIX, det + ".neg.c")
    for f in (pos_f, neg_f):
        if not os.path.exists(f):
            return False, "missing fixture %s" % os.path.basename(f)

    npos, opos = run_one_file(det, pos_f)
    if npos is None:
        return False, "positive fixture did not parse:\n" + opos[-400:]
    if npos < need:
        return False, ("BLIND: positive fixture produced %d hit(s), need >= %d "
                       "-- the probe cannot express this idiom" % (npos, need))

    nneg, oneg = run_one_file(det, neg_f)
    if nneg is None:
        return False, "negative fixture did not parse:\n" + oneg[-400:]
    if nneg != 0:
        return False, ("NOISY: negative fixture produced %d hit(s), need 0 "
                       "-- the probe flags correct code" % nneg)

    return True, "positives %d/%d, negatives 0" % (npos, need)


# Idiom families worth knowing about before trusting any scan. Each entry is
# (label, [tokens]); the profile counts files in the target using each token and
# reports whether the detector source even mentions it.
IDIOMS = [
    ("alloc",        ["kzalloc", "kmalloc", "vmalloc", "kcalloc", "calloc", "malloc"]),
    ("free",         ["kfree", "vfree", "kvfree", "free("]),
    ("list-insert",  ["list_add", "list_add_tail", "hlist_add_head",
                      "SLIST_INSERT_HEAD", "TAILQ_INSERT_TAIL"]),
    ("round-up",     ["PFN_UP", "DIV_ROUND_UP", "PAGE_ALIGN", "ROUNDUP_DIV",
                      "ROUNDUP", "round_up", "align_up"]),
    ("round-down",   ["PFN_DOWN", ">> PAGE_SHIFT", "/ PAGE_SIZE",
                      "/ SMALL_PAGE_SIZE"]),
]


def profile(roots):
    files = []
    for r in roots:
        if os.path.isfile(r):
            files.append(r)
            continue
        for dp, _, fn in os.walk(r):
            for f in fn:
                if f.endswith((".c", ".h")):
                    files.append(os.path.join(dp, f))
    text = {}
    for f in files:
        try:
            with open(f, "r", errors="replace") as fh:
                text[f] = fh.read()
        except OSError:
            pass

    det_src = {}
    for d in DETECTORS:
        try:
            det_src[d] = open(os.path.join(ARM, d + ".py"), errors="replace").read()
        except OSError:
            det_src[d] = ""

    print("idiom profile over %d file(s)" % len(text))
    print("-" * 72)
    for label, toks in IDIOMS:
        for t in toks:
            n = sum(1 for s in text.values() if t in s)
            if not n:
                continue
            # Substring search over detector source is only a HINT: a regex
            # alternation such as list_(?:...|add|add_tail) never contains the
            # literal "list_add", so absence here does not prove blindness.
            # The fixture gate is the authoritative test.
            seen = [d for d in sorted(DETECTORS) if t in det_src[d]]
            print("  %-12s %-20s %4d file(s)   source-mentions: %s"
                  % (label, t, n, ", ".join(seen) if seen else "none (hint only)"))
    print("-" * 72)
    print("source-mentions is a TEXT HINT only (regex alternations hide tokens).")
    print("The fixture gate below is the authoritative check for blindness.")


def main(argv):
    only = None
    if "--only" in argv:
        i = argv.index("--only")
        only = argv[i + 1]
        del argv[i:i + 2]
    prof_only = "--profile" in argv
    if prof_only:
        argv.remove("--profile")
    roots = argv
    if not roots:
        print(__doc__)
        return 2

    profile(roots)
    if prof_only:
        return 0

    dets = [only] if only else sorted(DETECTORS)
    failed = 0
    for det in dets:
        print("\n" + "=" * 72)
        print("## %s" % det)
        print("=" * 72)
        ok, detail = gate(det)
        if not ok:
            print("  GATE FAILED -- %s" % detail)
            print("  >> target result SUPPRESSED. Fix the probe, then re-run.")
            failed += 1
            continue
        print("  gate passed (%s)" % detail)
        n, out = run(det, *roots)
        if n is None:
            print("  target run failed:\n" + out[-400:])
            failed += 1
            continue
        print("  VALIDATED result on target: %d hit(s)" % n)
        if n:
            body = out.split("=" * 72, 1)[-1] if "=" * 72 in out else out
            print(body.rstrip()[:4000])
    print("\n" + "=" * 72)
    print("%d detector(s) ran, %d suppressed" % (len(dets), failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
