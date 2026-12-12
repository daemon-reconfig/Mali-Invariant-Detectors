#!/usr/bin/env python3
"""SIBLING-PATH GUARD ASYMMETRY.

Two functions that implement the SAME operation -- fast/slow, SIMD/scalar,
optimized/reference, or one fork's rewrite of another's -- should enforce the
same preconditions. When one sibling validates a field and the other merely uses
it, the validating sibling is a built-in ORACLE: it asserts, in the project's own
code, that the check is necessary. No exploitability argument is needed to
justify looking.

This is the shape of CVE-2026-28920 (apple-zlib, Project Zero, Dec 2026): the
slow path inherited from upstream zlib enforces `win_distance <= state->whave`
and fails with "invalid distance too far back", while the optimized
AddOn/zopt_inffast.c fast path checked only the window bounds and never `whave`.
The fix restored the sibling's check. It is also the shape of CVE-2005-1849
(`if (type == LENS && ...)` -- the bound attached to one caller-type and not the
other) and of libwebp CVE-2023-4863 (a successor dropping a failsafe its
ancestor kept).

Two modes:

    guard_asymmetry.py <tree>                 siblings by name within one tree
    guard_asymmetry.py <treeA> <treeB> --fork same-named functions across trees

Fields are compared by their TAIL (`state->whave` and `s->whave` both become
`whave`) so that two implementations which name the state struct differently are
still comparable.

Last line carries the count, which runner.py parses.
"""
import io
import os
import re
import sys
from collections import defaultdict

# Markers that say "this function is an alternative implementation of X".
OPT_MARKERS = ("_fast", "fast_", "_slow", "slow_", "_simd", "_sse", "_sse2",
               "_avx", "_avx2", "_neon", "_scalar", "_generic", "_ref",
               "_opt", "opt_", "zopt_", "_c", "_asm", "_vec", "_chunked",
               "_inline", "_unrolled", "_tbl", "_table")

COND = re.compile(r"\b(?:if|while|for|switch)\s*\(")
# The bare ">" MUST NOT match the ">" inside a "->" arrow. Without the
# lookbehind every line containing a member access counted as a guard, so
# guarded == used for every function and the detector reported nothing.
CMP = re.compile(r"(?:<=|>=|==|!=|<|(?<!-)>)")
BOUNDED = re.compile(r"\b(?:min|max|min_t|max_t|MIN|MAX|clamp|clamp_t"
                     r"|WARN_ON|BUG_ON|likely|unlikely)\s*\(")
MEMBER = re.compile(r"\b([A-Za-z_]\w*)\s*(?:->|\.)\s*([A-Za-z_]\w*)"
                    r"(?:\s*(?:->|\.)\s*([A-Za-z_]\w*))?")
FUNC_SIG = re.compile(r"^[A-Za-z_][\w \t\*]*?\b(\w+)\s*\([^;]*$")
STATS = defaultdict(int)


def functions(lines):
    """(name, start, end) for each brace-balanced top-level function body."""
    i, n = 0, len(lines)
    while i < n:
        m = FUNC_SIG.match(lines[i])
        if m and not lines[i].lstrip().startswith(("#", "/", "*")):
            depth, j, opened = 0, i, False
            while j < n:
                depth += lines[j].count("{") - lines[j].count("}")
                if "{" in lines[j]:
                    opened = True
                if opened and depth <= 0:
                    break
                j += 1
            if opened and j - i >= 2:
                yield (m.group(1), i, min(j, n - 1))
                i = j + 1
                continue
        i += 1


def tail(expr_match):
    """`state->whave` -> 'whave';  `a->b->c` -> 'c'. Root names are discarded so
    that two implementations naming the state struct differently still compare."""
    g = [x for x in expr_match.groups() if x]
    return g[-1] if g else None


def paths(text):
    return {t for t in (tail(m) for m in MEMBER.finditer(text)) if t}


def condition_text(body):
    """Just the parts of the body that act as a guard: conditions, comparisons
    and bounding calls. A field named only in an assignment is NOT guarded."""
    out = []
    for ln in body:
        s = ln.strip()
        if s.startswith(("/*", "*", "//")):
            continue
        m = COND.search(s)
        if m:
            # Only the condition itself, not any body that shares the line.
            depth, k = 0, m.end() - 1
            while k < len(s):
                if s[k] == "(":
                    depth += 1
                elif s[k] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                k += 1
            out.append(s[m.end():k])
            continue
        if BOUNDED.search(s) or CMP.search(s):
            out.append(s)
    return "\n".join(out)


EXITS = ("return", "break", "goto", "= BAD", "mode = BAD", "msg =",
         "err =", "-EINVAL", "Z_DATA_ERROR", "WARN_ON", "BUG_ON")


def aliases(body):
    """local -> field, for `whave = state->whave;` style copies.

    Real decoders hoist state fields into locals at function entry and then
    guard the LOCAL. Matching only `x->y` made every such guard invisible, which
    had the detector claim upstream zlib's own inffast.c does not check `whave`
    when it plainly does (`if (op > whave)` on the hoisted copy).
    """
    out = {}
    for ln in body:
        s = ln.strip()
        if s.startswith(("/*", "*", "//", "#")) or "=" not in s:
            continue
        lhs, _, rhs = s.partition("=")
        if any(c in lhs for c in "<>!(["):
            continue
        li = _idents_g(lhs)
        ri = _idents_g(rhs)
        if len(li) >= 1 and ri and ("->" in rhs or "." in rhs):
            out[li[-1]] = ri[-1]
    return out


def _idents_g(s):
    out, cur = [], ""
    for c in s + " ":
        if c.isalnum() or c == "_":
            cur += c
        else:
            if cur and not cur[0].isdigit():
                out.append(cur)
            cur = ""
    return out


def validating_conditions(body):
    """Condition text of only those `if`s whose body errors out.

    A comparison is not automatically a check. apple-zlib computes
    `win_top = (state->whave >= win_size) && (state->wnext == 0) ? ... : ...`
    -- that mentions whave in a comparison but only SELECTS a value; nothing is
    rejected. Counting it as a guard is what hid CVE-2026-28920 from this
    detector. A guard must have a failure path that leaves or flags an error.
    """
    out = []
    for i, ln in enumerate(body):
        s = ln.strip()
        if s.startswith(("/*", "*", "//")):
            continue
        m = COND.search(s)
        if not m:
            if BOUNDED.search(s):
                out.append(s)
            continue
        depth, k = 0, m.end() - 1
        while k < len(s):
            if s[k] == "(":
                depth += 1
            elif s[k] == ")":
                depth -= 1
                if depth == 0:
                    break
            k += 1
        cond = s[m.end():k]
        window = " ".join(body[i:i + 7])
        if any(e in window for e in EXITS):
            out.append(cond)
    return "\n".join(out)


def profile(body):
    code = [l for l in body if not l.strip().startswith(("/*", "*", "//"))]
    al = aliases(body)
    used = paths("\n".join(code))
    guarded = paths(validating_conditions(body))
    # a guard written on a hoisted local counts for the field it was copied from
    for ln in validating_conditions(body).split("\n"):
        for ident in _idents_g(ln):
            if ident in al:
                guarded.add(al[ident])
    for ln in code:
        for ident in _idents_g(ln):
            if ident in al:
                used.add(al[ident])
    return guarded, used


def collect(root):
    """name -> (guarded, used, "file:line") for every function under root."""
    fns = {}
    if os.path.isfile(root):
        # The fixture gate hands a detector a SINGLE FILE, not a directory
        # (runner.py: run_one_file). os.walk() of a file yields nothing, which
        # reads as blindness rather than as a path error -- the gate said
        # "positive fixture produced 0 hit(s)" and suppressed the target.
        files = [(os.path.dirname(root) or ".", os.path.basename(root))]
    else:
        files = [(b, f) for b, _d, fs in os.walk(root) for f in fs]
    for base, f in files:
            if not f.endswith((".c", ".h")):
                continue
            p = os.path.join(base, f)
            lines = io.open(p, encoding="utf-8", errors="replace").read().split("\n")
            for nm, a, b in functions(lines):
                g, u = profile(lines[a:b + 1])
                rel = os.path.basename(p) if os.path.isfile(root) \
                          else os.path.relpath(p, root)
                # A LIST, not a single entry. Keying by name alone made a dict
                # overwrite discard every duplicate definition -- fatal here,
                # because a fork carrying several implementations of one function
                # is the whole point. On apple-zlib it kept the x86 assembly stub
                # in zlib/contrib/inflate86/ and silently dropped the optimized
                # AddOn/zopt_inffast.c, which is the one that matters.
                fns.setdefault(nm, []).append((g, u, "%s:%d" % (rel, a + 1)))
                STATS["functions"] += 1
    return fns


def stem(name):
    """Strip one optimization marker, longest first, so `inflate_fast` pairs
    with `inflate` and `zopt_inflate_fast` with `inflate_fast`."""
    for mk in sorted(OPT_MARKERS, key=len, reverse=True):
        if mk.startswith("_") and name.endswith(mk):
            return name[:-len(mk)]
        if mk.endswith("_") and name.startswith(mk):
            return name[len(mk):]
    return None


def pairs_within(fns):
    """(oracle_name, oracle_entry, subject_name, subject_entry) for each pair of
    definitions that look like alternative implementations of one operation."""
    for nm in sorted(fns):
        st = stem(nm)
        if not st:
            continue
        others = []
        if st in fns and st != nm:
            others = [(st, e) for e in fns[st]]
            STATS["pair:name-sibling"] += 1
        else:
            for o in sorted(fns):
                if o != nm and stem(o) == st and nm < o:
                    others += [(o, e) for e in fns[o]]
                    STATS["pair:marker-sibling"] += 1
        for oname, oentry in others:
            for sentry in fns[nm]:
                yield (oname, oentry, nm, sentry)


def report(rows):
    print("=" * 78)
    print("SIBLING-PATH GUARD ASYMMETRY  (one sibling validates, the other does not)")
    print("=" * 78)
    print("\n  ATTRIBUTION")
    for k in sorted(STATS):
        print("    %-26s %6d" % (k, STATS[k]))
    rows.sort(key=lambda r: (-len(r[2]), r[0]))
    print("\n  %d asymmetric pair(s)\n" % len(rows))
    for oracle, subject, fields, oloc, sloc in rows:
        print("  %s()  validates what  %s()  does not" % (oracle, subject))
        print("      oracle  : %s" % oloc)
        print("      subject : %s" % sloc)
        print("      unchecked in subject: %s" % ", ".join(sorted(fields)))
        print()
    print("%d candidate(s)" % len(rows))


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    flags = [a for a in sys.argv[1:] if a.startswith("--")]
    if not args:
        print(__doc__)
        return 2

    rows = []
    if "--fork" in flags and len(args) >= 2:
        a, b = collect(args[0]), collect(args[1])
        for nm in sorted(set(a) & set(b)):
            for ga, ua, la in a[nm]:
                for gb, ub, lb in b[nm]:
                    STATS["pair:fork"] += 1
                    miss = (ga & ub) - gb
                    if miss:
                        rows.append((nm + " [A]", nm + " [B]", miss, la, lb))
                    miss = (gb & ua) - ga
                    if miss:
                        rows.append((nm + " [B]", nm + " [A]", miss, lb, la))
    else:
        fns = collect(args[0])
        for oname, (go, uo, lo), sname, (gs, us, ls) in pairs_within(fns):
            miss = (go & us) - gs
            if miss:
                rows.append((oname, sname, miss, lo, ls))

    report(rows)
    return 0


if __name__ == "__main__":
    sys.exit(main())
