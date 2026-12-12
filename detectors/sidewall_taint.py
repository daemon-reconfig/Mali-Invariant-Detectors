#!/usr/bin/env python3
"""sidewall_taint.py - attacker-WRITABLE MEMORY as a taint source, to a sink.

THE SIDEWALL
------------
fn_map's entry classes are CONTROL FLOW from a syscall: ioctl, fops, vm, irq,
work, shrink, sysfs. For a GPU driver that is half the picture. A large class of
input arrives as MEMORY:

  * pages shared with userspace and permanently mapped into the kernel
    (`queue->user_io_addr`: the CSF queue input page, user-writable BY DESIGN),
  * regions whose GPU VA userspace supplied, then vmapped (`kbase_vmap*`),
  * memory the GPU writes while running the attacker's own shaders
    (chunk headers and heap context: `->map.addr`, `gpu_va_map.addr`),
  * the firmware output pages (`kbase_csf_firmware_*_output`).

The kernel reads decisions out of that memory. No control-flow entry class
covers it, so every such read looks like an internal detail and both grep-based
review and call-graph reachability show nothing.

WHY A TOOL
----------
The r52p0 sidewall pass opened five candidates by hand and closed all five. The
conclusion recorded then: stop probing hypothesis by hypothesis; taint the
values read from these sites and report only where one reaches an INDEX, SIZE,
LOOP BOUND, FREE or POINTER ARITHMETIC, with guard status attached, so there is
one ranked list to work. This is that tool.

TWO PASSES
----------
Pass 1 seeds taint at the sources and propagates within each function, recording
every call that passes a tainted value as argument N. Pass 2 re-runs with those
(callee, N) parameters seeded as tainted. Intraprocedural-only analysis found 1
flow on r56p0 while taint demonstrably propagated 14 times -- because the real
pattern is read-then-pass-to-helper.

It generates leads. It does not claim bugs.

Usage: python3 -I sidewall_taint.py <root> [--all] [--src=NAME]
"""
import os
import re
import sys
from collections import defaultdict


def strip_comments(s):
    s = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), s, flags=re.S)
    return re.sub(r"//[^\n]*", "", s)


PTR_SOURCES = {
    "user_io_page": re.compile(r"\buser_io_addr\b"),
    "vmap_user_region": re.compile(r"\bkbase_vmap(?:_reg|_prot)?\s*\("),
    "gpu_written_hdr": re.compile(r"(?:->|\.)(?:map|gpu_va_map|buf_desc_map)\.addr\b"),
}
VAL_SOURCES = {
    "fw_output": re.compile(r"\bkbase_csf_firmware_(?:cs|csg|global)_output\s*\("),
}

TYPEWORD = (r"(?:const|struct|unsigned|signed|static|volatile|u8|u16|u32|u64"
            r"|s8|s16|s32|s64|int|long|short|char|void|bool|size_t|dma_addr_t"
            r"|phys_addr_t)")
ASSIGN = re.compile(r"^\s*(?:" + TYPEWORD + r"\b[\w \t\*]*?)?\b(\w+)\s*=\s*([^;]+);")
ARITH_OK = re.compile(r"^[\w\s\+\-\*/%&|\^~<>()\[\]\.!,\?:]*$")
FUNC_OPEN = re.compile(r"^[A-Za-z_][\w \t\*]*\b\w+\s*\(")
CLOSE = re.compile(r"^\}\s*$")
CALLX = re.compile(r"\b([a-z_]\w*)\s*\(([^;]*)\)")

NOT_CALL = frozenset(("if", "for", "while", "switch", "return", "sizeof", "do",
                      "else", "likely", "unlikely", "WARN_ON", "WARN", "BUG_ON"))

SINK_ALLOC = ("kmalloc", "kzalloc", "kcalloc", "kmalloc_array", "vmalloc",
              "vzalloc", "krealloc", "kvmalloc", "kbase_mem_pool_alloc_pages")
SINK_COPY = ("memcpy", "memmove", "memset", "copy_from_user", "copy_to_user",
             "strncpy", "strlcpy", "__memcpy")
SINK_FREE = ("kfree", "kvfree", "vfree", "kfree_sensitive")

# The left-hand side of an assignment, i.e. everything before the first `=`
# that is not part of ==, !=, <=, >=, +=, -=, &=, |=, ^=, *=, /=, %=, <<=, >>=.
# A tainted value reaching a STORE is the only sink class that can corrupt
# memory; INDEX/COPY-LEN/ALLOC-SIZE above can all bottom out at a read, and a
# read on this surface prints to dmesg, which an unprivileged app cannot see.
LHS = re.compile(r"^([^=;]*?)(?<![=!<>+\-&|^*/%])=(?!=)")


def store_kind(line, v):
    """Classify a WRITE whose destination is influenced by tainted value `v`.

    Returns "STORE-INDEX" when v indexes the destination, "STORE-PTR" when v
    is itself dereferenced as the destination, else None. Only the LHS is
    examined: `x = buf[v]` is a read of buf and must not be reported here.
    """
    m = LHS.match(line)
    if not m:
        return None
    lhs = m.group(1)
    if not re.search(r"\b" + v + r"\b", lhs):
        return None
    # A DECLARATION is not a store. `u64 *p = ...` has `*p` on the left, but
    # that asterisk is a pointer declarator, not a dereference -- reading it as
    # one reported every taint SOURCE line as its own STORE-PTR sink.
    if re.match(r"^\s*(?:" + TYPEWORD + r"\b[\w \t]*)+[\t *]*" + v + r"\s*$", lhs):
        return None
    # v used as the destination pointer itself: *v = , v->f = , v[i] =
    if re.search(r"\*\s*\(?\s*" + v + r"\b", lhs) or \
       re.search(r"\b" + v + r"\s*(?:->|\[)", lhs):
        return "STORE-PTR"
    # v appears inside the subscript of the destination: dst[... v ...] =
    for sub in re.findall(r"\[([^]]*)\]", lhs):
        if re.search(r"\b" + v + r"\b", sub):
            return "STORE-INDEX"
    return None

STATS = defaultdict(int)


def functions(lines):
    i, n = 0, len(lines)
    while i < n:
        if lines[i] and lines[i][0] not in " \t#}/*" and FUNC_OPEN.match(lines[i]):
            j, seen = i, False
            while j < n:
                if "{" in lines[j]:
                    seen = True
                if seen and CLOSE.match(lines[j]):
                    break
                j += 1
            if seen and j < n:
                m = re.search(r"(\w+)\s*\(", lines[i])
                yield (m.group(1) if m else "?", i, j)
                i = j + 1
                continue
        i += 1


def params_of(sig):
    """Parameter names, in order, from a (possibly multi-line) signature."""
    try:
        inner = sig[sig.index("(") + 1:sig.rindex(")")]
    except ValueError:
        return []
    names, depth, cur = [], 0, ""
    for ch in inner:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch == "," and depth == 0:
            names.append(cur)
            cur = ""
        else:
            cur += ch
    names.append(cur)
    out = []
    for a in names:
        m = re.findall(r"(\w+)", a.replace("[]", ""))
        out.append(m[-1] if m else "")
    return out


def split_args(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    out.append(cur)
    return out


def analyse(rel, lines, out, seeds, newseeds, defined):
    for fname, a, b in functions(lines):
        body = lines[a:b + 1]
        defined.add(fname)
        tainted_ptr, tainted_val = {}, {}

        # a parameter marked tainted by pass 1
        sig = " ".join(body[:4])
        pnames = params_of(sig)
        for idx, pn in enumerate(pnames):
            if (fname, idx) in seeds and pn:
                tainted_val[pn] = (seeds[(fname, idx)], 0)

        for off, l in enumerate(body):
            for sname, rx in PTR_SOURCES.items():
                if rx.search(l):
                    STATS["site:" + sname] += 1
                    m = ASSIGN.match(l)
                    if m and rx.search(m.group(2)):
                        tainted_ptr[m.group(1)] = (sname, off)
                        STATS["bound:" + sname] += 1
            for sname, rx in VAL_SOURCES.items():
                if rx.search(l):
                    STATS["site:" + sname] += 1
                    m = ASSIGN.match(l)
                    if m:
                        tainted_val[m.group(1)] = (sname, off)
                        STATS["bound:" + sname] += 1
            m = ASSIGN.match(l)
            if m:
                lhs, rhs = m.group(1), m.group(2)
                for v, (sname, soff) in list(tainted_ptr.items()):
                    if re.search(r"\*\s*" + v + r"\b|\b" + v + r"\s*\[|\b" + v + r"\s*->", rhs):
                        tainted_val[lhs] = (sname, off)
                        STATS["read:" + sname] += 1
                for v, (sname, soff) in list(tainted_val.items()):
                    if v != lhs and re.search(r"\b" + v + r"\b", rhs) and ARITH_OK.match(rhs):
                        tainted_val.setdefault(lhs, (sname, off))

            # pass a tainted value to a function -> seed that parameter
            for cm in CALLX.finditer(l):
                callee, argstr = cm.group(1), cm.group(2)
                if callee in NOT_CALL or callee == fname:
                    continue
                for i, arg in enumerate(split_args(argstr)):
                    for v, (sname, soff) in tainted_val.items():
                        if re.search(r"\b" + v + r"\b", arg):
                            if (callee, i) not in newseeds:
                                newseeds[(callee, i)] = sname
                                STATS["hop:" + sname] += 1

        if not tainted_val:
            continue

        for off, l in enumerate(body):
            for v, (sname, soff) in tainted_val.items():
                if off < soff or not re.search(r"\b" + v + r"\b", l):
                    continue
                ls = re.sub(r"sizeof\s*\([^)]*\)", "SZ", l)
                kind = store_kind(ls, v)
                if kind:
                    pass
                elif (re.search(r"\w+\s*\[[^]]*\b" + v + r"\b[^]]*\]", ls)
                        and not re.search(r"\b" + v + r"\s*\[", ls)):
                    kind = "INDEX"
                elif re.search(r"(?:<|<=)\s*" + v + r"\b", l) and ("for" in l or "while" in l):
                    kind = "LOOP-BOUND"
                elif any(re.search(r"\b" + f + r"\s*\([^;]*\b" + v + r"\b", l) for f in SINK_ALLOC):
                    kind = "ALLOC-SIZE"
                elif any(re.search(r"\b" + f + r"\s*\([^;]*\b" + v + r"\b", l) for f in SINK_COPY):
                    kind = "COPY-LEN"
                elif any(re.search(r"\b" + f + r"\s*\(\s*" + v + r"\s*\)", l) for f in SINK_FREE):
                    kind = "FREE"
                if not kind:
                    continue
                window = "\n".join(body[soff:off])
                guarded = bool(re.search(
                    r"\b" + v + r"\b\s*(?:<|>|<=|>=|==|!=)|(?:<|>|<=|>=|==|!=)\s*\b" + v + r"\b|"
                    r"\b" + v + r"\b\s*&=|\bmin\w*\s*\([^)]*\b" + v + r"\b|WARN_ON[^;]*\b" + v + r"\b",
                    window))
                out.append({"file": rel, "fn": fname, "src": sname, "var": v,
                            "sink": kind, "line": a + off + 1, "srcline": a + soff + 1,
                            "guarded": guarded, "text": l.strip()[:120]})


def main():
    args = [x for x in sys.argv[1:] if not x.startswith("--")]
    flags = {x.split("=")[0]: (x.split("=", 1)[1] if "=" in x else True)
             for x in sys.argv[1:] if x.startswith("--")}
    if not args:
        print(__doc__)
        return 2
    root = args[0]

    files = []
    for base, dirs, fs in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".git", "tests")]
        for f in fs:
            if f.endswith(".c") and not f.endswith(".mod.c") and "platform/" not in base:
                p = os.path.join(base, f)
                try:
                    files.append((os.path.relpath(p, root),
                                  strip_comments(open(p, encoding="utf-8",
                                                      errors="replace").read()).split("\n")))
                except OSError:
                    pass

    seeds, out, defined = {}, [], set()
    for rnd in range(2):
        out, newseeds = [], {}
        STATS.clear()
        for rel, lines in files:
            analyse(rel, lines, out, seeds, newseeds, defined)
        seeds = {k: v for k, v in newseeds.items() if k[0] in defined}

    if flags.get("--src"):
        out = [o for o in out if o["src"] == flags["--src"]]
    seen, uniq = set(), []
    for o in out:
        k = (o["file"], o["line"], o["var"], o["sink"])
        if k not in seen:
            seen.add(k)
            uniq.append(o)
    out = uniq
    unguarded = [o for o in out if not o["guarded"]]

    print("=" * 78)
    print("SIDEWALL TAINT: attacker-writable memory -> index / size / bound / free")
    print("=" * 78)
    print("")
    print("  ATTRIBUTION (site=expression seen; bound=captured into a variable;")
    print("   read=value read through it; hop=passed to another function)")
    for k in sorted(STATS):
        print("    %-32s %d" % (k, STATS[k]))
    bysrc = defaultdict(int)
    for o in out:
        bysrc[o["src"]] += 1
    print("\n  flows found: %d   (unguarded: %d)" % (len(out), len(unguarded)))
    for s, n in sorted(bysrc.items(), key=lambda kv: -kv[1]):
        print("    %-20s %d" % (s, n))
    print("\n--- UNGUARDED (no comparison or mask of the value before the sink) ---\n")
    for o in sorted(unguarded, key=lambda o: (o["src"], o["file"], o["line"])):
        print("  [%s] %-11s %s:%d  in %s()" % (o["src"], o["sink"], o["file"], o["line"], o["fn"]))
        print("        tainted '%s' from line %d" % (o["var"], o["srcline"]))
        print("        %s" % o["text"])
    if flags.get("--all"):
        print("\n--- GUARDED ---\n")
        for o in sorted(out, key=lambda o: (o["src"], o["file"], o["line"])):
            if o["guarded"]:
                print("  [%s] %-11s %s:%d  %s()  '%s'"
                      % (o["src"], o["sink"], o["file"], o["line"], o["fn"], o["var"]))
    print("\n%d candidate(s)" % len(unguarded))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
