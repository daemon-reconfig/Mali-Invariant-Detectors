#!/usr/bin/env python3
"""cached_ptr_across_free.py - a pointer captured from an object, a call that can
free that object, then a dereference of the captured pointer.

THE SHAPE (generalised from the r56p0 tiler-heap finding)
--------------------------------------------------------
    hw_hdr = chunk->map.addr;                    /* CAPTURE  */
    while (...)
            delete_chunk_physical_pages(...);    /* FREE     */
    *hw_hdr = chunk_hdr_val;                     /* USE      */

The reason this hid for three years in a byte-identical function is that the
freed object is NOT an argument to the freeing call. `chunk` never appears in
`delete_chunk_physical_pages(heap, chunk_gpu_va, &chunk_hdr_val)` -- which one
gets freed is decided inside, from a GPU-written chunk header. So every analysis
that asks "is the captured object passed to something that frees it" reports
nothing. This detector deliberately does NOT require that, and instead RANKS:

  arg-linked   the captured object is an argument to the freeing call  (obvious)
  unlinked     it is not -- the freed object is chosen dynamically     (subtle)

The subtle rank is the interesting one; it is where the real finding sat.

WHY RANK INSTEAD OF FILTER
--------------------------
Filtering on the argument link is precisely the assumption that made the bug
invisible. A detector whose precision comes from the same assumption as the bug's
camouflage cannot find the bug. So the noise is accepted and sorted instead.

SINK/FREE VOCABULARY IS A CEILING
---------------------------------
Learned from sidewall_taint.py, whose INDEX/BOUND/SIZE/LEN/FREE vocabulary had
already swept this exact file and reported nothing, because it could not
represent a store. Hence two tiers here: DIRECT (unambiguous deallocators) and
INDIRECT (name-shaped: delete/destroy/release/term/put/unmap/remove). The real
finding is INDIRECT -- "delete_chunk_physical_pages" contains no "free".

Usage: python3 -I cached_ptr_across_free.py <root> [--min-rank=unlinked]
"""
import io
import os
import re
import sys
from collections import defaultdict

TYPEWORD = (r"(?:const|struct|unsigned|signed|static|volatile|u8|u16|u32|u64"
            r"|s8|s16|s32|s64|int|long|short|char|void|bool|size_t|dma_addr_t"
            r"|phys_addr_t)")

# CAPTURE: `<type> *p = <something containing -> or []>;`  or a bare `p = ...`
# The type prefix is MANDATORY. Left optional, the leading `*` form also
# matched a store THROUGH a pointer -- `*gpu_va = reg->start_pfn << PAGE_SHIFT;`
# parsed as "capture gpu_va", so kbase_mem_import() was reported twice as
# kfree(reg) followed by a stale use, when `*gpu_va = 0` is its error path.
CAPTURE = re.compile(
    r"^\s*" + TYPEWORD + r"\b[\w \t]*[\t ]*\*+\s*(\w+)\s*=\s*([^;]*(?:->|\[)[^;]*);")
CAPTURE2 = re.compile(r"^\s*(\w+)\s*=\s*([^;]*(?:->|\[)[^;]*);")

# END IS THE FIRST LINE THAT IS EXACTLY `}` AT COLUMN 0. Brace counting breaks on
# functions whose #if/#else arms hold different numbers of braces -- the scan then
# runs on into the next function. (Same bug cost six false hits in
# lock_discipline_divergence.py.)
CLOSE = re.compile(r"^\}\s*$")
FUNC_OPEN = re.compile(r"^[A-Za-z_][\w \t\*]*\b\w+\s*\(")

DIRECT = ("kfree", "kvfree", "vfree", "vunmap", "kbase_vunmap", "kmem_cache_free",
          "kfree_sensitive", "free_page", "__free_page", "__free_pages",
          "kbase_mem_pool_free", "put_page", "kbase_phy_alloc_mapping_put")
# A teardown verb must be a WHOLE underscore-delimited component of the callee
# name. Matching the bare substring made "_term" fire on
# report_csg_termination() -- which REPORTS a termination and frees nothing --
# and the AX r56p0 sweep reported it as a free of a queue group. Suffix
# matching is allowed only for verbs where it is safe: "put" must be exact,
# because input/output end with it, and "term" must be exact for the same
# reason. The decision lives in releases_by_name() below, not in a regex, so
# it can be unit-tested against a name list.
VERB_EXACT = frozenset(("delete", "destroy", "release", "term", "put",
                        "remove", "fini", "cleanup", "teardown", "dealloc",
                        "unmap", "free"))
VERB_SUFFIX = ("unmap", "free", "delete", "destroy", "release")


def releases_by_name(nm):
    """True if the callee name claims to tear something down."""
    parts = nm.split("_")
    if any(p in VERB_EXACT for p in parts):
        return True
    return any(p.endswith(VERB_SUFFIX) for p in parts)


_UNUSED_INDIRECT_WORD = re.compile(
    r"\b(\w+)\s*\(")
# The leading \w* MUST be allowed to be empty. Written as `[a-z_]\w*(?:delete|...)`
# it demanded at least one character BEFORE the keyword, so it never matched a name
# that STARTS with it -- including `delete_chunk_physical_pages` and
# `remove_unlinked_chunk`, i.e. the freeing call in the very finding this detector
# was generalised from. A detector that cannot rediscover its own seed case is not
# calibrated, which is what the positive fixture is for.

# PREDICATES, not deallocators. The INDIRECT vocabulary matches on name shape, so
# it happily fired on `kbase_is_region_invalid_or_free`, `kbase_is_gpu_removed` and
# `kbasep_jm_wait_js_free` -- all of which contain a keyword and free nothing. These
# produced the bulk of the first sweep's 76 "unlinked" hits.
# The exclusion must be by NAME SHAPE, not by syntactic context: the real finding's
# freeing call also sits inside an `if (...)` condition, so excluding calls used in
# conditions would discard the seed case.
PREDICATE = re.compile(r"(?:^is_|_is_|invalid|_wait_|_check|_valid|_enabled|_empty"
                       r"|_exists|_present|_removed|^WARN|^likely|^unlikely"
                       # ALLOCATORS whose names happen to contain a keyword:
                       # kbase_alloc_free_region and kbase_ctx_alloc_free_region
                       # allocate a region from a free list -- they free nothing.
                       r"|alloc"
                       # capability predicates: mali_kbase_supports_..._unmap
                       r"|_supports"
                       # STAGING calls, not deallocators. kbase_kcpu_unmap_import_prepare()
                       # matches the INDIRECT vocabulary on "unmap" and frees nothing;
                       # it was 1 of the 5 false positives in the AX r56p0 sweep.
                       r"|_prepare)")

# COMMENTS ARE NOT CODE. The sweep matched `* zero via kbase_mem_phy_alloc_put().`
# and `* This mirrors ... kbase_free_phy_pages_helper().` as freeing calls, because
# freeing_calls() only ever saw a line of text.
COMMENT = re.compile(r"^\s*(?:/\*|\*|//)")

NOT_CALL = frozenset(("if", "for", "while", "switch", "return", "sizeof", "do",
                      "else", "likely", "unlikely", "WARN_ON", "WARN", "BUG_ON",
                      "lockdep_assert_held", "dev_dbg", "dev_warn", "dev_err",
                      "dev_info", "pr_err", "pr_warn", "pr_info"))

LONGLIVED = frozenset((
    "kbdev", "kctx", "mm", "pdev", "dev", "mmu_mode", "mgm_dev", "kbase_dev",
    "scheduler", "pool", "kfile", "model", "iface"))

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


def base_object(expr):
    """The object a captured pointer was derived from: `chunk->map.addr` -> chunk."""
    m = re.match(r"\s*\(?\s*(?:\([^)]*\)\s*)?([A-Za-z_]\w*)", expr)
    return m.group(1) if m else None


def freeing_calls(line):
    """(name, tier) for every call on this line that can deallocate."""
    out = []
    if COMMENT.match(line):
        STATS["skip:comment"] += 1
        return out
    for m in re.finditer(r"\b([a-z_]\w*)\s*\(", line):
        nm = m.group(1)
        if nm in NOT_CALL:
            continue
        if nm in DIRECT:
            out.append((nm, "DIRECT"))
    for m in re.finditer(r"\b([a-z_]\w*)\s*\(", line):
        nm = m.group(1)
        if nm in NOT_CALL or nm in DIRECT:
            continue
        if not releases_by_name(nm):
            continue
        if PREDICATE.search(nm):
            STATS["skip:predicate"] += 1
            continue
        out.append((nm, "INDIRECT"))
    return out


def _idents(s):
    """Identifiers in an expression. Deliberately regex-free."""
    out, cur = [], ""
    for c in s + " ":
        if c.isalnum() or c == "_":
            cur += c
        else:
            if cur and not cur[0].isdigit():
                out.append(cur)
            cur = ""
    return out


def _split_args(line, nm):
    """Top-level argument expressions of the call to `nm` on this line."""
    k = line.find(nm + "(")
    if k < 0:
        return []
    i, depth, start, args = k + len(nm) + 1, 1, k + len(nm) + 1, []
    while i < len(line) and depth:
        c = line[i]
        if c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
            if depth == 0:
                args.append(line[start:i])
                break
        elif c == "," and depth == 1:
            args.append(line[start:i])
            start = i + 1
        i += 1
    return [a.strip() for a in args if a.strip()]


def _strip_casts(a):
    """`(struct foo *)x` -> `x`;  `(x)` -> `x`;  `&x` -> `x`;  `*x` -> `x`."""
    a = a.strip()
    for _ in range(4):
        if not a.startswith("("):
            break
        depth, j = 0, 0
        for j, c in enumerate(a):
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    break
        rest = a[j + 1:].strip()
        a = rest if rest else a[1:j].strip()
    while a[:1] in ("&", "*"):
        a = a[1:].strip()
    return a


def chain_of(body, ci, p, expr):
    """Identifiers p's object was derived from, transitively, searching upward.

    POSITIVE 1 of this detector's own fixture is why this exists. There the freed
    object is NOT an argument to the freeing call -- the callee picks which chunk
    dies from GPU-written data -- but the CONTAINER it was derived from is:
    `chunk = find_chunk(heap, heap->first)` then
    `delete_chunk_physical_pages(heap, ...)`. That transitive link through `heap`
    is what separates the seed case from the AX r56p0 sweep's false positives,
    where nothing in the chain reaches the freeing call at all. Ranking on the
    immediate base alone (the old behaviour) could not tell them apart, so the
    whole "unlinked" bucket was reported and was mostly noise.
    """
    chain, frontier = {p}, list(_idents(expr))
    for _ in range(5):
        nxt = []
        for want in frontier:
            if not want or want in chain:
                continue
            chain.add(want)
            for mi in range(ci - 1, -1, -1):
                mm = CAPTURE.match(body[mi]) or CAPTURE2.match(body[mi])
                if mm and mm.group(1) == want:
                    nxt.extend(_idents(mm.group(2)))
                    break
        frontier = nxt
        if not frontier:
            break
    return chain


def release_link(line, nm, chain):
    """How the call to `nm` relates to the derivation chain of the cached pointer.

    ("self", None)       an object in the chain is handed to the freeing call
    ("member", "name")   only a MEMBER reached through a chain object is released,
                         so the chain object itself survives
    ("none", None)       nothing in the chain reaches this call
    """
    for a in _split_args(line, nm):
        e = _strip_casts(a)
        if e in chain:
            return ("self", None)
    for a in _split_args(line, nm):
        e = _strip_casts(a)
        ids = _idents(e)
        if not ids or ids[0] not in chain:
            continue
        tail = e[len(ids[0]):].lstrip()
        if tail[:2] == "->":
            return ("member", _idents(tail[2:])[0] if _idents(tail[2:]) else "?")
        if tail[:1] == ".":
            return ("member", _idents(tail[1:])[0] if _idents(tail[1:]) else "?")
    return ("none", None)



def escapes(body, fi, ui):
    """Does control leave the function before reaching the use at `ui`?

    `return`, and a `goto` whose label is defined AFTER the use, both mean the
    freeing path never reaches the dereference. This is the shape of
    kbase_alloc_phy_pages_helper():

        if (!sa) {
                kbase_mem_pool_free(..., np, false);
                goto no_new_partial;     <- jumps past the use
        }
        np->lru.next = (void *)sa;

    `break` and `continue` are deliberately NOT escapes: they stay in the
    function and normally fall through to the code after the loop. The seed case
    A real instance had `if (!success) break;` sitting between its free
    and its store, so treating break as an escape would suppress the very
    finding this detector was built from.
    """
    free_indent = len(body[fi]) - len(body[fi].lstrip())
    for mi in range(fi + 1, ui):
        line = body[mi]
        if not line.strip():
            continue
        if len(line) - len(line.lstrip()) < free_indent:
            break                      # left the freeing block entirely
        if re.match(r"^\s*return\b", line):
            return "return"
        g = re.match(r"^\s*goto\s+(\w+)\s*;", line)
        if g:
            label = g.group(1)
            for li in range(ui, len(body)):
                if re.match(r"^\s*" + label + r"\s*:", body[li]):
                    return "goto"
    return None


def deref_of(line, p):
    """Is `p` dereferenced on this line?  *p / p-> / p[  (not a declaration)."""
    if re.match(r"^\s*(?:" + TYPEWORD + r"\b[\w \t]*)+[\t *]*" + p + r"\s*=", line):
        return False
    return bool(re.search(r"\*\s*\(?\s*" + p + r"\b", line)
                or re.search(r"\b" + p + r"\s*(?:->|\[)", line))


FREE_INDEX = {}
_FUNC_SIG = re.compile(r"^[A-Za-z_][\w \\t\*]*?\b(\w+)\s*\([^;]*$")


def build_free_index(root):
    """callee name -> "none" when its own body deallocates nothing at all.

    Name shape cannot tell term_csg_slot() -- one line, halt_csg_slot(group),
    frees nothing -- from kbase_csf_tiler_heap_term(), which frees the heap.
    Both carry "term" as a name component, so both are legitimate vocabulary
    matches and only the callee's body separates them.

    Deliberately ONE-SIDED: a callee is dropped only when it is PROVEN to
    deallocate nothing. An unknown or out-of-tree callee (seq_release) keeps its
    hit. A callee that frees a SUB-object is also kept, because that is the seed
    case -- delete_chunk_physical_pages() frees chunks reached through the heap
    it is handed, never the heap itself.
    """
    files = ([(os.path.dirname(root) or ".", os.path.basename(root))]
             if os.path.isfile(root)
             else [(b, f) for b, _d, fs in os.walk(root) for f in fs])
    for base, f in files:
        if not f.endswith(".c"):
            continue
        try:
            lines = open(os.path.join(base, f), encoding="utf-8",
                         errors="replace").read().split("\n")
        except OSError:
            continue
        i, n = 0, len(lines)
        while i < n:
            m = _FUNC_SIG.match(lines[i])
            if not m or lines[i].lstrip().startswith(("#", "/", "*")):
                i += 1
                continue
            nm = m.group(1)
            depth, j, opened = 0, i, False
            while j < n:
                depth += lines[j].count("{") - lines[j].count("}")
                if "{" in lines[j]:
                    opened = True
                if opened and depth <= 0:
                    break
                j += 1
            if not opened:
                i += 1
                continue
            body = "\n".join(lines[i + 1:j + 1])
            frees_something = False
            for mm in re.finditer(r"\b([a-z_]\w*)\s*\(", body):
                c = mm.group(1)
                if c in NOT_CALL or c == nm:
                    continue
                if c in DIRECT or releases_by_name(c):
                    frees_something = True
                    break
            if not frees_something:
                FREE_INDEX[nm] = "none"
                STATS["index:frees-nothing"] += 1
            i = j + 1


def scan_file(path, rel, out):
    lines = io.open(path, encoding="utf-8", errors="replace").read().split("\n")
    for fname, a, b in functions(lines):
        body = lines[a:b + 1]
        for ci, cl in enumerate(body):
            m = CAPTURE.match(cl) or CAPTURE2.match(cl)
            if not m:
                continue
            p, expr = m.group(1), m.group(2)
            # No length guard. `len(p) < 2` here silently dropped every
            # single-character pointer name -- `p`, `v`, `s` -- which are
            # ubiquitous in kernel code, and discarded one of this detector's
            # own positive fixtures.
            if p == "NULL":
                continue
            # LONG-LIVED HANDLES. `struct kbase_device *kbdev = kctx->kbdev;` and
            # friends are device/context handles whose lifetime is managed far from
            # any of these call sites; they dominated the first sweep's noise. This
            # is a RANKING aid, not a soundness claim -- a genuine UAF on kbdev/kctx
            # would be suppressed here, which is why the count is reported.
            if p in LONGLIVED:
                STATS["skip:longlived"] += 1
                continue
            base = base_object(expr)
            if not base or base == p:
                continue
            STATS["capture"] += 1

            # find a freeing call after the capture
            for fi in range(ci + 1, len(body)):
                frees = freeing_calls(body[fi])
                if not frees:
                    continue
                # ...and a dereference of p after that free
                for ui in range(fi + 1, len(body)):
                    if not deref_of(body[ui], p):
                        continue
                    # p re-derived in between? then it is not stale.
                    requalified = False
                    for mi in range(fi, ui):
                        mm = CAPTURE.match(body[mi]) or CAPTURE2.match(body[mi])
                        if mm and mm.group(1) == p:
                            requalified = True
                            break
                    if requalified:
                        STATS["requalified"] += 1
                        continue
                    # MUTUALLY EXCLUSIVE BRANCHES. This detector reads in line
                    # order, so `if (ret) kfree(reg); else reg->flags &= ...;`
                    # looks like free-then-use when the two can never both run.
                    # That exact shape is setup_shared_iface_static_region() in
                    # csf_firmware.c, which was the first sweep's most convincing
                    # false positive. An `else` between the free and the use means
                    # they sit on different arms.
                    # DEFECT 2 from the AX r56p0 sweep: a kernel-version
                    # #if/#else pair spells ONE call two ways, and only one arm
                    # compiles -- timer_delete()/del_timer() and
                    # timer_delete_sync()/del_timer_sync() (the guard shape is at
                    # csf_kcpu.c:1826-1832). Read in line order the second arm
                    # looks like a use-after-free of the first arm's object. The
                    # C-level `else` test below cannot see these: "#else" does not
                    # match a pattern anchored on optional "}" then "else".
                    if any(body[mi].lstrip().startswith(("#else", "#elif"))
                           for mi in range(fi, ui + 1)):
                        STATS["skip:preproc-exclusive"] += 1
                        continue
                    # A `case`/`default` label between the free and the
                    # use means they sit in DIFFERENT switch arms, which are as
                    # mutually exclusive as an else. kbase_unmap_external_resource
                    # frees under KBASE_MEM_TYPE_IMPORTED_UMM and reads
                    # alloc->imported.user_buf.state under IMPORTED_USER_BUF;
                    # the two can never run for one allocation.
                    if any(body[mi].lstrip().startswith(("case ", "case\t", "default:"))
                           for mi in range(fi, ui + 1)):
                        STATS["skip:switch-arm-exclusive"] += 1
                        continue
                    # The pointer is explicitly invalidated between the free and
                    # the use, so the code has already disowned it and any use
                    # below is guarded -- gpu_device_raise_irq() frees `data`,
                    # sets `data = NULL`, then guards with `if (data != NULL)`.
                    # "".join(split()) drops TABS too. replace(" ", "") alone
                    # left the leading tabs kbase indents with, so the line
                    # never started with the pointer name and the skip was dead.
                    if any("".join(body[mi].split()).startswith(p + "=NULL")
                           for mi in range(fi, ui)):
                        STATS["skip:nulled-between"] += 1
                        continue
                    if any(re.match(r"^\s*(?:\}\s*)?else\b", body[mi])
                           for mi in range(fi, ui + 1)):
                        STATS["skip:branch-exclusive"] += 1
                        continue
                    esc = escapes(body, fi, ui)
                    if esc:
                        STATS["skip:escape-" + esc] += 1
                        continue
                    # Assigning NULL to what was just freed is the CORRECT
                    # cleanup, not a stale access:
                    # kbase_hwcnt_metadata_destroy(csf_info->metadata) followed by
                    # `csf_info->metadata = NULL;` is exactly what a _term() should
                    # do, and was reported as a use-after-free of the member.
                    _lhs, _eq, _rhs = body[ui].partition("=")
                    # "->" must be neutralised before testing for comparison
                    # operators, or the ">" in every member access makes this
                    # look like a comparison and the skip never fires. Same
                    # defect as the one in guard_asymmetry's CMP pattern.
                    _l = _lhs.replace("->", ".")
                    if _eq and not any(c in _l for c in "<>!=") and \
                            _rhs.strip().rstrip(";").strip() in ("NULL", "0"):
                        STATS["skip:nulled-after-free"] += 1
                        continue
                    nm, tier = frees[0]
                    if tier == "INDIRECT" and FREE_INDEX.get(nm) == "none":
                        STATS["skip:callee-frees-nothing"] += 1
                        continue
                    chain = chain_of(body, ci, p, expr)
                    kind, member = release_link(body[fi], nm, chain)
                    if kind == "none":
                        # Nothing in the cached pointer's derivation chain is
                        # handed to the freeing call, so that call releases some
                        # OTHER object. This is what made
                        # kbase_jit_free(kctx, kctx->jit_alloc[info->id]) read as
                        # a free of `info`, and a _prepare() read as a free.
                        STATS["skip:releases-other-object"] += 1
                        continue
                    if kind == "member":
                        # Only a member reached THROUGH a chain object is
                        # released, so the object itself survives; a later use is
                        # stale only if it touches that same member. This is what
                        # made ..._meta_put(queue->metadata) read as a free of
                        # `queue` when the use was queue->num_pending_cmds.
                        # whole-identifier match: a substring test let the
                        # member "streams" match inside "streams_buf_lock", so
                        # vfree(timeline->streams[j].buffer) followed by
                        # mutex_unlock(&timeline->streams_buf_lock) was reported.
                        if not member or member not in _idents(body[ui]):
                            STATS["skip:releases-unused-member"] += 1
                            continue
                    rank = "chain" if kind == "self" else "member:" + str(member)
                    STATS["hit:" + ("chain" if kind == "self" else "member")] += 1
                    out.append({"file": rel, "fn": fname, "ptr": p, "base": base,
                                "capture_line": a + ci + 1, "free_line": a + fi + 1,
                                "use_line": a + ui + 1, "free_fn": nm,
                                "tier": tier, "rank": rank,
                                "capture": cl.strip()[:90],
                                "free": body[fi].strip()[:90],
                                "use": body[ui].strip()[:90]})
                    break
                break


def main():
    args = [x for x in sys.argv[1:] if not x.startswith("--")]
    flags = {x.split("=")[0]: (x.split("=", 1)[1] if "=" in x else True)
             for x in sys.argv[1:] if x.startswith("--")}
    if not args:
        print(__doc__)
        return 2
    root = args[0]

    build_free_index(root)

    out = []
    for base, dirs, fs in os.walk(root):
        for f in fs:
            if not f.endswith(".c"):
                continue
            p = os.path.join(base, f)
            scan_file(p, os.path.relpath(p, root), out)

    print("=" * 78)
    print("CACHED POINTER ACROSS A FREE  (capture -> free -> use)")
    print("=" * 78)
    print("\n  ATTRIBUTION")
    for k in sorted(STATS):
        print("    %-26s %6d" % (k, STATS[k]))

    only = flags.get("--rank")
    rows = [o for o in out if not only or o["rank"] == only]
    print("\n  candidates: %d  (chain-linked: %d, member-only: %d)"
          % (len(rows),
             sum(1 for o in out if o["rank"] == "chain"),
             sum(1 for o in out if o["rank"].startswith("member"))))

    # chain-linked first: an object in the pointer's own derivation chain is
    # handed to the freeing call, which is the shape of both positive fixtures.
    rows.sort(key=lambda o: (o["rank"] != "chain", o["file"], o["use_line"]))
    print("\n--- CANDIDATES (chain-linked first) ---\n")
    for o in rows:
        print("  [%s/%s] %s:%d  in %s()" % (o["rank"], o["tier"], o["file"],
                                            o["use_line"], o["fn"]))
        print("      capture :%-5d %s" % (o["capture_line"], o["capture"]))
        print("      free    :%-5d %s   <- %s" % (o["free_line"], o["free"], o["free_fn"]))
        print("      use     :%-5d %s" % (o["use_line"], o["use"]))
        print()
    # The LAST line must carry the count: runner.py reads only the final line and
    # matches r'(\d+)\s+(?:candidate|divergence|site)'. Without it the gate cannot
    # parse a hit count and suppresses the target result even though the fixtures
    # pass -- which is how this detector first came back MISCALIBRATED.
    print("%d candidate(s)" % len(rows))
    return 0


if __name__ == "__main__":
    sys.exit(main())
