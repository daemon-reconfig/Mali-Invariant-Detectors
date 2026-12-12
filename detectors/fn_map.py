#!/usr/bin/env python3
"""fn_map.py - map every function in a Linux/Mali driver tree: what it does, who
can reach it, and from which entry point.

Built because every dive before it ASSUMED reachability. The map establishes it.

For each function it records:
  file:line, static/exported, size in lines
  ROLE      what it does, from what it calls and touches:
            alloc free refcnt map unmap pgtable lookup index usercopy status
            lock sleep
  GUARDS    the era_diff validation profile (bound isvalid errexit lockdep
            statuschk null warn assert)
  REACH     shortest distance from each class of entry point, and the entry
            points themselves

Entry points are discovered, not hardcoded:
  ioctl     KBASE_HANDLE_IOCTL*(KBASE_IOCTL_x, handler, ...) in the dispatcher
  fops      any `struct file_operations` initialiser  -> .mmap/.release/.open/...
  vm        any `struct vm_operations_struct`         -> .fault/.close/.open
  migrate   `struct movable_operations` / `address_space_operations`
  shrink    .scan_objects / .count_objects
  irq       irqreturn_t handlers
  work      INIT_WORK / kthread_init_work / INIT_DEFERRABLE_WORK targets
  sysfs     DEVICE_ATTR / module_param_cb setters   (privileged - marked, not dropped)
  debugfs   *_fops in a debugfs file                (out of Arm scope - marked)

Then it BFSes the call graph and labels every function with the entry classes that
reach it. A function with no inbound class is dead to an attacker, whatever it
contains.

Usage:
  fn_map.py TREE [--tsv out.tsv] [--queue] [--entry] [--fn NAME] [--class ioctl]

Honest limits, stated not hidden:
 - The call graph is name-based. A call through a function pointer is invisible
   unless the pointer is assigned in one of the op-table forms above, so indirect
   dispatch inside the driver (mmu_mode ops, mgm_dev ops, csf scheduler kthread
   work) UNDER-counts reachability. Under-counting is the safe direction for a
   "dead to the attacker" claim only if the op tables are complete - which is why
   every table form found is printed by --entry for checking.
 - A macro that expands to a call is invisible.
 - Roles are what a function MENTIONS, not what it provably does.
"""

import os
import re
import sys
from collections import deque

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from era_diff import functions, profile, CATS, strip_comments  # noqa: E402

OUT_OF_SCOPE_FILE = re.compile(
    r"(_debugfs|mali_kbase_debug_mem|_dummy_|dummy_job_wa|_no_mali|mem_profile"
    r"|kutf|/tests/|mali_kbase_io_history)")
VENDOR = re.compile(r"/platform/")

ROLES = {
    "alloc": re.compile(
        r"\b(?:kzalloc|kmalloc|vzalloc|vmalloc|kcalloc|kmem_cache_alloc\w*|"
        r"kbase_mem_alloc|kbase_alloc_phy_pages\w*|kbase_mem_pool_alloc\w*|"
        r"kbase_alloc_free_region|alloc_workqueue|dma_alloc\w*)\s*\("),
    "free": re.compile(
        r"\b(?:kfree|vfree|kmem_cache_free|kbase_free_phy_pages\w*|"
        r"kbase_mem_pool_free\w*|kbase_free_alloced_region|kbase_mem_free\w*|"
        r"dma_free\w*|free_partial\w*)\s*\("),
    "refcnt": re.compile(
        r"\b(?:kref_get|kref_put|kbase_\w*_alloc_get|kbase_\w*_alloc_put|"
        r"kbase_va_region_alloc_get|kbase_va_region_alloc_put|"
        r"kbase_va_region_no_user_free_\w+|refcount_(?:inc|dec)\w*|"
        r"get_page|put_page|kbase_refcount_\w+)\s*\("),
    "map": re.compile(
        r"\b(?:kbase_mmu_insert\w*|mmu_insert\w*|kbase_gpu_mmap|kbase_vmap\w*|"
        r"kbase_cpu_mmap|vm_insert\w*|remap_pfn_range|dma_map_page|kbase_kmap\w*)\s*\("),
    "unmap": re.compile(
        r"\b(?:kbase_mmu_teardown\w*|kbase_gpu_munmap|kbase_vunmap\w*|"
        r"unmap_mapping_range|zap_vma_ptes|dma_unmap_page|kbase_kunmap\w*|"
        r"kbase_mem_shrink\w*)\s*\("),
    "pgtable": re.compile(
        r"\b(?:mmu_get_pgd\w*|kbase_mmu_alloc_pgd|kbase_mmu_free_pgd\w*|"
        r"update_parent_pgds|pgd_page|entry_set_ate|kbase_mmu_create_ate|"
        r"mmu_mode->|entries_invalidate)"),
    "lookup": re.compile(
        r"\b(?:kbase_region_tracker_find\w*|kbase_find_region\w*|find_tiler_heap|"
        r"idr_find|kbase_ctx_sched_\w*lookup|list_first_entry|list_last_entry|"
        r"kbase_sticky_resource_\w*|kbase_page_private)\s*\(|"
        r"\bpending_regions\s*\[|queue_groups\s*\[|jit_alloc\s*\["),
    "index": re.compile(
        r"\b(?:pages|aliased|phys|queue_groups|pending_regions|jit_alloc|as_to_kctx|"
        r"csg_slots|pgd_page|page|regmap|flags|slots)\s*\[\s*[a-z_]\w*"),
    "usercopy": re.compile(
        r"\b(?:copy_from_user|copy_to_user|get_user|put_user|"
        r"strncpy_from_user|kstrtobool_from_user|simple_write_to_buffer)\s*\("),
    "status": re.compile(r"PAGE_STATUS_(?:GET|SET)|IS_PAGE_(?:ISOLATED|MOVABLE)"),
    "lock": re.compile(
        r"\b(?:mutex_lock\w*|spin_lock\w*|down_read\w*|down_write\w*|rt_mutex_lock\w*|"
        r"kbase_gpu_vm_lock\w*|kbase_mem_pool_lock|read_lock|write_lock)\s*\("),
    "sleep": re.compile(
        r"\b(?:mutex_lock(?!_\w*trylock)\w*|down_read(?!_trylock)\b|down_write\b|"
        r"rt_mutex_lock\b|wait_event\w*|msleep|schedule\b|"
        r"kbase_gpu_vm_lock\w*|flush_work\w*|destroy_workqueue)\s*\("),
}

IOCTL = re.compile(r"KBASE_HANDLE_IOCTL\w*\(\s*(KBASE_IOCTL_\w+)\s*,\s*(\w+)")
# `.field = name,` inside a struct initialiser
OPFIELD = re.compile(r"\.(\w+)\s*=\s*([A-Za-z_]\w*)\s*[,}]")
TABLE = re.compile(
    r"struct\s+(file_operations|vm_operations_struct|movable_operations|"
    r"address_space_operations|shrinker|dma_buf_ops|kbase_vinstr_client_ops)\s+"
    r"(\w+)?\s*(?:\[\])?\s*=\s*\{(.*?)\n\};", re.S)
DEVATTR = re.compile(r"DEVICE_ATTR\w*\(\s*(\w+)\s*,[^,]*,\s*(\w+)\s*,\s*(\w+)\s*\)")
PARAMCB = re.compile(r"struct\s+kernel_param_ops\s+(\w+)\s*=\s*\{(.*?)\};", re.S)
WORKFN = re.compile(
    r"(?:INIT_WORK|INIT_DEFERRABLE_WORK|INIT_DELAYED_WORK|kthread_init_work|"
    r"INIT_WORK_ONSTACK)\s*\([^,]+,\s*([A-Za-z_]\w*)\s*\)")
IRQFN = re.compile(r"^\s*(?:static\s+)?irqreturn_t\s+(\w+)\s*\(", re.M)

CALL = re.compile(r"\b([a-z_][a-z0-9_]{3,})\s*\(")
NOTCALL = {
    "if", "for", "while", "switch", "return", "sizeof", "typeof", "case",
    "else", "do", "goto", "break", "continue", "defined", "unlikely", "likely",
    "container_of", "offsetof", "min", "max", "min_t", "max_t", "abs",
}

ENTRY_CLASSES = ("ioctl", "fops", "vm", "migrate", "shrink", "irq", "work",
                 "sysfs", "debugfs")


CSCOPE_DIR = os.environ.get("FN_MAP_CSCOPE", os.path.expanduser("~/.cache/fn_map/cs"))
CS_LINE = re.compile(r"^(\S+)\s+(\S+)\s+(\d+)\s(.*)$")


def cscope_edges(fns):
    """Fill fns[*]['calls'] from a cscope database. Returns True if it worked.

    One batched line-oriented session, query 2 ("find functions called by") per
    function. cscope reports the called symbol in field 2, so callees are exact;
    macros and library calls fall away because only names in our node set are kept.
    """
    db = os.path.join(CSCOPE_DIR, "cscope.out")
    if not os.path.exists(db):
        return False
    import subprocess
    names = sorted(fns)
    query = "".join("2%s\n" % n for n in names) + "q\n"
    try:
        p = subprocess.run(["cscope", "-d", "-l"], cwd=CSCOPE_DIR,
                           input=query, capture_output=True, text=True,
                           timeout=1800)
    except (OSError, subprocess.SubprocessError):
        return False
    # Output is a sequence of ">> cscope: N lines" headers followed by N rows,
    # in the order the queries were sent.
    idx = -1
    expect = 0
    edges = 0
    # The prompt is ">> " and several can accumulate on one line before a header,
    # e.g. ">> >> cscope: 0 lines". Getting this wrong silently shifts every
    # result block onto the wrong caller and scrambles the whole graph - which is
    # exactly what the selftest caught the first time.
    hdr = re.compile(r"^[>\s]*cscope: (\d+) lines")
    for raw in p.stdout.split("\n"):
        line = raw.strip()
        if not line:
            continue
        m = hdr.match(line)
        if m:
            idx += 1
            expect = int(m.group(1))
            continue
        line = re.sub(r"^(?:>+\s*)+", "", line)
        if line.startswith("cscope:"):
            continue
        if idx < 0 or idx >= len(names) or expect <= 0:
            continue
        expect -= 1
        mm = CS_LINE.match(line)
        if not mm:
            continue
        callee = mm.group(2)
        caller = names[idx]
        if callee in fns and callee != caller:
            fns[caller]["calls"].add(callee)
            edges += 1
    # One header per query, or the alignment is wrong and every edge is suspect.
    if idx + 1 != len(names):
        sys.stderr.write(
            "cscope: %d result blocks for %d queries - alignment lost, "
            "falling back to the regex graph\n" % (idx + 1, len(names)))
        for info in fns.values():
            info["calls"] = set()
        return False
    return edges > 0


FPTR_DECL = re.compile(r"\(\s*\*\s*(\w+)\s*\)\s*\(")
STRUCT_OPEN = re.compile(r"^\s*(?:typedef\s+)?struct\s+(\w+)\s*\{")
FIELD_ASSIGN = re.compile(r"(?:\.|->)(\w+)\s*=\s*([A-Za-z_]\w*)\s*[,;}\n]")
FIELD_CALL = re.compile(r"(?:->|\.)([a-z_][a-z0-9_]*)\s*\(")
# typedef int foo_method(struct x *);   /   typedef int (*foo_fn)(struct x *);
FPTR_TYPEDEF = re.compile(
    r"typedef\s+[\w\s*]+?\(?\s*\*?\s*(\w+)\s*\)?\s*\([^;]*\)\s*;")
# a struct member declared with such a typedef: `kbase_context_init_method *init;`
MEMBER_OF_TYPE = re.compile(r"^\s*(\w+)\s*\*?\s*(\w+)\s*;")
# `struct T name[] = {` / `struct T name = {`  -> the whole brace block
INITIALISER = re.compile(
    r"struct\s+(\w+)\s+\w+\s*(?:\[[^\]]*\])?\s*=\s*\{", re.M)
BARE_IDENT = re.compile(r"(?<![\w.>])([A-Za-z_]\w*)(?!\s*\()")
# a function's address taken inside a body: `kref_put(&x, fn)`, `INIT_WORK(w, fn)`
ADDR_TAKEN = re.compile(r"[(,=\{]\s*&?\s*([A-Za-z_]\w*)\s*(?=[,)\};])")


def brace_block(text, start):
    """Text of the {...} block whose opening brace is at/after `start`."""
    i = text.find("{", start)
    if i < 0:
        return ""
    depth = 0
    for j in range(i, min(len(text), i + 200000)):
        if text[j] == "{":
            depth += 1
        elif text[j] == "}":
            depth -= 1
            if depth == 0:
                return text[i:j + 1]
    return text[i:i + 4000]


def indirect_edges(fns, raws, headers, loose=False):
    """Resolve dispatch through function-pointer struct fields.

    A name-based call graph cannot see `kbdev->mmu_mode->ate_is_valid(...)`, so
    everything only reachable that way looks dead. Resolution is per FIELD, and
    the field is classified first:

      EXACT     the field name is declared as a function pointer in exactly one
                struct in the tree -> the target set is that struct's
                initialisers and nothing else.
      AMBIG     declared by more than one struct. Edges are still added but the
                field is reported, because merging two unrelated ops tables
                INFLATES reachability, which is the dangerous direction: it
                invents attacker paths that do not exist.
      EXTERNAL  called but declared outside the tree (memory_group_manager_ops,
                dma_buf_ops...). Targets are whatever the tree assigns to that
                name.

    Returns (n_edges, report rows).
    """
    alltext = dict(raws)
    alltext.update(headers)
    # typedef'd function-pointer types, so that a member declared as
    # `kbase_context_init_method *init;` is recognised as a function pointer.
    # Missing these made the whole context init/term table invisible.
    fptr_types = set()
    for t in alltext.values():
        fptr_types.update(FPTR_TYPEDEF.findall(t))

    decl = {}          # field -> {struct types}
    struct_fields = {}  # struct type -> {fptr field names}
    other_members = {}  # struct type -> count of members that are NOT fptr/char*
    for rel, t in alltext.items():
        cur, depth = None, 0
        for ln in t.split("\n"):
            if cur is None:
                m = STRUCT_OPEN.match(ln)
                if m:
                    cur, depth = m.group(1), ln.count("{") - ln.count("}")
                continue
            depth += ln.count("{") - ln.count("}")
            found = list(FPTR_DECL.findall(ln))
            mt = MEMBER_OF_TYPE.match(ln)
            if mt and mt.group(1) in fptr_types:
                found.append(mt.group(2))
            for f in found:
                decl.setdefault(f, set()).add(cur)
                struct_fields.setdefault(cur, set()).add(f)
            st = ln.strip()
            if not found and st.endswith(";") and not st.startswith("}")                     and re.match(r"^[A-Za-z_]", st):
                # any other declared member; a `char *` is allowed in an ops
                # table (the error-message column) and does not count
                if "char " not in ln:
                    other_members[cur] = other_members.get(cur, 0) + 1
            if depth <= 0:
                cur = None

    assign = {}
    tgt_by_struct = {}
    for rel, t in alltext.items():
        for fld, fn in FIELD_ASSIGN.findall(t):
            if fn in fns:
                assign.setdefault(fld, set()).add(fn)
        # POSITIONAL initialisers: `static const struct kbase_context_init
        # context_init[] = { { NULL, kbase_context_free, NULL }, ... }` names its
        # targets by position, so `.field =` never appears. Attribute every
        # known function named in the block to every function-pointer field of
        # that struct. That merges init with term inside one table - harmless
        # for reachability, since the same two loops call both.
        for m in INITIALISER.finditer(t):
            stype = m.group(1)
            flds = struct_fields.get(stype)
            if not flds:
                continue
            # An OPS TABLE is a struct whose members are function pointers plus
            # at most a string column: kbase_context_init {init, term, err_mes}.
            # Those use POSITIONAL initialisers, so `.field =` never appears and
            # the whole context init/term sequence was invisible. A big struct
            # that merely happens to hold one callback is NOT an ops table, and
            # treating it as one is what failed the gate.
            if not loose and other_members.get(stype, 0) > 0:
                continue
            blk = brace_block(t, m.end() - 1)
            named = [i for i in BARE_IDENT.findall(blk) if i in fns]
            for fld in flds:
                for fn in named:
                    assign.setdefault(fld, set()).add(fn)
                    tgt_by_struct.setdefault((stype, fld), set()).add(fn)

    called_fields = set()
    for t in alltext.values():
        called_fields.update(FIELD_CALL.findall(t))

    rows = []
    edges = 0
    for fld in sorted(called_fields):
        targets = assign.get(fld, set())
        if not targets:
            continue
        structs = decl.get(fld, set())
        if not structs:
            kind = "EXTERNAL"
        elif len(structs) == 1:
            kind = "EXACT"
        else:
            kind = "AMBIG"
        rx = re.compile(r"(?:->|\.)%s\s*\(" % re.escape(fld))
        callers = [n for n, f in fns.items() if rx.search(f["text"])]
        if not callers:
            continue
        for c in callers:
            if kind == "AMBIG":
                # Several structs declare this field name. Merging all their
                # tables invents paths (an ioctl handler became fops-reachable
                # and the gate caught it). Restrict to the structs whose own
                # initialiser lives in the CALLER's file - an ops table and the
                # loop that walks it sit together.
                cf = fns[c]["file"]
                local = set()
                for st in structs:
                    if re.search(r"struct\s+%s\s" % re.escape(st),
                                 alltext.get(cf, "")):
                        local |= tgt_by_struct.get((st, fld), set())
                use = local
            else:
                use = targets
            for t in use:
                if t != c:
                    fns[c]["calls"].add(t)
                    edges += 1
        rows.append((kind, fld, sorted(structs)[:2], len(callers), sorted(targets)))
    return edges, rows


def classify_file(rel):
    if VENDOR.search("/" + rel):
        return "vendor"
    if OUT_OF_SCOPE_FILE.search(rel):
        return "oos"
    return "core"


def build(root, loose=False):
    fns = {}          # name -> dict
    raws = {}         # rel -> stripped text of .c files
    headers = {}      # rel -> stripped text of .h files (declarations live there)
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d != ".git"]
        for f in sorted(files):
            if f.endswith(".h"):
                full = os.path.join(base, f)
                rel = os.path.relpath(full, root).replace("\\", "/")
                try:
                    with open(full, "r", errors="replace") as fh:
                        headers[rel] = strip_comments(fh.read())
                except OSError:
                    pass
                # `static inline` helpers in headers are real nodes. Without
                # them kbase_mem_phy_alloc_put (mali_kbase_mem.h) does not
                # exist, so every caller's edge to the kref destructor is lost
                # and kbase_mem_kref_free reads as dead code.
                scope = classify_file(rel)
                for name, (line, body) in functions(full).items():
                    if name in fns:
                        continue
                    text = "\n".join(body)
                    fns[name] = {
                        "file": rel, "line": line, "scope": scope,
                        "lines": len(body), "roles": [r for r, rx in ROLES.items()
                                                      if rx.search(text)],
                        "guards": profile(body), "text": text,
                        "calls": set(), "depth": {}, "entries": set(),
                    }
                continue
            if not f.endswith(".c"):
                continue
            full = os.path.join(base, f)
            rel = os.path.relpath(full, root).replace("\\", "/")
            try:
                with open(full, "r", errors="replace") as fh:
                    raws[rel] = strip_comments(fh.read())
            except OSError:
                continue
            scope = classify_file(rel)
            for name, (line, body) in functions(full).items():
                if name in fns:
                    continue
                text = "\n".join(body)
                roles = [r for r, rx in ROLES.items() if rx.search(text)]
                fns[name] = {
                    "file": rel, "line": line, "scope": scope,
                    "lines": len(body), "roles": roles,
                    "guards": profile(body), "text": text,
                    "calls": set(), "depth": {}, "entries": set(),
                }
    # call graph, from cscope when a database is available (a real C cross
    # referencer: it sees the definitions my brace heuristic misses, and it
    # attributes each call to its containing function). Falls back to the regex.
    if not cscope_edges(fns):
        for name, info in fns.items():
            for callee in set(CALL.findall(info["text"])):
                if callee in fns and callee != name and callee not in NOTCALL:
                    info["calls"].add(callee)
    # Rule A: a function whose ADDRESS is taken inside a body is called by
    # whoever holds it. kref_put(&alloc->kref, kbase_mem_kref_free) is the case
    # that matters most - the phy_alloc destructor is never called by name
    # anywhere, so without this it reads as dead code.
    n_addr = 0
    # Named callback-registration forms only. A blanket "address taken" rule
    # invented ioctl->fops paths and the gate caught it.
    KREF = re.compile(r"kref_put\s*\([^,]+,\s*([A-Za-z_]\w*)\s*\)")
    for name, info in fns.items():
        for cand in KREF.findall(info["text"]):
            if cand in fns and cand != name and cand not in info["calls"]:
                info["calls"].add(cand)
                n_addr += 1
    for name, info in fns.items() if loose else ():
        for cand in set(ADDR_TAKEN.findall(info["text"])):
            if cand in fns and cand != name:
                if cand not in info["calls"]:
                    info["calls"].add(cand)
                    n_addr += 1
    n_ind, ind_rows = indirect_edges(fns, raws, headers, loose=loose)
    n_ind += n_addr
    callers = {n: set() for n in fns}
    for n, info in fns.items():
        for c in info["calls"]:
            callers[c].add(n)
    return fns, callers, raws, headers, n_ind, ind_rows


def find_entries(fns, raws):
    """{class: {fn: [labels]}}"""
    ent = {c: {} for c in ENTRY_CLASSES}

    def add(cls, fn, label):
        if fn in fns:
            ent[cls].setdefault(fn, []).append(label)

    for rel, text in raws.items():
        oos = classify_file(rel) != "core"
        for ioc, handler in IOCTL.findall(text):
            add("ioctl", handler, ioc)
        for m in TABLE.finditer(text):
            kind, var, bodytext = m.group(1), m.group(2) or "?", m.group(3)
            is_dbg = oos or "debugfs" in (var or "").lower()
            for field, fn in OPFIELD.findall(bodytext):
                if kind == "file_operations":
                    cls = "debugfs" if is_dbg else "fops"
                elif kind == "vm_operations_struct":
                    cls = "vm"
                elif kind in ("movable_operations", "address_space_operations"):
                    cls = "migrate"
                elif kind == "shrinker":
                    cls = "shrink"
                else:
                    cls = "fops"
                add(cls, fn, "%s.%s" % (var, field))
        for m in re.finditer(r"\.(scan_objects|count_objects)\s*=\s*(\w+)", text):
            add("shrink", m.group(2), m.group(1))
        for m in re.finditer(
                r"(?:reclaim|shrinker)->(scan_objects|count_objects)\s*=\s*(\w+)", text):
            add("shrink", m.group(2), m.group(1))
        for name in IRQFN.findall(text):
            add("irq", name, "irq")
        for fn in WORKFN.findall(text):
            add("work", fn, "work")
        for attr, show, store in DEVATTR.findall(text):
            add("sysfs", show, attr + ".show")
            add("sysfs", store, attr + ".store")
        for var, bodytext in PARAMCB.findall(text):
            for field, fn in OPFIELD.findall(bodytext):
                add("sysfs", fn, var + "." + field)
    return ent


def bfs(fns, ent):
    for cls in ENTRY_CLASSES:
        seeds = list(ent[cls])
        q = deque((s, 0) for s in seeds)
        seen = {}
        while q:
            fn, d = q.popleft()
            if fn in seen and seen[fn] <= d:
                continue
            seen[fn] = d
            for c in fns[fn]["calls"]:
                q.append((c, d + 1))
        for fn, d in seen.items():
            fns[fn]["depth"][cls] = d
            fns[fn]["entries"].add(cls)


# Attacker-reachable = reachable from an unprivileged, in-scope entry class.
UNPRIV = ("ioctl", "fops", "vm", "migrate", "shrink")
# work/irq are kernel-driven but attacker-INFLUENCED; kept separate.
INDIRECT = ("work", "irq")
LIFETIME = ("free", "refcnt", "unmap", "pgtable", "status")
HOTGUARD = ("bound", "isvalid", "lockdep", "statuschk")


# Reachability facts established BY HAND earlier in this audit. The map has to
# reproduce all of them before any of its novel claims are worth anything - in
# particular the claim that a function is unreachable from userspace.
SELFTEST = [
    # (function, classes it MUST be reachable from, classes it must NOT be)
    ("kbasep_migrate_page_allocated_mapped", {"migrate"}, {"ioctl", "fops", "vm"}),
    ("kbasep_migrate_page_pt_mapped", {"migrate"}, {"ioctl", "fops", "vm"}),
    ("kbase_mmu_migrate_data_page", {"migrate"}, {"ioctl"}),
    ("kbase_api_mem_alloc", {"ioctl"}, set()),
    ("kbase_mem_alloc", {"ioctl"}, set()),
    ("kbase_gpu_mmap", {"ioctl"}, set()),
    ("kbase_free_alloced_region", {"ioctl", "fops"}, set()),
    ("kbasep_reg_mmap", {"fops"}, {"ioctl"}),
    ("kbase_cpu_vm_fault", {"vm"}, set()),
    # an ioctl handler is reached from the dispatcher and nowhere else
    ("kbase_api_mem_free", {"ioctl"}, {"fops", "vm", "migrate", "shrink"}),
    ("kbase_api_mem_alias", {"ioctl"}, {"fops", "vm", "migrate", "shrink"}),
    # a shrinker callback: nothing inside the driver calls it
    ("kbase_mem_evictable_reclaim_scan_objects", {"shrink"},
     {"ioctl", "migrate", "vm"}),
    # the migration handlers must stay migrate-only - the whole parallel-world
    # claim in docs/vendor-confirmed-finding.md rests on it
    ("kbase_page_isolate", {"migrate"}, {"ioctl", "fops", "vm"}),
    ("kbase_csf_tiler_heap_alloc_new_chunk", set(), set()),   # must merely exist
]


def selftest(fns):
    ok = True
    print("=== SELFTEST (hand-established reachability facts) ===")
    for name, must, mustnot in SELFTEST:
        if name not in fns:
            print("  FAIL  %-44s not in the map at all" % name)
            ok = False
            continue
        got = fns[name]["entries"]
        miss = must - got
        extra = mustnot & got
        if miss or extra:
            ok = False
            print("  FAIL  %-44s reached=%s%s%s" % (
                name, ",".join(sorted(got)) or "NOTHING",
                "  missing=" + ",".join(sorted(miss)) if miss else "",
                "  unexpected=" + ",".join(sorted(extra)) if extra else ""))
        else:
            print("  ok    %-44s reached=%s" % (
                name, ",".join(sorted(got)) or "(exists)"))
    print("  selftest %s" % ("PASSED" if ok else "FAILED"))
    print()
    return ok


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    flags = {a.split("=")[0]: (a.split("=", 1)[1] if "=" in a else True)
             for a in sys.argv[1:] if a.startswith("--")}
    if not args:
        print(__doc__)
        return 2
    root = args[0]
    fns, callers, raws, headers, n_ind, ind_rows = build(
        root, loose=bool(flags.get("--loose")))
    ent = find_entries(fns, raws)
    bfs(fns, ent)

    print("fn_map: %s" % root)
    print("  functions: %d   (core %d, out-of-scope %d, vendor %d)" % (
        len(fns),
        sum(1 for f in fns.values() if f["scope"] == "core"),
        sum(1 for f in fns.values() if f["scope"] == "oos"),
        sum(1 for f in fns.values() if f["scope"] == "vendor")))
    print("  call edges: %d  (of which %d resolved through function-pointer fields)"
          % (sum(len(f["calls"]) for f in fns.values()), n_ind))
    print("  entry points: " + ", ".join(
        "%s=%d" % (c, len(ent[c])) for c in ENTRY_CLASSES))
    reach_un = [n for n, f in fns.items() if f["entries"] & set(UNPRIV)]
    reach_in = [n for n, f in fns.items()
                if (f["entries"] & set(INDIRECT)) and not (f["entries"] & set(UNPRIV))]
    dead = [n for n, f in fns.items() if not f["entries"]]
    print("  reachable from an unprivileged entry: %d" % len(reach_un))
    print("  only via work/irq: %d        no inbound entry at all: %d" %
          (len(reach_in), len(dead)))
    print()

    gate = selftest(fns)
    if not gate and (flags.get("--queue") or flags.get("--tsv")):
        print("MISCALIBRATED: the map cannot reproduce known reachability. "
              "Not printing the queue - fix the extractor first.")
        return 1

    if flags.get("--indirect"):
        print("=== INDIRECT DISPATCH RESOLUTION ===")
        for kind, fld, structs, ncallers, targets in sorted(ind_rows):
            print("  %-8s %-34s %-34s callers=%-3d -> %s" % (
                kind, fld, ",".join(structs)[:33], ncallers,
                ",".join(targets)[:70]))
        print("  (%d fields resolved; AMBIG inflates reachability, check those)"
              % len(ind_rows))
        print()

    if flags.get("--entry"):
        print("=== ENTRY POINTS (check the tables are complete) ===")
        for cls in ENTRY_CLASSES:
            print("  [%s] %d" % (cls, len(ent[cls])))
            for fn in sorted(ent[cls]):
                print("      %-50s %s" % (fn, ",".join(sorted(set(ent[cls][fn])))[:70]))
        print()

    if flags.get("--fn"):
        want = flags["--fn"]
        for n in sorted(fns):
            if want.lower() in n.lower():
                f = fns[n]
                print("%s   %s:%d  [%s] %d lines" % (n, f["file"], f["line"],
                                                     f["scope"], f["lines"]))
                print("   roles   : %s" % (",".join(f["roles"]) or "-"))
                print("   guards  : %s" % ",".join(
                    "%s=%d" % (k, v) for k, v in f["guards"].items() if v))
                print("   reached : %s" % (", ".join(
                    "%s@%d" % (c, f["depth"][c]) for c in sorted(f["depth"])) or "NOTHING"))
                print("   callers : %s" % (", ".join(sorted(callers[n])[:12]) or "-"))
                print()
        return 0

    if flags.get("--queue"):
        cls_want = flags.get("--class")
        rows = []
        for n, f in fns.items():
            if f["scope"] != "core":
                continue
            classes = f["entries"] & set(UNPRIV)
            if not classes:
                continue
            if cls_want and cls_want not in classes:
                continue
            life = [r for r in LIFETIME if r in f["roles"]]
            if not life:
                continue
            hot = sum(f["guards"][g] for g in HOTGUARD)
            # score: lifetime-sensitive, attacker-close, poorly guarded
            d = min(f["depth"][c] for c in classes)
            rows.append((len(life), -d, -hot, n, f, life, hot, d, classes))
        rows.sort(key=lambda r: (-r[0], r[1], r[2], r[3]))
        print("=== AUDIT QUEUE: in-scope, unprivileged-reachable, lifetime-touching,"
              " ranked by (roles, closeness, fewest hot guards) ===")
        for _, _, _, n, f, life, hot, d, classes in rows[:int(flags.get("--top", 60))]:
            print("  %-46s %-34s d%-2d %-22s hot=%-2d %s" % (
                n, "%s:%d" % (f["file"], f["line"]), d,
                ",".join(sorted(classes)), hot, ",".join(life)))
        print("  (%d functions in the queue)" % len(rows))
        print()

    if flags.get("--tsv"):
        path = flags["--tsv"]
        with open(path, "w") as fh:
            fh.write("name\tfile\tline\tscope\tlines\troles\t" +
                     "\t".join(CATS) + "\t" +
                     "\t".join("d_" + c for c in ENTRY_CLASSES) + "\tentries\n")
            for n in sorted(fns):
                f = fns[n]
                fh.write("\t".join([
                    n, f["file"], str(f["line"]), f["scope"], str(f["lines"]),
                    ",".join(f["roles"]),
                    *[str(f["guards"][c]) for c in CATS],
                    *[str(f["depth"].get(c, "")) for c in ENTRY_CLASSES],
                    ",".join(sorted(f["entries"])),
                ]) + "\n")
        print("wrote %s" % path)

    print("%d candidate sites" % len(reach_un))
    return 0


if __name__ == "__main__":
    sys.exit(main())
