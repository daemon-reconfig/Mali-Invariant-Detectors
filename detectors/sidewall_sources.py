"""Sidewall pass: which kernel code reads memory the ATTACKER can write?

The fn_map entry classes are control flow from a syscall. In a GPU driver a whole
class of input arrives as MEMORY: pages shared with userspace or written by the
GPU running the attacker's own shaders. This finds the taint SOURCES and every
field they are stored in, then every read through those fields.
"""
import os, re, sys, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from era_diff import strip_comments

ROOT = os.environ.get("KBASE_ROOT", ".")
texts = {}
for base, dirs, files in os.walk(ROOT):
    dirs[:] = [d for d in dirs if d not in (".git", "tests")]
    for f in files:
        if f.endswith((".c", ".h")) and "platform/" not in base:
            p = os.path.join(base, f)
            texts[os.path.relpath(p, ROOT)] = strip_comments(open(p, errors="replace").read())

# SOURCES: a kernel mapping of memory that userspace or the GPU can write
SRC = {
  "vmap_of_user_region": re.compile(r"kbase_vmap_reg\s*\(|kbase_vmap_prot\s*\(|\bkbase_vmap\s*\("),
  "csf_user_io_page":    re.compile(r"user_io_addr"),
  "gpu_written_hdr":     re.compile(r"\.map\.addr|->map\.addr|gpu_va_map\.addr|buf_desc_map\.addr"),
  # WRONG in v1 twice over: the alternation bound only to the last branch, AND
  # kbase_csf_firmware_*_input/output no longer exist in r52p0. The layer is
  # csf/mali_kbase_csf_fw_io.{c,h}, new since r51p0. A zero here was my defect.
  "fw_shared_iface":     re.compile(
      r"kbase_csf_fw_io_(?:stream|group|global)(?:_input)?_(?:read|write)(?:64)?(?:_mask)?\s*\("),
}
hits = collections.defaultdict(list)
for rel, t in texts.items():
    for name, rx in SRC.items():
        for m in rx.finditer(t):
            ln = t[:m.start()].count("\n") + 1
            hits[name].append((rel, ln, t.split("\n")[ln-1].strip()[:110]))

print("=== TAINT SOURCES: kernel reads of attacker-writable memory ===")
for name in SRC:
    print("  %-22s %d sites" % (name, len(hits[name])))
print()
for name in ("gpu_written_hdr", "csf_user_io_page"):
    print("--- %s ---" % name)
    for rel, ln, src in hits[name]:
        print("   %-46s %s" % (rel + ":" + str(ln), src))
    print()
