#!/usr/bin/env python3
"""
cond_init_uncond_free.py - detector for the lifecycle arm of path-attached validation.

Motivating defect (found by hand first; this detector re-derives it):

    core/arch/arm/mm/mobj_ffa.c   mobj_ffa_sel1_spmc_new()
        m = ffa_shm_new(num_pages);          /* calloc -> cookie is 0 */
        ...
        bit_ffc(shm_bits, ..., &i);
        if (i != -1) {
                m->cookie = i;               /* assigned only on success */
                ...
        }
        ...
        if (i == -1) {
                mobj_ffa_sel1_spmc_delete(m);  /* destructor reads m->cookie */
                return NULL;
        }

The success path assigns the identity; the cleanup path consumes it. Reached with
the assignment skipped, the destructor derives a bitmap index from a cookie that
was never issued -- zero -- and frees the slot belonging to a live object.

This is the third face of the same class. Where `reject_then_use` finds a value
nulled and used anyway, and `granule_divergence` finds two readings of one
quantity, this finds an object handed to its destructor along a path on which its
constructor did not finish.

Heuristic, kept narrow so output stays triageable:
  1. X is assigned from an allocator (`*alloc(`, `*_new(`)
  2. a field of X is written INSIDE a conditional block
  3. a destructor-looking call takes X, at a shallower depth than that write
     (so it is not inside the same successful branch)
"""
import os
import re
import sys

ALLOC = re.compile(r'^\s*([A-Za-z_]\w*)\s*=\s*[A-Za-z_]\w*(?:alloc|_new|_create)\s*\(')
DESTROY = re.compile(r'\b([A-Za-z_]\w*)\s*\(\s*&?([A-Za-z_]\w*)\s*[,)]')
# The destructor keyword must be a whole snake_case component. Matching it as a
# bare substring flags `sam9x60_frac_pll_compute_mul_frac` because "com-PUT-e"
# contains "put".
DTOR_WORD = re.compile(r'(?:^|_)(free|delete|destroy|release|put|cleanup|unref|deinit)(?:_|$)')


def blank_comments_keep_lines(text):
    def blank(m):
        return '\n' * m.group(0).count('\n')
    text = re.sub(r'/\*.*?\*/', blank, text, flags=re.S)
    return re.sub(r'//.*', '', text)


def functions(lines):
    i, n = 0, len(lines)
    while i < n:
        if lines[i].rstrip().endswith('{') and not lines[i].startswith((' ', '\t', '#', '}')):
            depth, j = 0, i
            while j < n:
                depth += lines[j].count('{') - lines[j].count('}')
                if depth == 0 and j > i:
                    yield i, j
                    break
                j += 1
            i = j + 1
        else:
            i += 1


def scan(path):
    try:
        with open(path, 'r', errors='replace') as fh:
            raw = fh.read()
    except OSError:
        return []
    lines = blank_comments_keep_lines(raw).split('\n')
    out = []

    # bodies of functions defined in this file, so a destructor's use of a
    # field can be checked rather than assumed
    dtor_bodies = {}
    for _a, _b in functions(lines):
        _sig = lines[_a] if lines[_a].strip() not in ('{', '') else lines[_a - 1]
        _mn = re.search(r'([A-Za-z_]\w*)\s*\(', _sig)
        if _mn:
            dtor_bodies[_mn.group(1)] = chr(10).join(lines[_a:_b + 1])

    for fstart, fend in functions(lines):
        # For every line record the STACK of enclosing block-open line numbers.
        # Depth alone is not enough: in the motivating defect the field write and
        # the destructor call sit at the same depth, in two different `if` blocks.
        # What matters is whether they share the block, not how deep they are.
        stack_at = {}
        depth = {}
        stack = []
        for k in range(fstart, fend + 1):
            stack_at[k] = tuple(stack)
            depth[k] = len(stack)
            for ch in lines[k]:
                if ch == '{':
                    stack.append(k)
                elif ch == '}' and stack:
                    stack.pop()

        allocated = {}
        for k in range(fstart + 1, fend):
            m = ALLOC.match(lines[k])
            if m:
                allocated[m.group(1)] = k
        if not allocated:
            continue

        for var, aline in allocated.items():
            fieldw = re.compile(r'\b%s\s*->\s*([\w.\->]+?)\s*(?:\||&|\+|-)?=' % re.escape(var))
            # (2) a field write inside a conditional
            cond_writes = []
            cond_fields = set()
            for k in range(aline + 1, fend):
                mw = fieldw.search(lines[k])
                if mw and depth[k] >= 2:
                    cond_writes.append(k)
                    # keep the last component: `mf.cookie` and `cookie` alike
                    cond_fields.add(re.split(r'->|\.', mw.group(1))[-1])
            if not cond_writes:
                continue
            # the innermost conditional block guarding each write
            guards = {stack_at[k][-1] for k in cond_writes}

            # (3) a destructor call on X that does NOT sit inside any of those
            # guarding blocks -- i.e. it is reachable on a path where the field
            # was never written
            for k in range(aline + 1, fend):
                md = DESTROY.search(lines[k])
                if not md or md.group(2) != var:
                    continue
                if not DTOR_WORD.search(md.group(1)):
                    continue
                if guards & set(stack_at[k]):
                    continue
                # A destructor that reads nothing cannot be harmed by a field
                # that was never written. Plain free()/nex_free() release
                # memory and are always safe here, so requiring the destructor
                # to actually READ one of the conditionally-written fields is
                # what separates the defect from the ordinary error-path idiom.
                dtor = md.group(1)
                if dtor in ('free', 'nex_free', 'kfree'):
                    continue
                body = dtor_bodies.get(dtor)
                if body is None:
                    continue          # defined elsewhere; cannot confirm
                if not any(f in body for f in cond_fields):
                    continue
                sig = lines[fstart].strip().rstrip('{').strip()
                if not sig or sig == '{':
                    sig = lines[fstart - 1].strip().rstrip('{').strip()
                out.append((path, k + 1, var, md.group(1), sig[:60],
                            [c + 1 for c in cond_writes][:4]))
                break
    return out


def main(roots):
    findings, scanned = [], 0
    for root in roots:
        for dirpath, _dirs, files in os.walk(root):
            for fn in files:
                if not fn.endswith('.c'):
                    continue
                scanned += 1
                findings += scan(os.path.join(dirpath, fn))

    print('cond_init_uncond_free: scanned %d files' % scanned)
    print('=' * 72)
    for path, line, var, dtor, sig, writes in findings:
        print('\n%s:%d' % (path, line))
        print('    in       %s' % sig)
        print('    %s allocated, fields written only inside a conditional (line %s)'
              % (var, ', '.join(str(w) for w in writes)))
        print('    then     %s(%s) on a shallower path' % (dtor, var))
    print('\n%d candidate(s)' % len(findings))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:] or ['.']))
