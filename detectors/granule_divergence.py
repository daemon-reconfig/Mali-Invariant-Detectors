#!/usr/bin/env python3
"""
granule_divergence.py - detector for the arithmetic arm of path-attached validation.

Motivating defect (found by hand first, then this detector re-derives it):

    core/arch/arm/mm/mobj_ffa.c:277   return ROUNDUP_DIV(mf->mobj.size, SMALL_PAGE_SIZE);
    core/arch/arm/mm/mobj_ffa.c:295   for (n = 0; n < shm->mf.mobj.size / SMALL_PAGE_SIZE; n++)

The same quantity is converted to a page count two ways in one file. Whichever
form is correct, one of them is wrong the moment the quantity stops being a
multiple of the granule -- and mobj.size stops being page-aligned as soon as a
share is activated with a non-zero internal_offs.

So: for each file, collect every (expression, granule) pair that is converted to
a count, record whether the conversion rounds or truncates, and report any pair
that appears BOTH ways. The expression is normalised so that `mf->mobj.size` and
`shm->mf.mobj.size` compare equal -- the divergence is about the field, not the
path taken to reach it.
"""
import os
import re
import sys
from collections import defaultdict

# a granule is a symbolic page/block size, not any old constant: dividing by 2
# or by sizeof(x) is not what this detector is about
GRANULE = re.compile(r'\b(?:[A-Z][A-Z0-9_]*(?:PAGE|GRANULE|BLOCK|SECTOR|FRAME)[A-Z0-9_]*'
                     r'|[A-Z][A-Z0-9_]*_SIZE|[a-z_]*granule[a-z_]*)\b')

TRUNC = re.compile(r'([A-Za-z_][A-Za-z0-9_.\->\[\]]*)\s*/\s*([A-Za-z_][A-Za-z0-9_]*)')
ROUND = re.compile(r'\bROUNDUP_DIV\s*\(\s*([^,]+?)\s*,\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)')
# ROUNDUP(x, g) / g is also a rounding conversion, spelled the long way
ROUND2 = re.compile(r'\bROUNDUP\s*\(\s*([^,]+?)\s*,\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*/\s*\2')
# The round-up FAMILY, keyed on the quantity being rounded. A quantity that is
# rounded up to a multiple of a granule in one place and floored to that granule
# with plain `/` in another is the same divergence, whatever the codebase spells
# its rounding helper. OP-TEE writes ROUNDUP/ROUNDUP_DIV; Hafnium/TF-A write
# align_up/round_up. Recognising the family is what makes the detector
# codebase-agnostic instead of OP-TEE-specific.
ROUND3 = re.compile(r'\b(?:ROUNDUP|align_up|round_up|ALIGN_UP|roundup)\s*\('
                    r'\s*([^,]+?)\s*,\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)')


def normalise(expr):
    """Reduce an lvalue to the field being converted.

    `shm->mf.mobj.size` and `mf->mobj.size` are the same quantity reached by
    different paths; comparing the full text would hide exactly the divergence
    we are hunting. Keep the last two components so `a.size` and `b.size` stay
    distinct while `x->mobj.size` and `y->z->mobj.size` collapse together.
    """
    expr = expr.strip().replace(' ', '')
    parts = re.split(r'->|\.', expr)
    parts = [p for p in parts if p]
    return '.'.join(parts[-2:]) if len(parts) >= 2 else (parts[0] if parts else expr)


def scan(path):
    """Return {(expr, granule): {'trunc': [lines], 'round': [lines]}} for one file."""
    hits = defaultdict(lambda: {'trunc': [], 'round': []})
    try:
        with open(path, 'r', errors='replace') as fh:
            lines = fh.readlines()
    except OSError:
        return hits

    for n, line in enumerate(lines, 1):
        code = re.sub(r'/\*.*?\*/', '', line)
        code = re.sub(r'//.*', '', code)

        rounded_spans = []
        for rx in (ROUND, ROUND2, ROUND3):
            for m in rx.finditer(code):
                expr, gran = m.group(1), m.group(2)
                if not GRANULE.search(gran):
                    continue
                hits[(normalise(expr), gran)]['round'].append(n)
                rounded_spans.append(m.span())

        for m in TRUNC.finditer(code):
            # a truncating division that sits inside a ROUNDUP(...)/g is that
            # same rounding conversion, not a second truncating one
            if any(s <= m.start() and m.end() <= e for s, e in rounded_spans):
                continue
            expr, gran = m.group(1), m.group(2)
            if not GRANULE.search(gran):
                continue
            hits[(normalise(expr), gran)]['trunc'].append(n)
    return hits


def main(roots):
    findings = []
    scanned = 0
    for root in roots:
        for dirpath, _dirs, files in os.walk(root):
            for fn in files:
                if not fn.endswith(('.c', '.h')):
                    continue
                path = os.path.join(dirpath, fn)
                scanned += 1
                for (expr, gran), where in scan(path).items():
                    if where['trunc'] and where['round']:
                        findings.append((path, expr, gran, where))

    print('granule_divergence: scanned %d files' % scanned)
    print('=' * 72)
    if not findings:
        print('no file converts the same quantity both ways')
        return 0

    for path, expr, gran, where in sorted(findings):
        print('\n%s' % path)
        print('    quantity   %s   granule %s' % (expr, gran))
        print('    truncates  line(s) %s' % ', '.join(str(x) for x in where['trunc']))
        print('    rounds     line(s) %s' % ', '.join(str(x) for x in where['round']))
    print('\n%d divergence(s)' % len(findings))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:] or ['.']))
