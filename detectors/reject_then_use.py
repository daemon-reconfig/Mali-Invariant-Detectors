#!/usr/bin/env python3
"""
reject_then_use.py - detector for the control-flow arm of path-attached validation.

Motivating defect (found by hand first; this detector re-derives it):

    core/arch/arm/mm/mobj_ffa.c   mobj_ffa_get_by_cookie()
        } else if (is_mobj_ffa_prm(&mf->mobj) && internal_offs) {
                mf = NULL;                              <-- reject
        }
        SLIST_INSERT_HEAD(&shm_head, mf, link);         <-- and use it anyway

This is what a graft looks like in control flow. The function was written for one
object type, so its tail unconditionally consumes the variable. A branch for the
second type was added that "rejects" by nulling the variable -- correct in a
function that returns straight after, wrong in one that falls through to a shared
tail. Normal world reached the tail and halted the secure world.

Heuristic, deliberately narrow so the output is triageable by hand:
  1. inside a function, find `X = NULL;` that sits INSIDE a conditional block
     (brace depth greater than the function's own body depth)
  2. walk forward to the first subsequent mention of X
  3. report when that mention DEREFERENCES X (`X->`, `*X`, `X[`) or hands it to a
     known container macro, and nothing between re-tests X or leaves the function

Anything that re-tests X (`if (X)`, `if (!X)`), returns, or gotos before the use
is correct code and is not reported.
"""
import os
import re
import sys

FUNC_START = re.compile(r'^[A-Za-z_][A-Za-z0-9_ \t\*]*\([^;]*\)\s*$')
ASSIGN_NULL = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*NULL\s*;')
# A "consuming" call is one that dereferences the pointer through a macro/function
# where the source text shows no explicit `->`. OP-TEE uses BSD-queue macros
# (uppercase SLIST_/TAILQ_); Hafnium/Linux use lowercase list_ helpers. Covering
# both is what lets the same detector run honestly across codebases; without the
# lowercase family a Hafnium `list_prepend(l, x)` after `x = NULL` would be missed.
CONSUMING_MACRO = re.compile(
    r'\b(?:(?:SLIST|TAILQ|LIST|STAILQ|CIRCLEQ)_[A-Z_]+'
    r'|list_(?:prepend|append|insert|remove|entry|push|pop))\s*\(')


def strip_comments(text):
    """Blank out comments WITHOUT changing the line count.

    A plain re.sub that deletes a multi-line comment also deletes the newlines
    inside it, which silently shifts every reported line number after the first
    block comment in the file. Preserve the newlines.
    """
    def blank(m):
        return '\n' * m.group(0).count('\n')
    text = re.sub(r'/\*.*?\*/', blank, text, flags=re.S)
    text = re.sub(r'//.*', '', text)
    return text


def functions(lines):
    """Yield (start_idx, end_idx) for each top-level function body."""
    i = 0
    n = len(lines)
    while i < n:
        if lines[i].startswith('}'):
            i += 1
            continue
        if lines[i].rstrip().endswith('{') and not lines[i].startswith((' ', '\t', '#')):
            depth = 0
            j = i
            while j < n:
                depth += lines[j].count('{') - lines[j].count('}')
                if depth == 0 and j > i:
                    yield i, j
                    break
                j += 1
            i = j + 1
        else:
            i += 1


def depth_at(lines, start, idx):
    d = 0
    for k in range(start, idx):
        d += lines[k].count('{') - lines[k].count('}')
    return d


def scan(path):
    try:
        with open(path, 'r', errors='replace') as fh:
            raw = fh.read()
    except OSError:
        return []
    lines = strip_comments(raw).split('\n')
    out = []

    for fstart, fend in functions(lines):
        for i in range(fstart + 1, fend):
            m = ASSIGN_NULL.match(lines[i])
            if not m:
                continue
            var = m.group(1)
            # must be inside a conditional, i.e. deeper than the function body
            if depth_at(lines, fstart, i) <= 1:
                continue

            # walk forward for the first real mention of var
            word = re.compile(r'\b%s\b' % re.escape(var))
            for j in range(i + 1, fend):
                line = lines[j]

                # Terminators must be tested on EVERY line, not only lines that
                # mention the variable -- a bare `break;` or a new `case` label
                # ends this path whether or not the variable appears on it.
                # `break`/`continue` leave the enclosing loop or switch; a case
                # label starts an arm that never runs in the same pass.
                if re.match(r'\s*(return|goto|break|continue)\b', line):
                    break
                if re.match(r'\s*(case\b|default\s*:)', line):
                    break
                # `else` opens the alternative arm: code there is exclusive with
                # the branch that nulled the variable and never follows it.
                # The real defect looks different -- the assignment's block
                # CLOSES and the use sits in the shared tail below it -- so this
                # terminator removes the if/else shape without hiding that one.
                if re.match(r'\s*\}?\s*else\b', line):
                    break

                if not word.search(line):
                    continue
                # a re-test makes this correct code
                if re.search(r'if\s*\(\s*!?\s*%s\b' % re.escape(var), line):
                    break
                deref = (re.search(r'\b%s\s*->' % re.escape(var), line) or
                         re.search(r'\*\s*%s\b' % re.escape(var), line) or
                         re.search(r'\b%s\s*\[' % re.escape(var), line))
                macro = CONSUMING_MACRO.search(line)
                if deref or macro:
                    fname = lines[fstart].strip()[:70]
                    out.append((path, j + 1, var, fname, line.strip()[:78]))
                break
    return out


def main(roots):
    findings = []
    scanned = 0
    for root in roots:
        for dirpath, _dirs, files in os.walk(root):
            for fn in files:
                if not fn.endswith('.c'):
                    continue
                scanned += 1
                findings += scan(os.path.join(dirpath, fn))

    print('reject_then_use: scanned %d files' % scanned)
    print('=' * 72)
    for path, line, var, fname, text in findings:
        print('\n%s:%d' % (path, line))
        print('    in      %s' % fname)
        print('    var     %s  set to NULL inside a conditional, then:' % var)
        print('    use     %s' % text)
    print('\n%d candidate(s)' % len(findings))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:] or ['.']))
