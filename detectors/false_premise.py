#!/usr/bin/env python3
"""
false_premise.py - find path-attached validation by what the code CLAIMS.

The other two detectors look for the defect's shape. This one looks for its
documentation. When validation is attached to a path rather than to state, the
site that skips the check very often says so, in a comment, in the form of a
claim about what some OTHER path already guaranteed:

    core/kernel/tee_ta_manager.c   check_params() when CFG_SECURE_DATA_PATH=n
        /*
         * When CFG_SECURE_DATA_PATH is not enabled, SDP memory references
         * are rejected at OP-TEE core entry. Hence here all TAs have same
         * permissions regarding memory reference parameters.
         */
        return true;

    core/kernel/pseudo_ta.c        validate_in_param() when CFG_SECURE_DATA_PATH=n
        /* At this point, core has filled only valid accessible memref mobj */
        return true;

Both claims are true of the legacy set_tmem_param() ingress and false of the FF-A
set_fmem_param() ingress, which performs no such rejection. The comment is the
invariant's only remaining trace, and it names a path rather than a state.

Heuristic: a function that (a) contains a comment deferring validation to
somewhere else and (b) performs no test of its own -- no if/while/switch, no
comparison, no return of anything but a constant success. Those two together are
a validator that validates nothing and explains why it needn't.
"""
import os
import re
import sys

# claims that some other path/time/actor already did the checking
DEFERRAL = re.compile(
    r'\b('
    r'already\s+(?:been\s+)?(?:validated|checked|verified|done)'
    r'|(?:are|is|been)\s+rejected\s+at'
    r'|rejected\s+(?:at|by|in)\s+'
    r'|(?:validated|checked|verified)\s+(?:at|by|in)\s+(?:the\s+)?'
    r'(?:core|caller|entry|boot|registration|creation)'
    r'|core\s+(?:has|have)\s+(?:filled|checked|validated|verified)'
    r'|caller\s+(?:has\s+)?(?:already\s+)?(?:validated|checked|verified|ensures?|guarantees?)'
    r'|guaranteed\s+by'
    r'|(?:can|could)\s+only\s+(?:be|ever|return|contain)'
    r'|must\s+have\s+been\s+(?:validated|checked|verified|set)'
    r'|at\s+this\s+point,?\s+(?:core|the\s+core|all|only)'
    r'|no\s+need\s+to\s+(?:check|validate|verify)'
    r'|safe\s+(?:because|since)'
    r')', re.I)

TRIVIAL_SUCCESS = re.compile(
    r'^\s*return\s*(true|0|TEE_SUCCESS|FFA_[A-Z_]*SUCCESS[A-Z_0-9]*)\s*;\s*$')

# any real decision made inside the function
DECIDES = re.compile(r'\b(if|while|for|switch|assert|panic)\b|[!<>]=|==|&&|\|\|')


def blank_comments_keep_lines(text):
    def blank(m):
        return '\n' * m.group(0).count('\n')
    return re.sub(r'/\*.*?\*/', blank, text, flags=re.S)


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
    lines = raw.split('\n')
    code_only = blank_comments_keep_lines(raw).split('\n')
    code_only = [re.sub(r'//.*', '', ln) for ln in code_only]

    out = []
    funcs = list(functions(code_only))
    for fi, (fstart, fend) in enumerate(funcs):
        body_code = code_only[fstart + 1:fend]
        body_text = lines[fstart:fend + 1]

        # (b) the function makes no decision of its own
        stripped = [ln for ln in body_code if ln.strip()]
        if not stripped:
            continue
        if any(DECIDES.search(ln) for ln in stripped):
            continue
        # and it returns a constant success
        if not any(TRIVIAL_SUCCESS.match(ln) for ln in stripped):
            continue

        # (a) it carries a deferral claim, in the body or the comment just above
        #
        # The lead window MUST stop at the end of the preceding function.
        # Reaching a fixed 14 lines back walks into the previous function's
        # body, so a trivial function sitting after a real validator inherits
        # that validator's deferral comment and is reported. Caught by the
        # negative fixture on 2026-12-06: kbase_fx_plain_true was flagged
        # carrying kbase_fx_real_validator's comment. Any earlier
        # false_premise output may contain the same mis-attribution.
        prev_end = funcs[fi - 1][1] if fi > 0 else -1
        lead = lines[max(0, fstart - 14, prev_end + 1):fstart]
        claim = None
        for ln in lead + body_text:
            m = DEFERRAL.search(ln)
            if m and ('*' in ln or '//' in ln):
                claim = ln.strip().lstrip('/*').lstrip('*').strip()
                break
        if not claim:
            continue

        # the brace may sit on its own line (K&R); walk back to the real
        # signature so the report names the function rather than printing "{"
        k = fstart
        sig = lines[k].strip()
        while sig in ('{', '') and k > 0:
            k -= 1
            sig = lines[k].strip()
        sig = sig.rstrip('{').strip()
        out.append((path, fstart + 1, sig[:72], claim[:110]))
    return out


def main(roots):
    findings, scanned = [], 0
    for root in roots:
        for dirpath, _dirs, files in os.walk(root):
            for fn in files:
                if not fn.endswith(('.c', '.h')):
                    continue
                scanned += 1
                findings += scan(os.path.join(dirpath, fn))

    print('false_premise: scanned %d files' % scanned)
    print('=' * 72)
    for path, line, sig, claim in findings:
        print('\n%s:%d' % (path, line))
        print('    %s' % sig)
        print('    validates nothing, and claims:')
        print('      "%s"' % claim)
    print('\n%d site(s)' % len(findings))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:] or ['.']))
