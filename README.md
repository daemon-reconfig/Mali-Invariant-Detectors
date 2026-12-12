# invariant-drift

*Static detectors for invariants that drift between where they are established and where they are relied on.*

Static detectors for one defect class in C kernel drivers:

> **an invariant is established on one code path, and relied on at another path
> that is reachable without it.**

Both paths are individually correct, which is why this class survives review and
coverage-guided fuzzing. Written against the Arm Mali `kbase` GPU driver, but the
detectors are source-level and take any C tree.

## The part worth copying: every detector is fixture-gated

A detector reports on a real target **only after proving, on the same run**, that
it fires on planted positives written in the target language's idiom and stays
silent on planted negatives. Otherwise its result is suppressed and reported as
`MISCALIBRATED`.

This exists because a zero from a blind probe is indistinguishable from a zero
from a clean codebase. Two of four detectors here once returned a confident `0`
on a real driver and turned out to be blind to Linux idiom. The gate is in
`detectors/runner.py`; the planted cases are in `detectors/fixtures/`.

```
cd detectors
python3 runner.py /path/to/driver/source
python3 runner.py --only granule_divergence /path/to/source
python3 runner.py --profile /path/to/source      # idiom profile only
```

Exit status is `0` only if every detector that ran was validated. Python 3,
standard library only.

## What is here

Ten detectors are fixture-gated by `runner.py`:

| detector | shape it looks for |
|---|---|
| `granule_divergence` | two paths that disagree on a size/granule unit |
| `reject_then_use` | a value rejected on one path and used on another |
| `cond_init_uncond_free` | conditionally initialised, unconditionally released |
| `false_premise` | a check whose premise a sibling path does not establish |
| `va_freed_census` | stored pointers that outlive the thing they name |
| `latch_without_pin` | a pointer latched for later use with no refcount taken |
| `lock_discipline_divergence` | a field written under one lock, read under another |
| `sidewall_taint` | attacker-writable memory reaching a parser off the obvious path |
| `cached_ptr_across_free` | a pointer cached across a call that can free it |
| `guard_asymmetry` | two sibling implementations of one operation whose guard sets differ |

The rest are not in the gate and are closer to tooling: `container_lock_divergence`
(a container whose *mutators* hold one lock and whose *readers* hold another or
none), `census_migrate_union` (the
Mali-specific detector behind the vendor-confirmed result below), `fn_map`
(function/entry-class mapper), `era_diff` / `era_timeline` (cross-release
differencing), `reentrance_map`, `status_lock_coverage`, `make_fixtures`.

Being honest about that split: ten are calibrated, the others are not, and an
uncalibrated detector's zero means nothing.

## Result: a defect the vendor independently fixed

`census_migrate_union` flagged, in Mali `kbase` **r52p0**, a page-migration
prologue that takes `migrate_lock` for the union *discriminant* and then lets its
callees re-derive the owner from the union **with no lock and no refcount**.

Arm's **r56p0** fixes exactly those two things. Full detail and a reproduction
recipe from two public tarballs: **[docs/vendor-confirmed-finding.md](docs/vendor-confirmed-finding.md)**.

No CVE is claimed. That document explains precisely why not.

## The harness the detectors were written against

`harness/` builds Arm's `kbase` Mali GPU driver out of tree, against a vanilla
arm64 KASAN kernel, under QEMU, with **no GPU**: kernel config, device tree, the
four headers the vendor tree expects and this platform does not have, and a build
script carrying the nine facts that make it link plus three gates that stop it
reporting success when it failed. See **[harness/README.md](harness/README.md)**
for why the kernel version is a load-bearing choice, how to supply a symbol the
vendor platform layer would have provided without patching the driver, and why
the dummy GPU model's default silently tests a different architecture.

Independent of all of that, `harness/rwin/` is a standalone module that
measures the width of a kernel race window on your own hardware with no device
of any kind, carrying a negative control, a positive control, and a measurement
of the instrument's own overhead -- which on a 4-vCPU guest turns out to be
435x the window it is supposed to be measuring.

No exploit code is included, and `harness/README.md` says plainly why.

## Method

**[docs/METHOD.md](docs/METHOD.md)** -- twenty ways a kernel experiment produces
a confident, self-consistent, wrong answer, each one earned by a run that did.
The fixture gate in this repo is rule 10 made mechanical.

## Limits

- **A detector finds only shapes it can express.** Three detectors here could not
  represent a real defect that a fourth later caught, because a `list_add()` is an
  API call rather than a field assignment and the sink vocabulary had no word for
  it. Expect to extend the vocabulary rather than trust the zero.
- Regex and line-structure based, not a full parser: no macro expansion, no
  type resolution, no alias analysis. It proposes candidates for a human.
- Reachability is not proved. A hit says the shape exists, not that an attacker
  gets there.
- Tuned on `kbase` and mainline DRM idiom. On a tree with different conventions,
  run `--profile` first and expect to recalibrate.

## Attribution

Claude (Anthropic) was used throughout as a drafting and tooling assistant, including on
code in this repository. The kernel-version analysis, the harness design, the experiment
designs, and every failure documented in `docs/METHOD.md` are my own, those twenty rules
are twenty of my own mistakes.

## Licence

MIT, see `LICENSE`. All Python here is original work. The fixtures in
`detectors/fixtures/` are planted test cases written in kernel idiom; they are not
copied from any driver source.
