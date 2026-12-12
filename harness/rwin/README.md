# rwin — measuring the width of a kernel race window, with no device

A loadable module that measures how wide a particular race window is, in
nanoseconds, on your own hardware — and demonstrates why the obvious way to
measure it is wrong by about three orders of magnitude.

No GPU, no device, no hardware of any kind. The window being measured is pure
CPU work: a mutex unlock, a function return, a branch and two dependent loads.
That transcribes.

## The shape

A container guarded by a mutex that every mutator takes. Two paths reach it
holding only a **read** lock on an enclosing rwsem, so they are concurrent
readers and neither excludes the other:

```
path_grow()                        path_return()
  down_read(&pool->lock)             down_read(&pool->lock)
  add_item(group)                    mutex_lock(&group->lock)
    mutex_lock(&group->lock)         list_del(head item)
    list_add(HEAD)                   mutex_unlock(&group->lock)
    mutex_unlock(&group->lock)       release(item)
  <=== W1 ===>
  item = list_first_entry(head)
  <=== W2 ===>
  read item->payload
```

There are **two** windows, and conflating them is how the first version of this
module came to report a positive control that barely fired:

| window | from | to | what a concurrent mutation does |
|---|---|---|---|
| **W1** | the mutex unlock inside `add_item()` | the list-head read | changes **which** element the grower picks |
| **W2** | the pick | the dependent load | the element the grower holds is **released under it** — the use-after-free |

`cross_lo` tests W2. Widening W1 does not move it. `cross_hi` brackets both.

The mutex discipline is not broken — every mutator takes it. The defect is that
`add_item()` returns only a status code, so the caller has no choice but to
re-derive its element from the list head, *after* the lock it was built under
has been dropped. The grower and the returner then contend for the same
element, because one adds at the head and the other takes from it.

This is written as an abstraction deliberately. Nothing here names a driver, a
subsystem or a function in anyone's tree.

## Two bounds, not one number

| counter | meaning | direction |
|---|---|---|
| `cross_lo` | the grower read an element already marked retired | **under**counts: a reuse that clears the flag first hides a real crossing |
| `cross_hi` | the group's retire counter moved during the grow | **over**counts: that retire may have hit a different element |

The true rate is between them. Publishing one number would be a choice dressed
up as a measurement.

## Two widths, and why they disagree

```
w1_block  time a long run of the W1 sequence as ONE block, divide
w2_block  the same for W2 alone (an upper bound: the loop's own branch and
          increment are a visible share of a window this small)
w_probe   read the clock immediately before and after W2
```

`w_block` is the honest one. A `local_clock()` pair costs tens of nanoseconds
and serialises; putting one inside a window a few nanoseconds wide does not
measure the window, it *replaces* it. The module reports the measured cost of a
clock pair alongside both widths, so the inflation factor is derived on your
machine rather than asserted here.

The sharper demonstration is behavioural, not arithmetic. Run the same
configuration twice:

```sh
sudo insmod rwin.ko mode=0 probe=0
sudo insmod rwin.ko mode=0 probe=1
```

The crossing rate goes **up** with `probe=1` — by a factor of 224 on the
machine below. The instrument widened the window it was there to measure. That
is the whole lesson of this module, and every figure quoted for it here was
produced by running it.

## Controls — and why a zero is not a result

```sh
sudo insmod rwin.ko mode=1     # fixed path: mutex held across the re-derivation
sudo insmod rwin.ko mode=2     # window widened deliberately
```

- `mode=1` is the corrected code. Crossings **must** be zero. If they are not,
  the instrument is reporting something other than this window.
- `mode=2` hands the instrument a crossing it cannot miss. Crossings **must**
  be frequent. If they are not, the instrument is blind, and every zero it has
  ever printed is uninterpretable rather than negative.

A race run on its own prints `UNVALIDATED`. A control run that fails prints
`VOID`. Neither is a negative result — a negative result is a claim, and it
needs the same evidence a positive one does.

## What is faithful and what is substituted

Stated up front, because measuring an analogue and reporting it as the subject
is the easiest way to waste a week.

**Faithful:** the lock types and who takes which; `list_add()` at the head and
`list_first_entry()` reading the head; the allocator returning only an `int` so
the caller must re-derive; and the window containing exactly a mutex unlock, a
return, a branch and two dependent loads.

**Substituted:** `release()` does not free. It sets a flag and parks the
element on a free list. In real code the free is a free and the grower's read
is a use-after-free. Substituting the *consequence* keeps the instrument alive
across the event it is measuring and removes any dependence on allocator
behaviour, KASAN, or the element still being mapped — while leaving the window
itself untouched, since the same instructions run between the same two points.

An instrument that shares fate with the thing it measures reports its own death
as a result. That is rule 1 and rule 4 of `../../docs/METHOD.md`, and this is
what obeying them looks like in code.

## Build and run

```sh
make                       # against the running kernel
make KDIR=/path/to/tree    # against a specific tree
```

```sh
sudo insmod rwin.ko growers=2 returners=2 duration_ms=2000
dmesg | tail -20
sudo rmmod rwin
```

The module does its work in `init` and prints a report, so `insmod` blocks for
`duration_ms` and then returns. Everything is in `dmesg`.

| parameter | default | meaning |
|---|---|---|
| `growers` | 2 | threads running the growing path |
| `returners` | 2 | threads running the returning path |
| `duration_ms` | 2000 | measurement duration |
| `mode` | 0 | 0 race, 1 fixed (negative control), 2 widened (positive control) |
| `probe` | 0 | 1 reads the clock inside the window, inflating it |
| `widen_us` | 2 | delay inside the window when `mode=2` |
| `max_items` | 4096 | size of the preallocated element pool |
| `block_reps` | 200000 | iterations for the block timing |
| `seed_items` | 16 | elements pre-linked before the threads start |
| `keep_min` | 1 | elements the returners always leave linked |

Oversubscribe the CPUs to raise the rate: more growers and returners than
cores, on a small VM, is where the window is widest relative to the work.

## Interpreting the output

Measured output, 4-vCPU `qemu-system-aarch64 -M virt -cpu cortex-a57`,
Linux 6.1 arm64, 4 growers and 4 returners. These are this machine's numbers,
not constants — run it on yours.

```
mode=1  cross_lo=0       (0 per 1e6)        w2_block<=5 ns   CONTROL OK (negative)
mode=2  cross_lo=699448  (572527 per 1e6)   w2_block<=4 ns   CONTROL OK (positive)
mode=0  cross_lo=51      (14 per 1e6)       w2_block<=5 ns   probe=0
mode=0  cross_lo=11903   (3135 per 1e6)     w_probe=1742 ns  probe=1
```

Read the last two rows together, because they are the point of the module:

- the window is **at most 5 ns**, and the crossing rate at that width is
  **14 per million** grows
- turning the probe on reports the window as **1742 ns** — inflated **435x** —
  and the measured crossing rate rises to **3135 per million**, a factor of
  **224**

The probe did not measure the window. It replaced it, and then the rate it
reported was a rate for the window the probe had created. A number produced
this way is self-consistent, reproducible, and about the instrument.

The controls are what make the 14 readable: zero on the fixed path, and 57% of
grows when the window is deliberately widened. Without both, `14 per 1e6` is an
uninterpretable number rather than a small one.

The remaining counters are there so you can tell a result from an artifact:

- `noitem` — grows that found no element at the head. These never reached the
  read the window exists for, so they are counted apart and cannot dilute a
  rate. If this is not zero, raise `seed_items` or `keep_min`.
- `nofree` — `add_item()` failures because the element pool was empty. These do
  not count as grows either. A large value only means throughput was wasted;
  raise `max_items`.
- `empty` — returners finding fewer than `keep_min` elements linked, so nothing
  to race with. Large values mean the returners are starved: add growers.

A rate computed over a run where one side was starved is a number about the
harness, not about the window.

Two parameters set the regime. `keep_min` is why `noitem` is zero here: the
returner leaves at least that many elements linked, so the head is always a
real element rather than a pointer aliasing the list head itself. An earlier
version omitted it, read `->retired` out of the group struct, and reported
60789 crossings per million **on the fixed path** — which the negative control
caught and printed as `VOID`. That is the control earning its place.
