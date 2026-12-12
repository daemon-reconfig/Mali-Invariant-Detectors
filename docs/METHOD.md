# Twenty ways a kernel experiment lies to you

Every rule below was earned by a run that produced a confident, self-consistent
result that was wrong. They are in the order a run goes wrong in: first the
instrument, then the result you read off it, then the plumbing that quietly
substitutes one run for another.

This exists because the hardest part of kernel-side measurement is not getting
a number. It is establishing that the number is about the subject.

## The instrument

**1. The observer must not share fate with the trigger.**
One run put the workload, the stressor and the sampler under one parent. The
stressor worked, the parent faulted, and the sampler died in the same instant as
the thing it was sampling. "All counters frozen" and "my observer is dead" are
then indistinguishable -- and a run that died early got read as a structural
law about the subject. One role per process, and the observer outlives the
trigger by construction.

**2. A counter cannot answer an ordering question.**
Four open questions were all of the form *did A precede B*. Aggregate counters
cannot answer any of them, and inferring order from a single captured stack got
both the task and the code path wrong. That is the wrong *kind* of instrument,
not a badly placed one. The replacement was a kernel-side ring buffer of
timestamped records emitted at each node of the cycle.

**3. The instrument must not edit the subject.**
A substring patch inserted a probe and in doing so dedented a `return false`
out of a brace-less `if`, making an allocation path always fail. Two runs then
reported a clean negative with every precondition green. Probe only where
control flow cannot change, add braces before inserting anything, and assert on
the subject's own return values.

**4. The instrument must survive the trigger.**
A probe read placed in a freed-object branch answered the question by dying:
the freed region was both KASAN-poisoned and unmapped, so the load took a
translation fault and killed the handler it was installed in. The marker for
this is now a build-time check that the fatal probe has not come back.

**5. Measure the event, not the level.**
A counter that the hunted event itself resets reads backwards when sampled
afterwards. Count transitions, not occupancy.

**6. Attribute a positive by value, not by count.**
A count cannot distinguish a real hit from an instrument bug. Stamp a signature
only the mechanism under test could have written, and split the tally into
*matched the signature* and *corrupt for some other reason*. This caught a
175-million-hit false positive caused by aliased mappings in the harness.

**7. A probe that returns what it takes cannot create scarcity.**
A role written to raise memory pressure allocated, touched and immediately
released. It was a flawless demander and a useless orchestrator: net demand
zero. If the mechanism needs a resource to be scarce, something has to *hold*
it.

**8. The instrument's own output is part of the workload.**
One run emitted 69,275 console lines, 65% of them from a single per-event
`pr_err`. Console writes are synchronous and serialising; the instrument had
been throttling every run for a dozen runs. Budget the log like a resource.

## The result

**9. A zero is VOID, not negative.**
A run completed both arms, emitted ordered records, destroyed 3,494 contexts
and reported zero events. Every number was correct and the run was worthless,
because the precondition -- memory pressure -- had never been established.
Assert the mechanism's precondition on the same run, and mark the result VOID
rather than negative when it fails. A negative result is a claim; it needs the
same evidence a positive does.

**10. Positive control or VOID.**
A precondition oracle proves the mechanism *could* fire. Only a positive
control proves the instrument can *see* it fire. Five successive instrument
versions each manufactured a negative, and one of those zeros reached a
write-up as a constraint before it was caught. Plant a case you know is
positive, in the target's own idiom, on every run.

**11. Randomness means a missing dimension.**
Three-in-nine identical runs behaving differently is not the subject being
probabilistic; it is a variable you are not recording. Externally identical
runs with different outcomes means the discriminating input is
uninstrumented -- find it before modelling the rate.

**12. Enumerate what erases the evidence.**
Three oracles read zero across five runs because the subject NULLed the very
records they were reading -- the reuse that was being hunted was what destroyed
its own trace. Before trusting an absence, list every writer that could remove
the evidence, and detect synchronously from the causing side into storage the
observer owns.

**13. Bound the window before tracing the impact.**
Two findings were developed at length and then died on a window three orders of
magnitude too small to matter. Measure the gap between the two real source
lines first; everything downstream is conditional on it. Measuring an
*analogue* carefully is worse than not measuring, because the rigour transfers
credibility to the wrong quantity.

**14. Ask which layer owns the effect.**
A measured dependence on an unrelated subsystem turned out to be an artifact of
the emulator's CPU model, not of the subject. Before attributing a result,
decide whether it belongs to the subject, the kernel, the emulator or the
compiler.

**15. Enlarging the workload can extinguish the signal.**
A yield of 40% per call at a small workload went to zero when the regions were
enlarged to get more calls. More work per unit of time is not more opportunity;
it can remove the idle interval the mechanism needs.

## The plumbing

**16. An output directory is not a source directory.**
Edits made in the out-of-tree build directory were silently discarded by the
next sync. Separately, a blanket "copy every differing file" sync destroyed a
local compile fix and copied a MODPOST-generated file, breaking the link. Know
which tree is authoritative, and exclude generated files by name.

**17. `test -x` passes a stale binary.**
It tests existence, not freshness. A failed build leaves the previous binary in
place and every later check agrees that everything is fine. Compare
timestamps, or delete the artifact before building.

**18. A tag collision makes an old log look like a new result.**
A run that never wrote a log was reported as having captured 377 lines -- from
the previous run's file. Remove the log first and assert on its content, not on
its existence.

**19. `pkill -f <pattern>` matches its own command line.**
A launcher that killed stale processes killed its own shell, exiting 15 with an
empty log. `-x` is not the fix either: process names over 15 characters never
match. Check with `pgrep -f` and skip the kill, or match on something the
launcher itself does not contain.

**20. Delivery mangles your code before it runs.**
Two separate instances. A backslash pair collapses to a single backslash per
hop through a heredoc, so a regex word boundary became a literal control byte
and silently never matched -- four investigations before the cause was found.
And writing a file in text mode on one platform injects carriage returns into a
script that another platform then cannot run. Build such characters
programmatically, and assert on the byte count in the delivered file, not on
the string you intended to send.

## Designing a positive you cannot fake

Rules 6 and 10 say to attribute by value and to plant a positive. In practice
that means the result has to be unforgeable by the instrument, and the way to
get there is a per-run secret.

Generate a fresh secret at the start of every run -- an address, a nonce, a
value no previous run could have produced -- and have the mechanism under test
be the only thing that can transport it to where the observer reads. A positive
then counts only when the observed value equals *this* run's secret. A stale
buffer, a reused page, a leftover log or a bug in the observer can all produce
a non-zero reading; none of them can produce today's secret.

Pair it with a matched negative: the identical run with the one step that arms
the mechanism removed, and nothing else changed. The arming step is the only
difference, so a positive in the armed arm and a sentinel value in every
control arm is an attribution, not a correlation. Report the counts from both
arms every time, never the armed arm alone.

Applied to a memory-disclosure question this becomes: write a per-run secret
into the target page, and require the reader to produce that exact value. "The
reader saw non-zero bytes" is not a result. "The reader saw the 8 bytes this
run generated, and the eight control runs saw the sentinel" is.

## Two techniques worth keeping

**Get struct offsets out of the compiler, not the debugger.**
With no `pahole` and a cross-debugger that would not resolve the types, the
cheapest way to learn an offset under the module's real config was to declare a
deliberately ill-typed array whose dimension is the `offsetof` expression. The
compiler prints the number in the error message. No boot, no build of the full
module, no symbols needed.

**The lost build command is in the `.o.cmd` file -- parse it by token grammar.**
Kbuild writes the exact invocation next to every object. Recovering it by
filtering for the flags you expect drops the ones you did not: a filter for
`-D` and `-I` silently discarded a two-token `-include` that was the single
flag the build could not work without.
