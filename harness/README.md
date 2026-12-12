# Running Arm's Mali GPU driver under KASAN, with no GPU

A reproducible environment that boots Arm's `kbase` Mali GPU driver -- an
out-of-tree vendor module written for Android phones -- on vanilla arm64 Linux
under QEMU, instrumented with KASAN, on a platform the vendor tree does not
ship, with no GPU present.

Why that is not just a `make` away: the driver expects an Android common
kernel, a specific SoC vendor's private headers, and real hardware. None of the
three is there. Every section below is a thing that had to be true before it
would load.

## What is here

| file | what it is |
|---|---|
| `build-driver.sh` | the out-of-tree build, carrying the nine facts that make it work and three gates that stop it lying |
| `linux-6.1-kasan.config` | the guest kernel config |
| `virt-mali.dtb` | device tree with a Mali node, for `qemu-system-aarch64 -M virt` |
| `stubinc/` | the four headers the vendor tree includes unconditionally and this platform does not have |
| `rwin/` | a standalone module that measures the width of a race window on your own hardware, with no device at all |

## The kernel version is a load-bearing choice, twice over

**Read the driver's API surface to find its kernel era.** r52p0 calls
`hrtimer_init`, sets `FMODE_UNSIGNED_OFFSET`, and declares
`platform_driver::remove` returning `int`. All three are pre-6.11. The driver
tells you which kernel it belongs on; you do not get to pick, and finding this
out from compile errors one at a time costs hours.

**6.1 and not something newer, for anything about memory reuse.** v6.9
introduced size-segregated vmap node pools. Any experiment that depends on a
freed vmalloc region being handed back to a differently-sized later request
does not survive that change -- the pools keep them apart. "The newest kernel
that builds" is the natural choice and it silently destroys the experiment.
Pick the kernel from the allocator behaviour you need, then accept the API era
that comes with it.

## Supplying a missing symbol without touching the subject

`pixel_gpu_debugfs_init()` is called unconditionally from
`mali_kbase_core_linux.c`, but it is only defined under `platform/pixel/`,
which `CONFIG_MALI_PLATFORM_NAME=vexpress` never compiles. The module cannot
link.

Patching the driver was not acceptable. The entire value of the environment is
that the vendor's bytes run unmodified -- one local edit and every later result
is arguable.

The fix: a helper module that has **zero symbol dependencies on kbase** and
`EXPORT_SYMBOL`s a no-op. Because it depends on nothing in the subject, it can
always be loaded first; the subject then resolves against it at `insmod` time.

> Generalises: to supply a symbol a module is missing, load a module that does
> not depend on it. This works for any out-of-tree module whose vendor platform
> layer you do not have.

The second missing symbol went the other way. `vm_unmapped_area` is not
exported by vanilla 6.1, so `EXPORT_SYMBOL_GPL` was added to `mm/mmap.c` --
a change to the *kernel*, not to the driver. Which side of that boundary a
change lands on is the whole question: Android's common kernel exports it
anyway, so the environment is not fabricated, and the subject stays pristine.

## The GPU model ID silently selects the architecture

With `CONFIG_MALI_NO_MALI=y` the driver drives a built-in dummy model instead
of hardware. Which model is chosen by the `no_mali_gpu=` module parameter, and
the harness default `tMIx` is **first-generation Bifrost, not a CSF part**. A
CSF driver running against a `tMIx` model takes different paths through the
entire command-stream layer, and nothing warns you. Pass `no_mali_gpu=tTIx`.

Worth knowing what the dummy model is *not*: a doorbell write to it only sets
an interrupt bit. It cannot issue a GPU memory access. Everything CPU-side --
ioctl paths, locking, allocation, teardown, fault handling -- runs faithfully;
anything that needs the GPU itself to read or write memory needs real hardware,
and no emulator closes that gap.

## Verifying the tree is unmodified, without arguing in a circle

"Confirm the driver is pristine" is the easiest check in the project to get
wrong, and it was gotten wrong here first: the manifest was generated from the
build tree and then the build tree was checked against it. That passes
unconditionally. Forty-odd files actually differed.

> Rule: the reference must be a **different artifact** from the subject.
> Generate the manifest from the vendor's distributed archive; check the staged
> build tree against that. 410 files, zero mismatches, or it is not pristine.

## Three gates, because a build that failed can still exit 0

1. **Compile flags unchanged from the previous build.** Read back from the
   generated `.o.cmd` file and diffed. Catches config drift between runs, which
   otherwise shows up much later as an unexplained behaviour change.
2. **No module-internal symbol left undefined.** `KBUILD_MODPOST_WARN=1` is
   required here (there is no `Module.symvers`), and it downgrades real
   unresolved-symbol errors to warnings too. So the check is done directly on
   the linked object: any undefined `kbase*`/`mali*`/`pixel*` symbol means
   `insmod` will fail, and the build is a failure even though `make` said 0.
3. **Every instrument marker read back out of the linked `.ko`.** Not out of
   the source. A compile that silently dropped a file still exits 0 and still
   produces a loadable module; the only honest check reads the strings out of
   the artifact you are about to boot. `ABSENT` is the other half -- a probe
   you deliberately removed creeps back in from a stale object file.

## Usage

```sh
export TOOLCHAIN_BIN=/path/to/aarch64-none-linux-gnu/bin
export KERN=/path/to/linux-6.1-kasan      # built with linux-6.1-kasan.config
export SRC=/path/to/vendor/mali_kbase     # pristine, verified against the archive
export DST=/path/to/build-dir/mali_kbase
export STUB=/path/to/stubinc
./build-driver.sh
```

Boot with `-M virt`, the supplied DTB, and `no_mali_gpu=tTIx` on the kernel
command line. The guest needs the helper module loaded before `mali_kbase`.

## rwin: measuring a race window with no device

`rwin/` is independent of everything above -- it needs no vendor driver, no
device tree and no GPU, only a kernel to build against. It reproduces a lock
shape that recurs in real drivers (mutators under a mutex, two racing paths
holding only a read lock on an enclosing rwsem) and measures how wide the
resulting window is, with both a negative and a positive control, and with the
instrument's own overhead measured rather than assumed.

On a 4-vCPU QEMU guest the window is at most 5 ns and crossings run at 14 per
million -- and turning on the obvious way to measure it reports 1742 ns and
raises the apparent rate 224-fold. See `rwin/README.md`.

## What is deliberately not here

No exploit code, no proof-of-concept, no crash reproducer, no oracle patches.
Some of the defects this environment was built to study are not yet fixed
upstream, and the code that drives them stays out of a public repository until
they are. What is published is the environment and the method, which is the
reusable half regardless.
