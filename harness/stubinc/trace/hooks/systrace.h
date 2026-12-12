/* HARNESS STUB: Android GKI vendor-hook header, absent from mainline.
 * Only used by platform/pixel (vendor, out of Arm scope). No-op. */
#ifndef _HARNESS_SYSTRACE_H_
#define _HARNESS_SYSTRACE_H_
#define ATRACE_BEGIN(x) do { (void)(x); } while (0)
#define ATRACE_END()    do { } while (0)
#define ATRACE_INT(a,b) do { (void)(a); (void)(b); } while (0)
#endif
