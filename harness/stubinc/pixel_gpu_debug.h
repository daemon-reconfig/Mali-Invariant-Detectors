/* HARNESS STUB for the Google platform's debug/uevent plumbing.
 * The vendor tree's CORE files (backend/gpu/mali_kbase_pm_driver.c,
 * mmu/mali_kbase_mmu_hw_direct.c) reference these unconditionally even when
 * platform/pixel is not the selected platform. All vendor, all out of Arm
 * scope, none in the page-migration path under test.
 */
#ifndef _HARNESS_PIXEL_GPU_DEBUG_H_
#define _HARNESS_PIXEL_GPU_DEBUG_H_
/* self-sufficient: this header is force-included before the TU's own
 * includes, so it cannot rely on bool/__maybe_unused being defined. */
#include <linux/types.h>
#include <linux/compiler.h>
#include <linux/compiler_attributes.h>
struct kbase_device;
/* The vendor's own definitions, copied verbatim from
 * platform/pixel/pixel_gpu_uevent.h so the harness cannot diverge from them.
 * Claiming that header's guard prevents it being loaded on top of this. */
#define _PIXEL_GPU_UEVENT_H_
#define GPU_UEVENT_INFO_LIST                        GPU_UEVENT_INFO(NONE)                           GPU_UEVENT_INFO(CSG_REQ_STATUS_UPDATE)          GPU_UEVENT_INFO(CSG_SUSPEND)                    GPU_UEVENT_INFO(CSG_SLOTS_SUSPEND)              GPU_UEVENT_INFO(CSG_GROUP_SUSPEND)              GPU_UEVENT_INFO(CSG_EP_CFG)                     GPU_UEVENT_INFO(CSG_SLOTS_START)                GPU_UEVENT_INFO(GROUP_TERM)                     GPU_UEVENT_INFO(QUEUE_START)                    GPU_UEVENT_INFO(QUEUE_STOP)                     GPU_UEVENT_INFO(QUEUE_STOP_ACK)                 GPU_UEVENT_INFO(CSG_SLOT_READY)                 GPU_UEVENT_INFO(L2_PM_TIMEOUT)                  GPU_UEVENT_INFO(PM_TIMEOUT)                     GPU_UEVENT_INFO(CSF_RESET_OK)                   GPU_UEVENT_INFO(CSF_RESET_FAILED)               GPU_UEVENT_INFO(TILER_OOM)                      GPU_UEVENT_INFO(PROGRESS_TIMER)                 GPU_UEVENT_INFO(CS_ERROR)                       GPU_UEVENT_INFO(FW_ERROR)                       GPU_UEVENT_INFO(PMODE_EXIT_TIMEOUT)             GPU_UEVENT_INFO(PMODE_ENTRY_FAILURE)            GPU_UEVENT_INFO(GPU_PAGE_FAULT)                 GPU_UEVENT_INFO(MMU_AS_ACTIVE_STUCK)            GPU_UEVENT_INFO(TRACE_BUF_INVALID_SLOT)         GPU_UEVENT_INFO(MAX)
#define GPU_UEVENT_INFO(info) GPU_UEVENT_INFO_##info,
enum gpu_uevent_info { GPU_UEVENT_INFO_LIST };
#undef GPU_UEVENT_INFO
enum gpu_uevent_type { GPU_UEVENT_TYPE_NONE, GPU_UEVENT_TYPE_KMD_ERROR,
		       GPU_UEVENT_TYPE_GPU_RESET, GPU_UEVENT_TYPE_MAX };
struct gpu_uevent { enum gpu_uevent_type type; enum gpu_uevent_info info; };
static inline void __maybe_unused pixel_gpu_uevent_send(struct kbase_device *kbdev,
							const struct gpu_uevent *evt)
{ (void)kbdev; (void)evt; }
static inline void __maybe_unused
pixel_gpu_uevent_kmd_error_send(struct kbase_device *kbdev, const enum gpu_uevent_info info)
{ (void)kbdev; (void)info; }
static inline bool __maybe_unused gpu_debug_dump_registers(struct kbase_device *kbdev)
{ (void)kbdev; return false; }
static inline bool __maybe_unused gpu_debug_dump_pdc_status(struct kbase_device *kbdev)
{ (void)kbdev; return false; }

/* kbase's own tracepoints: declared in mali_linux_trace.h, which only reaches
 * backend/gpu/mali_kbase_pm_driver.c transitively in the vendor platform build.
 * Tracepoints are not part of what is under test. */
#define trace_mali_pm_mcu_state(a, b) do { (void)(a); (void)(b); } while (0)
#define trace_mali_pm_l2_state(a, b)  do { (void)(a); (void)(b); } while (0)

/* Google battery-current-limiter handle. kbase_platform_device_probe() only
 * tests it for NULL and returns -EPROBE_DEFER when absent, so a platform with
 * a BCL must yield non-NULL. QEMU has no BCL; returning a dummy reproduces the
 * shipping platform's control flow instead of deferring the probe forever. */
static int __maybe_unused _harness_bcl_dummy;
static inline void * __maybe_unused google_retrieve_bcl_handle(void)
{ return &_harness_bcl_dummy; }
#endif
