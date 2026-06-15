#ifndef __MEMORY_MONITOR_H
#define __MEMORY_MONITOR_H

#define DEFAULT_MEM_INTERVAL_MS 1000          // 采样周期
#define NSEC_PER_SEC            1000000000ULL
#define BIG_ALLOC_ORDER         9             // 大块页分配阈值
#define MAX_TARGET_TIDS         1024
#define MEMORY_ALLOC_RINGBUF_BYTES (16 * 1024 * 1024)
#define MEMORY_MAX_INFLIGHT_ALLOCS 65536

#define MEMORY_ALLOC_F_SUCCESS  (1U << 0)
#define MEMORY_ALLOC_F_HUGE     (1U << 1)

// 单次页分配完成事件
struct memory_alloc_event {
    unsigned int tid;                    // 触发分配的线程 ID
    unsigned int tgid;                   // 触发分配的进程 ID
    unsigned int cpu;                    // 事件发生所在 CPU
    unsigned int order;                  // 页分配 order
    int preferred_nid;                   // __alloc_pages 的 preferred_nid 参数
    unsigned int gfp_flags;              // __alloc_pages 的 gfp 标志
    unsigned int flags;                  // MEMORY_ALLOC_F_* 标志
    unsigned long long timestamp_ns;     // 分配完成时间
    unsigned long long duration_ns;      // 本次分配耗时
    unsigned long long pages;            // 本次请求的基础页数量
};

#endif
