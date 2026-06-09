#ifndef __MEMORY_MONITOR_H
#define __MEMORY_MONITOR_H

// 基础容量和采样阈值，保持为编译期常量以避免运行时配置状态。
#define MAX_TARGET_PIDS          1024
#define MAX_STACK_DEPTH          64
#define DEFAULT_MEM_INTERVAL_MS  1000
#define DEFAULT_SLOW_FAULT_NS    1000000ULL
#define DEFAULT_SLOW_ALLOC_NS    1000000ULL
#define DEFAULT_SLOW_RECLAIM_NS  1000000ULL
#define MEMORY_RINGBUF_BYTES     (16 * 1024 * 1024)
#define NSEC_PER_SEC             1000000000ULL

// ring buffer 只传输需要事后定位的详情事件。
#define EVENT_MEM_FAULT_DETAIL    1
#define EVENT_MEM_ALLOC_DETAIL    2
#define EVENT_MEM_RECLAIM_DETAIL  3

// order >= 9 约等于 2MB 及以上的大块页分配。
#define BIG_ALLOC_ORDER           9

// BPF 事件公共头只保留分发类型和触发线程 ID。
struct memory_event_header {
    unsigned int type;
    unsigned int tid;
};

// BPF 传给用户态的原始栈 IP 快照。
struct stack_snapshot {
    unsigned int depth;
    unsigned long long ips[MAX_STACK_DEPTH];
};

// 每个目标进程的 per-CPU 累计计数，用户态周期求和并计算 delta。
struct memory_counters {
    unsigned long long fault_minor;
    unsigned long long fault_major;
    unsigned long long fault_read;
    unsigned long long fault_write;
    unsigned long long fault_slow;
    unsigned long long fault_total_ns;
    unsigned long long fault_max_ns;

    unsigned long long alloc_events;
    unsigned long long alloc_pages;
    unsigned long long free_events;
    unsigned long long free_pages;
    unsigned long long alloc_fail_events;
    unsigned long long alloc_slow;
    unsigned long long alloc_total_ns;
    unsigned long long alloc_max_ns;
    unsigned long long huge_alloc_events;
    unsigned long long huge_alloc_pages;

    unsigned long long reclaim_events;
    unsigned long long reclaim_pages;
    unsigned long long reclaim_slow;
    unsigned long long reclaim_total_ns;
    unsigned long long reclaim_max_ns;
};

// major/slow fault 的详情事件。
struct mem_fault_detail_event {
    struct memory_event_header header;
    unsigned long long address;
    unsigned long long duration_ns;
    unsigned int flags;
    unsigned int result;
    struct stack_snapshot user_stack;
    struct stack_snapshot kernel_stack;
};

// failed/slow/huge allocation 的详情事件。
struct mem_alloc_detail_event {
    struct memory_event_header header;
    unsigned int order;
    unsigned int gfp_flags;
    unsigned int failed;
    unsigned long long duration_ns;
    struct stack_snapshot user_stack;
    struct stack_snapshot kernel_stack;
};

// direct reclaim 的详情事件。
struct mem_reclaim_detail_event {
    struct memory_event_header header;
    unsigned long long duration_ns;
    unsigned long long reclaimed_pages;
    struct stack_snapshot user_stack;
    struct stack_snapshot kernel_stack;
};

#endif
