#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "memory_monitor.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

// 页分配入口状态，仅用于在 fexit 计算耗时和结果。
struct alloc_start {
    unsigned long long start_ns;
    unsigned int order;
    unsigned int gfp_flags;
};

// 缺页入口状态，仅用于在 fexit 计算耗时并保留 fault 地址。
struct fault_start {
    unsigned long long start_ns;
    unsigned long long address;
    unsigned int flags;
};

// direct reclaim 入口状态，仅用于在结束事件计算耗时。
struct reclaim_start {
    unsigned long long start_ns;
};

// 目标进程白名单，key 是进程 PID/TGID。
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_TARGET_PIDS);
    __type(key, unsigned int);
    __type(value, unsigned char);
} target_pids SEC(".maps");

// per-CPU 聚合计数，避免多线程进程在多 CPU 上更新同一 value 产生竞争。
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, MAX_TARGET_PIDS);
    __type(key, unsigned int);
    __type(value, struct memory_counters);
} memory_counters SEC(".maps");

// 缺页处理中间状态，key 是 TID。
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_TARGET_PIDS * 4);
    __type(key, unsigned int);
    __type(value, struct fault_start);
} inflight_faults SEC(".maps");

// 页分配处理中间状态，key 是 TID。
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_TARGET_PIDS * 4);
    __type(key, unsigned int);
    __type(value, struct alloc_start);
} inflight_allocs SEC(".maps");

// direct reclaim 中间状态，key 是 TID。
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_TARGET_PIDS * 4);
    __type(key, unsigned int);
    __type(value, struct reclaim_start);
} inflight_reclaims SEC(".maps");

// 低频详情事件队列，普通周期统计不走 ring buffer。
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, MEMORY_RINGBUF_BYTES);
} events SEC(".maps");

// 判断当前 task 是否属于目标进程，并返回目标 PID 和当前 TID。
static __always_inline unsigned int current_target_pid(unsigned int *tid)
{
    unsigned long long pid_tgid = bpf_get_current_pid_tgid();
    unsigned int cur_tid = (unsigned int)pid_tgid;
    unsigned int cur_pid = (unsigned int)(pid_tgid >> 32);
    unsigned char *target;

    target = bpf_map_lookup_elem(&target_pids, &cur_pid);
    if (!target)
        return 0;

    *tid = cur_tid;
    return cur_pid;
}

// 把页分配 order 转成基础页数量。
static __always_inline unsigned long long pages_from_order(unsigned int order)
{
    if (order >= 63)
        return 0;
    return 1ULL << order;
}

// 采集当前上下文用户栈或内核栈，失败时保持空栈。
static __always_inline void capture_stack(void *ctx, struct stack_snapshot *stack,
                                          unsigned long long flags)
{
    int ret;
    int i;

    stack->depth = 0;
#pragma unroll
    for (i = 0; i < MAX_STACK_DEPTH; i++)
        stack->ips[i] = 0;

    ret = bpf_get_stack(ctx, stack->ips, sizeof(stack->ips), flags);
    if (ret <= 0)
        return;

    stack->depth = ret / (int)sizeof(stack->ips[0]);
    if (stack->depth > MAX_STACK_DEPTH)
        stack->depth = MAX_STACK_DEPTH;
}

// 记录目标进程进入 handle_mm_fault 的时间和 fault 参数。
SEC("fentry/handle_mm_fault")
int BPF_PROG(handle_mm_fault_enter, struct vm_area_struct *vma, unsigned long address,
             unsigned int flags, struct pt_regs *regs)
{
    struct fault_start start = {};
    unsigned int tid;

    if (!current_target_pid(&tid))
        return 0;

    start.start_ns = bpf_ktime_get_ns();
    start.address = address;
    start.flags = flags;
    bpf_map_update_elem(&inflight_faults, &tid, &start, BPF_ANY);
    return 0;
}

// 在 handle_mm_fault 返回时统计缺页类型、耗时，并输出 major/slow 详情。
SEC("fexit/handle_mm_fault")
int BPF_PROG(handle_mm_fault_exit, struct vm_area_struct *vma, unsigned long address,
             unsigned int flags, struct pt_regs *regs, vm_fault_t ret)
{
    struct mem_fault_detail_event *event;
    struct memory_counters *counters;
    struct fault_start *start;
    unsigned long long now;
    unsigned long long duration;
    unsigned int pid;
    unsigned int tid;

    pid = current_target_pid(&tid);
    if (!pid)
        return 0;

    start = bpf_map_lookup_elem(&inflight_faults, &tid);
    if (!start)
        return 0;

    counters = bpf_map_lookup_elem(&memory_counters, &pid);
    if (!counters)
        goto out;

    now = bpf_ktime_get_ns();
    duration = now > start->start_ns ? now - start->start_ns : 0;

    if (ret & VM_FAULT_MAJOR)
        counters->fault_major++;
    else
        counters->fault_minor++;

    if (start->flags & FAULT_FLAG_WRITE)
        counters->fault_write++;
    else
        counters->fault_read++;

    counters->fault_total_ns += duration;
    if (duration > counters->fault_max_ns)
        counters->fault_max_ns = duration;

    // 普通 minor fault 只更新计数，major/slow fault 才发送详情事件。
    if ((ret & VM_FAULT_MAJOR) || duration >= DEFAULT_SLOW_FAULT_NS) {
        if (duration >= DEFAULT_SLOW_FAULT_NS)
            counters->fault_slow++;

        event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
        if (event) {
            event->header.type = EVENT_MEM_FAULT_DETAIL;
            event->header.tid = tid;
            event->address = start->address;
            event->duration_ns = duration;
            event->flags = start->flags;
            event->result = ret;
            capture_stack(ctx, &event->user_stack, BPF_F_USER_STACK);
            capture_stack(ctx, &event->kernel_stack, 0);
            bpf_ringbuf_submit(event, 0);
        }
    }

out:
    bpf_map_delete_elem(&inflight_faults, &tid);
    return 0;
}

// 记录目标进程进入 __alloc_pages 的时间、order 和 gfp flags。
SEC("fentry/__alloc_pages")
int BPF_PROG(alloc_pages_enter, gfp_t gfp, unsigned int order, int preferred_nid,
             nodemask_t *nodemask)
{
    struct alloc_start start = {};
    unsigned int tid;

    if (!current_target_pid(&tid))
        return 0;

    start.start_ns = bpf_ktime_get_ns();
    start.order = order;
    start.gfp_flags = (unsigned int)gfp;
    bpf_map_update_elem(&inflight_allocs, &tid, &start, BPF_ANY);
    return 0;
}

// 在 __alloc_pages 返回时统计分配结果、耗时和大块分配。
SEC("fexit/__alloc_pages")
int BPF_PROG(alloc_pages_exit, gfp_t gfp, unsigned int order, int preferred_nid,
             nodemask_t *nodemask, struct page *page)
{
    struct mem_alloc_detail_event *event;
    struct memory_counters *counters;
    struct alloc_start *start;
    unsigned long long now;
    unsigned long long duration;
    unsigned long long pages;
    unsigned int failed;
    unsigned int detail;
    unsigned int pid;
    unsigned int tid;

    pid = current_target_pid(&tid);
    if (!pid)
        return 0;

    start = bpf_map_lookup_elem(&inflight_allocs, &tid);
    if (!start)
        return 0;

    counters = bpf_map_lookup_elem(&memory_counters, &pid);
    if (!counters)
        goto out;

    now = bpf_ktime_get_ns();
    duration = now > start->start_ns ? now - start->start_ns : 0;
    pages = pages_from_order(start->order);
    failed = page == 0;

    if (failed) {
        counters->alloc_fail_events++;
    } else {
        counters->alloc_events++;
        counters->alloc_pages += pages;
        if (start->order >= BIG_ALLOC_ORDER) {
            counters->huge_alloc_events++;
            counters->huge_alloc_pages += pages;
        }
    }

    counters->alloc_total_ns += duration;
    if (duration > counters->alloc_max_ns)
        counters->alloc_max_ns = duration;

    if (duration >= DEFAULT_SLOW_ALLOC_NS)
        counters->alloc_slow++;

    // 只为失败、慢分配和大块分配输出详情，避免高频日志。
    detail = failed || duration >= DEFAULT_SLOW_ALLOC_NS || start->order >= BIG_ALLOC_ORDER;
    if (detail) {
        event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
        if (event) {
            event->header.type = EVENT_MEM_ALLOC_DETAIL;
            event->header.tid = tid;
            event->order = start->order;
            event->gfp_flags = start->gfp_flags;
            event->failed = failed;
            event->duration_ns = duration;
            capture_stack(ctx, &event->user_stack, BPF_F_USER_STACK);
            capture_stack(ctx, &event->kernel_stack, 0);
            bpf_ringbuf_submit(event, 0);
        }
    }

out:
    bpf_map_delete_elem(&inflight_allocs, &tid);
    return 0;
}

// 统计目标进程上下文中的页释放事件。
SEC("tracepoint/kmem/mm_page_free")
int handle_mm_page_free(struct trace_event_raw_mm_page_free *ctx)
{
    struct memory_counters *counters;
    unsigned int pid;
    unsigned int tid;

    pid = current_target_pid(&tid);
    if (!pid)
        return 0;

    counters = bpf_map_lookup_elem(&memory_counters, &pid);
    if (!counters)
        return 0;

    counters->free_events++;
    counters->free_pages += pages_from_order(ctx->order);
    return 0;
}

// 记录目标进程触发 direct reclaim 的开始时间。
SEC("tracepoint/vmscan/mm_vmscan_direct_reclaim_begin")
int handle_direct_reclaim_begin(struct trace_event_raw_mm_vmscan_direct_reclaim_begin_template *ctx)
{
    struct reclaim_start start = {};
    unsigned int tid;

    if (!current_target_pid(&tid))
        return 0;

    start.start_ns = bpf_ktime_get_ns();
    bpf_map_update_elem(&inflight_reclaims, &tid, &start, BPF_ANY);
    return 0;
}

// 统计 direct reclaim 耗时和回收页数量，并输出详情事件。
SEC("tracepoint/vmscan/mm_vmscan_direct_reclaim_end")
int handle_direct_reclaim_end(struct trace_event_raw_mm_vmscan_direct_reclaim_end_template *ctx)
{
    struct mem_reclaim_detail_event *event;
    struct memory_counters *counters;
    struct reclaim_start *start;
    unsigned long long now;
    unsigned long long duration;
    unsigned int pid;
    unsigned int tid;

    pid = current_target_pid(&tid);
    if (!pid)
        return 0;

    start = bpf_map_lookup_elem(&inflight_reclaims, &tid);
    if (!start)
        return 0;

    counters = bpf_map_lookup_elem(&memory_counters, &pid);
    if (!counters)
        goto out;

    now = bpf_ktime_get_ns();
    duration = now > start->start_ns ? now - start->start_ns : 0;

    counters->reclaim_events++;
    counters->reclaim_pages += ctx->nr_reclaimed;
    counters->reclaim_total_ns += duration;
    if (duration > counters->reclaim_max_ns)
        counters->reclaim_max_ns = duration;
    if (duration >= DEFAULT_SLOW_RECLAIM_NS)
        counters->reclaim_slow++;

    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (event) {
        event->header.type = EVENT_MEM_RECLAIM_DETAIL;
        event->header.tid = tid;
        event->duration_ns = duration;
        event->reclaimed_pages = ctx->nr_reclaimed;
        capture_stack(ctx, &event->user_stack, BPF_F_USER_STACK);
        capture_stack(ctx, &event->kernel_stack, 0);
        bpf_ringbuf_submit(event, 0);
    }

out:
    bpf_map_delete_elem(&inflight_reclaims, &tid);
    return 0;
}
