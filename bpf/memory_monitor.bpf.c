#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "memory_monitor.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

// 正在进行的页分配入口状态
struct alloc_start {
    unsigned long long start_ns; // 进入 __alloc_pages 时的时间
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_TARGET_TIDS);
    __type(key, unsigned int);
    __type(value, unsigned char);
} target_tids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MEMORY_MAX_INFLIGHT_ALLOCS);
    __type(key, unsigned int);
    __type(value, struct alloc_start);
} inflight_allocs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, MEMORY_ALLOC_RINGBUF_BYTES);
} alloc_events SEC(".maps");


static __always_inline int is_target(unsigned int tid)
{
    return bpf_map_lookup_elem(&target_tids, &tid) != 0;
}

// 将页分配 order 转换为基础页数量
static __always_inline unsigned long long pages_from_order(unsigned int order)
{
    return order < 63 ? 1ULL << order : 0;
}


SEC("fentry/__alloc_pages")
int BPF_PROG(alloc_pages_enter, gfp_t gfp, unsigned int order, int preferred_nid, nodemask_t *nodemask)
{
    unsigned int tid = (unsigned int)bpf_get_current_pid_tgid();
    struct alloc_start start = {};

    if (!is_target(tid))
        return 0;

    start.start_ns = bpf_ktime_get_ns();
    bpf_map_update_elem(&inflight_allocs, &tid, &start, BPF_ANY);
    return 0;
}


SEC("fexit/__alloc_pages")
int BPF_PROG(alloc_pages_exit, gfp_t gfp, unsigned int order, int preferred_nid, nodemask_t *nodemask, struct page *page)
{
    unsigned long long pid_tgid = bpf_get_current_pid_tgid();
    unsigned int tid = (unsigned int)pid_tgid;
    struct memory_alloc_event *event;
    struct alloc_start *start;
    unsigned long long duration;      // 分配耗时
    unsigned long long pages;         // 页数量
    unsigned long long now;           // 返回时间

    if (!is_target(tid))
        return 0;

    start = bpf_map_lookup_elem(&inflight_allocs, &tid);  // 进入时的记录
    if (!start)
        return 0;

    now = bpf_ktime_get_ns();
    duration = now > start->start_ns ? now - start->start_ns : 0;  // 计算耗时
    pages = pages_from_order(order);                               // 根据 order 计算页数

    event = bpf_ringbuf_reserve(&alloc_events, sizeof(*event), 0);
    if (!event)
        goto out;

    event->tid = tid;
    event->tgid = (unsigned int)(pid_tgid >> 32);
    event->cpu = bpf_get_smp_processor_id();
    event->order = order;
    event->preferred_nid = preferred_nid;
    event->gfp_flags = (unsigned int)gfp;
    event->flags = 0;
    if (page)
        event->flags |= MEMORY_ALLOC_F_SUCCESS;
    if (order >= BIG_ALLOC_ORDER)
        event->flags |= MEMORY_ALLOC_F_HUGE;
    event->timestamp_ns = now;
    event->duration_ns = duration;
    event->pages = pages;
    bpf_ringbuf_submit(event, 0);

out:
    bpf_map_delete_elem(&inflight_allocs, &tid); // 删除入口状态
    return 0;
}
