#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "memory_monitor.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

// 正在进行的页分配入口状态
struct alloc_start {
    unsigned long long start_ns; // 进入 __alloc_pages 时的时间
};

// 正在进行的缺页处理入口状态
struct fault_start {
    unsigned long long start_ns; // 进入 handle_mm_fault 时的时间
    unsigned int flags;          // handle_mm_fault 的 fault flags
    unsigned char has_file;      // vma->vm_file 是否存在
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

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MEMORY_MAX_INFLIGHT_FAULTS);
    __type(key, unsigned long long);
    __type(value, struct fault_start);
} inflight_faults SEC(".maps");

// 按目标 TID 保存累计缺页统计，用户态周期读取后自行计算增量和频率。
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_TARGET_TIDS);
    __type(key, unsigned int);
    __type(value, struct memory_fault_stats);
} fault_stats SEC(".maps");


static __always_inline int is_target(unsigned int tid)
{
    return bpf_map_lookup_elem(&target_tids, &tid) != 0;
}

// 将页分配 order 转换为基础页数量
static __always_inline unsigned long long pages_from_order(unsigned int order)
{
    return order < 63 ? 1ULL << order : 0;
}

static __always_inline int is_fault_error(unsigned int ret)
{
    return ret & (VM_FAULT_OOM | VM_FAULT_SIGBUS | VM_FAULT_SIGSEGV);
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


SEC("fentry/handle_mm_fault")
int BPF_PROG(mm_fault_enter, struct vm_area_struct *vma, unsigned long address,
             unsigned int flags, struct pt_regs *regs)
{
    unsigned long long pid_tgid = bpf_get_current_pid_tgid();
    unsigned int tid = (unsigned int)pid_tgid;
    struct fault_start start = {};
    struct file *file = 0;

    if (!is_target(tid))
        return 0;

    // fentry 只保存耗时计算和类型
    start.start_ns = bpf_ktime_get_ns();
    start.flags = flags;
    if (vma)
        BPF_CORE_READ_INTO(&file, vma, vm_file);
    start.has_file = file != 0;
    bpf_map_update_elem(&inflight_faults, &pid_tgid, &start, BPF_ANY);
    return 0;
}


SEC("fexit/handle_mm_fault")
int BPF_PROG(mm_fault_exit, struct vm_area_struct *vma, unsigned long address,
             unsigned int flags, struct pt_regs *regs, vm_fault_t ret)
{
    unsigned long long pid_tgid = bpf_get_current_pid_tgid();
    unsigned int tid = (unsigned int)pid_tgid;
    struct memory_fault_stats zero = {};
    struct memory_fault_stats *stats;
    struct fault_start *start;
    unsigned long long now;
    unsigned long long duration;

    if (!is_target(tid))
        return 0;

    start = bpf_map_lookup_elem(&inflight_faults, &pid_tgid);
    if (!start)
        return 0;

    now = bpf_ktime_get_ns();
    duration = now > start->start_ns ? now - start->start_ns : 0;

    // fault_stats 由 BPF 懒创建，避免用户态为无缺页的目标预置空记录。
    stats = bpf_map_lookup_elem(&fault_stats, &tid);
    if (!stats) {
        bpf_map_update_elem(&fault_stats, &tid, &zero, BPF_NOEXIST);
        stats = bpf_map_lookup_elem(&fault_stats, &tid);
        if (!stats)
            goto out;
    }

    // ret 描述缺页处理结果，fault flags 描述触发缺页的访问类型。
    __sync_fetch_and_add(&stats->total, 1);
    if (ret & VM_FAULT_MAJOR)
        __sync_fetch_and_add(&stats->major, 1);
    else if (!is_fault_error((unsigned int)ret))
        __sync_fetch_and_add(&stats->minor, 1);

    if (start->flags & FAULT_FLAG_WRITE)
        __sync_fetch_and_add(&stats->write, 1);
    else if (start->flags & FAULT_FLAG_INSTRUCTION)
        __sync_fetch_and_add(&stats->instruction, 1);
    else
        __sync_fetch_and_add(&stats->read, 1);

    if (start->has_file)
        __sync_fetch_and_add(&stats->file, 1);
    else
        __sync_fetch_and_add(&stats->anon, 1);

    if (ret & VM_FAULT_DONE_COW)
        __sync_fetch_and_add(&stats->cow, 1);
    if (ret & VM_FAULT_OOM)
        __sync_fetch_and_add(&stats->oom, 1);
    if (ret & VM_FAULT_SIGBUS)
        __sync_fetch_and_add(&stats->sigbus, 1);
    if (ret & VM_FAULT_SIGSEGV)
        __sync_fetch_and_add(&stats->sigsegv, 1);
    __sync_fetch_and_add(&stats->duration_total_ns, duration);

out:
    bpf_map_delete_elem(&inflight_faults, &pid_tgid); // 删除入口状态
    return 0;
}
