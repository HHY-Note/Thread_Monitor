#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "memory_monitor.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

// 保存一次正在进行的页分配入口状态，用于在 fexit 计算耗时和页数
struct alloc_start {
    unsigned long long start_ns; // 进入 __alloc_pages 时的内核单调时间
    unsigned int order;          // 页分配 order，基础页数量为 1 << order
};


struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_TARGET_TIDS);
    __type(key, unsigned int);
    __type(value, unsigned char);
} target_tids SEC(".maps");

// 每个目标 TID 的 per-CPU 累计分配计数
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, MAX_TARGET_TIDS);   // 每个目标 TID 一份 per-CPU value
    __type(key, unsigned int);              // key 是线程 ID/TID
    __type(value, struct memory_counters);  // value 是共享计数结构
} counters SEC(".maps");

// __alloc_pages 入口和返回之间的临时状态
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_TARGET_TIDS * 4); // 允许每个目标线程有少量并发/嵌套余量
    __type(key, unsigned int);                // key 是线程 ID/TID
    __type(value, struct alloc_start);        // value 是入口时间和 order
} inflight_allocs SEC(".maps");


static __always_inline int is_target(unsigned int tid)
{
    return bpf_map_lookup_elem(&target_tids, &tid) != 0;
}

// 将页分配 order 转换为基础页数量
static __always_inline unsigned long long pages_from_order(unsigned int order)
{
    return order < 63 ? 1ULL << order : 0;
}

// __alloc_pages 入口挂点：记录目标线程本次页分配的开始时间和 order
SEC("fentry/__alloc_pages")
int BPF_PROG(alloc_pages_enter, gfp_t gfp, unsigned int order, int preferred_nid,
             nodemask_t *nodemask)
{
    unsigned int tid = (unsigned int)bpf_get_current_pid_tgid();
    struct alloc_start start = {};                              // 本次分配的入口状态。

    if (!is_target(tid))
        return 0;

    start.start_ns = bpf_ktime_get_ns();                         // 记录入口时间
    start.order = order;                                         // 记录分配阶数
    bpf_map_update_elem(&inflight_allocs, &tid, &start, BPF_ANY); // 保存入口状态供 fexit 使用
    return 0;
}

// __alloc_pages 返回挂点：统计成功/失败、页数、耗时和大块页分配
SEC("fexit/__alloc_pages")
int BPF_PROG(alloc_pages_exit, gfp_t gfp, unsigned int order, int preferred_nid,
             nodemask_t *nodemask, struct page *page)
{
    unsigned int tid = (unsigned int)bpf_get_current_pid_tgid();
    struct memory_counters *c;                                  // 当前 TID 的 per-CPU 计数 value
    struct alloc_start *start;                                  // 入口保存的开始时间和 order
    unsigned long long duration;                                // 本次分配耗时，单位纳秒
    unsigned long long pages;                                   // 本次分配对应的基础页数量
    unsigned long long now;                                     // 返回时的内核单调时间

    if (!is_target(tid))
        return 0;

    start = bpf_map_lookup_elem(&inflight_allocs, &tid);
    if (!start)
        return 0;

    c = bpf_map_lookup_elem(&counters, &tid); // 查找该 TID 的 per-CPU 计数
    if (!c)                                   // 理论上用户态已初始化；缺失时只清理入口状态
        goto out;

    now = bpf_ktime_get_ns();                                      // 获取返回时间
    duration = now > start->start_ns ? now - start->start_ns : 0;  // 计算耗时
    pages = pages_from_order(start->order);                        // 根据 order 计算页数

    if (page) {
        c->alloc_events++;               // 成功分配次数
        c->alloc_pages += pages;         // 成功分配页数
        if (start->order >= BIG_ALLOC_ORDER) { // 大块页分配
            c->huge_alloc_events++;       // 大块页分配次数
            c->huge_alloc_pages += pages; // 大块页页数
        }
    } else {
        c->alloc_fail_events++;          // 累加失败次数
    }

    c->alloc_total_ns += duration;       // 总耗时
    if (duration > c->alloc_max_ns)      // 更新启动以来最大分配耗时
        c->alloc_max_ns = duration;

out:
    bpf_map_delete_elem(&inflight_allocs, &tid); // 删除入口状态，避免过期数据占用 map
    return 0;
}
