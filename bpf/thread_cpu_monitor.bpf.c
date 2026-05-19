#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "thread_cpu_monitor.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

// filter_enabled 为 0 时采集所有线程；为 1 时只采集 target_tids 中的线程。
const volatile int filter_enabled = 0;


struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_THREAD_RECORDS);
    __type(key, struct thread_key);
    __type(value, struct thread_cpu_record);
} thread_records SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_TARGET_TIDS);
    __type(key, int);
    __type(value, unsigned char);
} target_tids SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1024 * 1024);
} events SEC(".maps");


// 结束一次 onCPU 片段，累计运行时间并记录最近一次上/下 CPU 时间点
static __always_inline void finish_oncpu(struct thread_cpu_record *record, int tgid, int tid, unsigned long long now, int cpu)
{
    unsigned long long duration;
    struct thread_cpu_event *event;

    if (!record || record->on_start_ns == 0 || now <= record->on_start_ns)
        return;

    duration = now - record->on_start_ns;
    __sync_fetch_and_add(&record->oncpu_ns, duration);
    __sync_fetch_and_add(&record->oncpu_slices, 1);
    record->last_on_start_ns = record->on_start_ns;
    record->last_on_end_ns = now;
    record->last_on_duration_ns = duration;
    record->last_cpu = cpu;

    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event)
        return;
    event->tgid = tgid;
    event->tid = tid;
    event->cpu = cpu;
    event->type = EVENT_ONCPU;
    event->start_ns = record->last_on_start_ns;
    event->end_ns = record->last_on_end_ns;
    event->duration_ns = duration;
    bpf_ringbuf_submit(event, 0);
}


// 结束一次 offCPU 片段，累计等待时间并记录最近一次下/上 CPU 时间点
static __always_inline void finish_offcpu(struct thread_cpu_record *record, int tgid, int tid, unsigned long long now, int cpu)
{
    unsigned long long duration;
    struct thread_cpu_event *event;

    if (!record || record->off_start_ns == 0 || now <= record->off_start_ns)
        return;

    duration = now - record->off_start_ns;
    __sync_fetch_and_add(&record->offcpu_ns, duration);
    __sync_fetch_and_add(&record->offcpu_slices, 1);
    record->last_off_start_ns = record->off_start_ns;
    record->last_off_end_ns = now;
    record->last_off_duration_ns = duration;
    record->last_cpu = cpu;

    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event)
        return;
    event->tgid = tgid;
    event->tid = tid;
    event->cpu = cpu;
    event->type = EVENT_OFFCPU;
    event->start_ns = record->last_off_start_ns;
    event->end_ns = record->last_off_end_ns;
    event->duration_ns = duration;
    bpf_ringbuf_submit(event, 0);
}

// 获取指定线程的记录，不存在时创建。
static __always_inline struct thread_cpu_record *get_record(int tgid, int tid)
{
    struct thread_key key = {
        .tgid = tgid,
        .tid = tid,
    };
    struct thread_cpu_record zero = {};
    struct thread_cpu_record *record;

    record = bpf_map_lookup_elem(&thread_records, &key);
    if (!record) {
        bpf_map_update_elem(&thread_records, &key, &zero, BPF_NOEXIST);
        record = bpf_map_lookup_elem(&thread_records, &key);
    }
    return record;
}


// 处理线程切换事件，记录目标线程下 CPU 和再次上 CPU 的时间
SEC("tp_btf/sched_switch")
int BPF_PROG(handle_sched_switch, bool preempt, struct task_struct *prev, struct task_struct *next, unsigned int prev_state)
{
    unsigned long long now = bpf_ktime_get_ns();
    int cpu = bpf_get_smp_processor_id();
    int prev_tid = BPF_CORE_READ(prev, pid);
    int prev_tgid = BPF_CORE_READ(prev, tgid);
    int next_tid = BPF_CORE_READ(next, pid);
    int next_tgid = BPF_CORE_READ(next, tgid);
    struct thread_cpu_record *record;
    int prev_hit = 1;
    int next_hit = 1;

    if (filter_enabled) {
        prev_hit = 0;
        next_hit = 0;

        if (prev_tid != 0) {
            if (bpf_map_lookup_elem(&target_tids, &prev_tid))
                prev_hit = 1;
        }

        if (next_tid != 0) {
            if (bpf_map_lookup_elem(&target_tids, &next_tid))
                next_hit = 1;
        }

        if (!prev_hit) {
            if (!next_hit)
                return 0;
        }
    }

    if (prev_tid != 0 && prev_hit) {
        record = get_record(prev_tgid, prev_tid);
        if (record) {
            finish_oncpu(record, prev_tgid, prev_tid, now, cpu);
            record->off_start_ns = now;
            record->on_start_ns = 0;
        }
    }

    if (next_tid != 0 && next_hit) {
        record = get_record(next_tgid, next_tid);
        if (record) {
            finish_offcpu(record, next_tgid, next_tid, now, cpu);
            record->on_start_ns = now;
            record->off_start_ns = 0;
        }
    }

    return 0;
}
