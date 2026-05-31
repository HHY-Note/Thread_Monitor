#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "thread_cpu_monitor.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_TARGET_TIDS);
    __type(key, unsigned int);
    __type(value, struct target_value);
} target_tids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_TARGET_TIDS);
    __type(key, unsigned int);
    __type(value, struct thread_record);
} thread_records SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, SCRATCH_SLOTS);
    __type(key, unsigned int);
    __type(value, struct stack_snapshot);
} stack_scratch SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, MONITOR_RINGBUF_BYTES);
} events SEC(".maps");


static __always_inline void clear_stack_snapshot(struct stack_snapshot *stack)
{
    int i;
    stack->depth = 0;
#pragma unroll
    for (i = 0; i < MAX_STACK_DEPTH; i++)
        stack->ips[i] = 0;
}

// 复制一份固定大小的栈快照。
// BPF 不能使用普通 memcpy 处理这种 map value 到 ringbuf event 的复杂场景，
// 这里用展开循环逐个复制，保证 verifier 能证明访问边界是安全的。
static __always_inline void copy_stack_snapshot(struct stack_snapshot *dst, const struct stack_snapshot *src)
{
    int i;
    dst->depth = src->depth;
#pragma unroll
    for (i = 0; i < MAX_STACK_DEPTH; i++)
        dst->ips[i] = src->ips[i];
}

// 采集当前上下文的用户栈或内核栈。
// flags 传 BPF_F_USER_STACK 时采用户栈，传 0 时采内核栈；结果写入调用方提供的 stack_snapshot。
// 返回地址数量由 bpf_get_stack() 的字节数换算而来，并限制在 MAX_STACK_DEPTH 内。
static __always_inline void capture_stack(void *ctx, struct stack_snapshot *stack, unsigned long long flags)
{
    int ret;
    int depth;

    clear_stack_snapshot(stack);
    ret = bpf_get_stack(ctx, stack->ips, sizeof(stack->ips), flags);
    if (ret <= 0)
        return;

    depth = ret / (int)sizeof(stack->ips[0]);
    if (depth > MAX_STACK_DEPTH)
        depth = MAX_STACK_DEPTH;
    stack->depth = depth;
}

// 判断一个 task 是否是用户指定的目标线程。
// 先用 TID 查 target_tids，再用 task->start_time 校验线程身份，避免 TID 被复用后误采集新线程。
// 第一次匹配时会把精确 start_time 写回 target_value，后续匹配必须完全一致。
static __always_inline int match_target_task(struct task_struct *task, unsigned long long *start_time_out)
{
    struct target_value *target;
    unsigned long long start_time;
    unsigned int tid;

    tid = BPF_CORE_READ(task, pid);
    if (tid == 0)
        return 0;

    target = bpf_map_lookup_elem(&target_tids, &tid);
    if (!target)
        return 0;

    start_time = BPF_CORE_READ(task, start_time);
    if (target->exact_start_time_ns != 0) {
        if (target->exact_start_time_ns != start_time)
            return 0;
    } else {
        if (start_time < target->start_time_min_ns ||
            start_time > target->start_time_max_ns)
            return 0;
        target->exact_start_time_ns = start_time;
    }

    *start_time_out = start_time;
    return 1;
}

// 获取目标线程的 BPF 运行时记录。
// thread_records 以 TID 为 key；如果记录里的 task_start_time_ns 与当前 task 不一致，
// 说明同一个 TID 对应了新 task，需要重置 onCPU/offCPU 状态和已保存的阻塞点栈。
static __always_inline struct thread_record *lookup_thread_record(unsigned int tid, unsigned long long start_time)
{
    struct thread_record *record;

    record = bpf_map_lookup_elem(&thread_records, &tid);
    if (!record)
        return 0;

    if (record->task_start_time_ns != start_time) {
        record->task_start_time_ns = start_time;
        record->flags = 0;
        record->on_start_ns = 0;
        record->oncpu_ns = 0;
        record->switch_out_ns = 0;
        record->wakeup_ns = 0;
        clear_stack_snapshot(&record->offcpu_user_stack);
        clear_stack_snapshot(&record->offcpu_kernel_stack);
    }

    return record;
}

// 在线程切出 CPU 时关闭当前 onCPU 区间。
// 该函数计算本次运行时长，累加线程 CPU 总时间，并通过 ringbuf 发送 CPU 日志所需的数据。
// 如果线程并不处于 onCPU 状态，或时间戳异常，则直接忽略这次调用。
static __always_inline void close_oncpu_slice(unsigned int tid, unsigned long long start_time, struct thread_record *record,
                                              unsigned long long now, unsigned int cpu)
{
    struct oncpu_slice_event *event;
    unsigned long long duration;

    if (!record || !(record->flags & THREAD_F_ONCPU) ||
        record->on_start_ns == 0 || now <= record->on_start_ns)
        return;

    duration = now - record->on_start_ns;
    record->oncpu_ns += duration;
    record->flags &= ~THREAD_F_ONCPU;

    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event)
        return;

    event->header.type = EVENT_ONCPU_SLICE;
    event->header.tid = tid;
    event->header.timestamp_ns = now;
    event->cpu = cpu;
    event->start_ns = record->on_start_ns;
    event->cpu_total_ns = record->oncpu_ns;
    bpf_ringbuf_submit(event, 0);
}

// 在线程切出 CPU 时打开一个 offCPU 区间。
// 这里记录切出时间、清理上一次唤醒状态，并采集用户栈和内核栈作为 WAIT 阻塞点。
// 栈先写入 per-CPU scratch map，再复制回 thread_record，避免在 BPF 栈上放大数组。
static __always_inline void start_offcpu_interval(void *ctx, unsigned int tid, unsigned long long start_time,
                                                  struct thread_record *record, unsigned long long now,
                                                  unsigned int runnable_wait)
{
    struct stack_snapshot *user_stack;
    struct stack_snapshot *kernel_stack;
    unsigned int user_key = SCRATCH_USER;
    unsigned int kernel_key = SCRATCH_KERNEL;

    if (!record)
        return;

    record->flags &= ~(THREAD_F_WAKEUP_SEEN | THREAD_F_RUNNABLE_WAIT);
    record->switch_out_ns = now;
    record->wakeup_ns = 0;
    if (runnable_wait)
        record->flags |= THREAD_F_WAKEUP_SEEN | THREAD_F_RUNNABLE_WAIT;
    clear_stack_snapshot(&record->offcpu_user_stack);
    clear_stack_snapshot(&record->offcpu_kernel_stack);

    user_stack = bpf_map_lookup_elem(&stack_scratch, &user_key);
    kernel_stack = bpf_map_lookup_elem(&stack_scratch, &kernel_key);
    if (!user_stack || !kernel_stack)
        return;

    capture_stack(ctx, user_stack, BPF_F_USER_STACK);
    capture_stack(ctx, kernel_stack, 0);

    record = lookup_thread_record(tid, start_time);
    if (!record)
        return;

    if (record->switch_out_ns == now && record->task_start_time_ns == start_time) {
        copy_stack_snapshot(&record->offcpu_user_stack, user_stack);
        copy_stack_snapshot(&record->offcpu_kernel_stack, kernel_stack);
    }
}

// 在线程再次切入 CPU 时关闭 offCPU 区间。
// 该函数把切出时间、唤醒时间、runnable wait 标志和阻塞点栈发送给用户态，
// 用户态再根据这些字段计算 offCPU、blocked、runqueue 并分类 WAIT 原因。
static __always_inline void close_offcpu_interval(unsigned int tid, unsigned long long start_time,
                                                  unsigned long long now)
{
    struct offcpu_complete_event *event;
    struct thread_record *record;
    unsigned int flags;
    unsigned long long wakeup_ns;

    record = bpf_map_lookup_elem(&thread_records, &tid);
    if (!record)
        return;

    if (record->switch_out_ns == 0 ||
        record->task_start_time_ns != start_time)
        return;

    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        record->switch_out_ns = 0;
        return;
    }

    flags = record->flags;
    wakeup_ns = record->wakeup_ns;
    event->header.type = EVENT_OFFCPU_COMPLETE;
    event->header.tid = tid;
    event->header.timestamp_ns = now;
    event->flags = flags & (THREAD_F_WAKEUP_SEEN | THREAD_F_RUNNABLE_WAIT);
    event->switch_out_ns = record->switch_out_ns;
    event->wakeup_ns = wakeup_ns;
    copy_stack_snapshot(&event->user_stack, &record->offcpu_user_stack);
    copy_stack_snapshot(&event->kernel_stack, &record->offcpu_kernel_stack);
    record->switch_out_ns = 0;

    bpf_ringbuf_submit(event, 0);
}


SEC("tp_btf/sched_switch")
int BPF_PROG(handle_sched_switch, bool preempt, struct task_struct *prev,
             struct task_struct *next, unsigned int prev_state)
{
    struct thread_record *record;
    unsigned long long prev_start_time = 0;
    unsigned long long next_start_time = 0;
    unsigned int prev_tid;
    unsigned int next_tid;
    unsigned long long now;
    unsigned int cpu;
    int prev_match;
    int next_match;

    prev_tid = BPF_CORE_READ(prev, pid);
    next_tid = BPF_CORE_READ(next, pid);
    prev_match = match_target_task(prev, &prev_start_time);
    next_match = match_target_task(next, &next_start_time);
    if (!prev_match && !next_match)
        return 0;

    now = bpf_ktime_get_ns();
    cpu = bpf_get_smp_processor_id();

    if (prev_match) {
        record = lookup_thread_record(prev_tid, prev_start_time);
        close_oncpu_slice(prev_tid, prev_start_time, record, now, cpu);
        start_offcpu_interval(ctx, prev_tid, prev_start_time, record, now,
                              preempt || prev_state == 0);
    }

    if (next_match) {
        record = lookup_thread_record(next_tid, next_start_time);
        close_offcpu_interval(next_tid, next_start_time, now);
        if (record) {
            record->on_start_ns = now;
            record->flags |= THREAD_F_ONCPU;
        }
    }

    return 0;
}


SEC("tp_btf/sched_wakeup")
int BPF_PROG(handle_sched_wakeup, struct task_struct *p)
{
    struct thread_record *record;
    unsigned int tid;
    unsigned long long start_time = 0;
    unsigned long long now;

    tid = BPF_CORE_READ(p, pid);
    if (!match_target_task(p, &start_time))
        return 0;

    record = bpf_map_lookup_elem(&thread_records, &tid);
    if (!record)
        return 0;

    now = bpf_ktime_get_ns();
    if (record->switch_out_ns != 0 &&
        record->task_start_time_ns == start_time &&
        !(record->flags & THREAD_F_WAKEUP_SEEN)) {
        record->wakeup_ns = now;
        record->flags |= THREAD_F_WAKEUP_SEEN;
    }
    return 0;
}


SEC("perf_event")
int sample_oncpu_stack(struct bpf_perf_event_data *ctx)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    struct oncpu_sample_event *event;
    struct thread_record *record;
    unsigned int tid;
    unsigned long long start_time = 0;
    unsigned long long now;
    unsigned long long cpu_time;

    tid = BPF_CORE_READ(task, pid);
    if (!match_target_task(task, &start_time))
        return 0;

    record = lookup_thread_record(tid, start_time);
    if (!record || !(record->flags & THREAD_F_ONCPU) || record->on_start_ns == 0)
        return 0;

    now = bpf_ktime_get_ns();
    if (now <= record->on_start_ns)
        return 0;

    cpu_time = record->oncpu_ns + (now - record->on_start_ns);
    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event)
        return 0;

    event->header.type = EVENT_ONCPU_SAMPLE;
    event->header.tid = tid;
    event->header.timestamp_ns = now;
    event->sample_thread_cpu_ns = cpu_time;
    capture_stack(ctx, &event->user_stack, BPF_F_USER_STACK);
    capture_stack(ctx, &event->kernel_stack, 0);
    bpf_ringbuf_submit(event, 0);
    return 0;
}
