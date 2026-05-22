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
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_TARGET_TIDS);
    __type(key, unsigned int);
    __type(value, struct thread_cpu_record);
} thread_records SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_TARGET_TIDS);
    __type(key, unsigned int);
    __type(value, struct offcpu_state);
} offcpu_states SEC(".maps");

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

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_TARGET_TIDS);
    __type(key, unsigned int);
    __type(value, struct loss_record);
} loss_counters SEC(".maps");

struct target_info {
    unsigned int tid;
    unsigned int slot;
    unsigned long long task_start_time_ns;
};

/* 递增指定目标线程的内部完整性计数器。 */
static __always_inline void count_loss(unsigned int slot, unsigned int id)
{
    struct loss_record *record;

    if (slot >= MAX_TARGET_TIDS || id >= LOSS_COUNTER_COUNT)
        return;

    record = bpf_map_lookup_elem(&loss_counters, &slot);
    if (record)
        __sync_fetch_and_add(&record->counters[id], 1);
}

/* 清空所有 IP 槽位，避免失败后用户态读到过期栈数据。 */
static __always_inline void clear_stack_snapshot(struct stack_snapshot *stack)
{
    int i;
    stack->depth = 0;
#pragma unroll
    for (i = 0; i < MAX_STACK_DEPTH; i++)
        stack->ips[i] = 0;
}

/* 在 map 值之间或从 map 值到事件内存中复制有界栈快照。 */
static __always_inline void copy_stack_snapshot(struct stack_snapshot *dst,
                                                const struct stack_snapshot *src)
{
    int i;
    dst->depth = src->depth;
#pragma unroll
    for (i = 0; i < MAX_STACK_DEPTH; i++)
        dst->ips[i] = src->ips[i];
}

/* 将一份用户栈或内核栈捕获到调用者提供的事件或 map 内存中。 */
static __always_inline void capture_stack(void *ctx, struct stack_snapshot *stack,
                                          unsigned long long flags, unsigned int slot,
                                          unsigned int loss_id)
{
    int ret;
    int depth;

    clear_stack_snapshot(stack);
    ret = bpf_get_stack(ctx, stack->ips, sizeof(stack->ips), flags);
    if (ret <= 0) {
        if (ret < 0)
            count_loss(slot, loss_id);
        return;
    }

    depth = ret / (int)sizeof(stack->ips[0]);
    if (depth > MAX_STACK_DEPTH)
        depth = MAX_STACK_DEPTH;
    stack->depth = depth;
}

/* 将通用身份字段写入事件头。 */
static __always_inline void fill_header(struct monitor_event_header *header, unsigned int type,
                                        const struct target_info *info, unsigned long long timestamp_ns)
{
    header->type = type;
    header->tid = info->tid;
    header->task_start_time_ns = info->task_start_time_ns;
    header->timestamp_ns = timestamp_ns;
}

/* 将 task 与用户态配置的目标匹配，并返回其固定槽位。 */
static __always_inline int match_target_task(struct task_struct *task, struct target_info *info)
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

    if (target->slot >= MAX_TARGET_TIDS)
        return 0;

    info->tid = tid;
    info->slot = target->slot;
    info->task_start_time_ns = start_time;
    return 1;
}

/* 返回目标线程的 onCPU 记录；槽位身份变化时重置该记录。 */
static __always_inline struct thread_cpu_record *lookup_thread_record(const struct target_info *info)
{
    struct thread_cpu_record *record;
    unsigned int slot = info->slot;

    record = bpf_map_lookup_elem(&thread_records, &slot);
    if (!record)
        return 0;

    if (record->tid != info->tid ||
        record->task_start_time_ns != info->task_start_time_ns) {
        record->tid = info->tid;
        record->last_cpu = 0;
        record->oncpu_active = 0;
        record->task_start_time_ns = info->task_start_time_ns;
        record->on_start_ns = 0;
        record->oncpu_ns = 0;
        record->sample_seq = 0;
    }

    return record;
}

/* 目标线程切出 CPU 后发送一个已完成的 CPU 运行片段。 */
static __always_inline void close_oncpu_slice(const struct target_info *info,
                                              struct thread_cpu_record *record,
                                              unsigned long long now, unsigned int cpu)
{
    struct oncpu_slice_event *event;
    unsigned long long duration;

    if (!record || !record->oncpu_active || record->on_start_ns == 0 || now <= record->on_start_ns)
        return;

    duration = now - record->on_start_ns;
    record->oncpu_ns += duration;
    record->oncpu_active = 0;
    record->last_cpu = cpu;

    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        count_loss(info->slot, LOSS_ONCPU_RINGBUF);
        return;
    }

    fill_header(&event->header, EVENT_ONCPU_SLICE, info, now);
    event->cpu = cpu;
    event->reserved = 0;
    event->start_ns = record->on_start_ns;
    event->end_ns = now;
    event->duration_ns = duration;
    event->thread_cpu_after_ns = record->oncpu_ns;
    bpf_ringbuf_submit(event, 0);
}

/* 开始一个阻塞区间，并在不使用 BPF 栈空间的情况下捕获切出点栈。 */
static __always_inline void start_offcpu_interval(void *ctx, const struct target_info *info,
                                                  const struct thread_cpu_record *record,
                                                  unsigned long long now,
                                                  unsigned int runnable_wait)
{
    struct stack_snapshot *user_stack;
    struct stack_snapshot *kernel_stack;
    struct offcpu_state *state;
    unsigned int user_key = SCRATCH_USER;
    unsigned int kernel_key = SCRATCH_KERNEL;
    unsigned int slot = info->slot;

    state = bpf_map_lookup_elem(&offcpu_states, &slot);
    if (!state)
        return;

    state->tid = info->tid;
    state->stack_ready = 0;
    state->task_start_time_ns = info->task_start_time_ns;
    state->switch_out_ns = now;
    state->wakeup_ns = 0;
    state->thread_cpu_at_switch_out_ns = record ? record->oncpu_ns : 0;
    state->wakeup_seen = runnable_wait ? 1 : 0;
    state->runnable_wait = runnable_wait ? 1 : 0;
    clear_stack_snapshot(&state->user_stack);
    clear_stack_snapshot(&state->kernel_stack);

    user_stack = bpf_map_lookup_elem(&stack_scratch, &user_key);
    kernel_stack = bpf_map_lookup_elem(&stack_scratch, &kernel_key);
    if (!user_stack || !kernel_stack)
        return;

    capture_stack(ctx, user_stack, BPF_F_USER_STACK, info->slot, LOSS_OFFCPU_USER_STACK);
    capture_stack(ctx, kernel_stack, 0, info->slot, LOSS_OFFCPU_KERNEL_STACK);

    state = bpf_map_lookup_elem(&offcpu_states, &slot);
    if (!state)
        return;

    if (state->switch_out_ns == now &&
        state->tid == info->tid &&
        state->task_start_time_ns == info->task_start_time_ns) {
        copy_stack_snapshot(&state->user_stack, user_stack);
        copy_stack_snapshot(&state->kernel_stack, kernel_stack);
        state->stack_ready = 1;
    }
}

/* 目标线程再次运行时关闭阻塞区间，并发送一个 WAIT 源事件。 */
static __always_inline void close_offcpu_interval(const struct target_info *info,
                                                  unsigned long long now)
{
    struct offcpu_complete_event *event;
    struct offcpu_state *state;
    unsigned int slot = info->slot;
    unsigned int stack_ready;
    unsigned long long wakeup_ns;

    state = bpf_map_lookup_elem(&offcpu_states, &slot);
    if (!state)
        return;

    if (state->switch_out_ns == 0 ||
        state->tid != info->tid ||
        state->task_start_time_ns != info->task_start_time_ns)
        return;

    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        state->switch_out_ns = 0;
        count_loss(info->slot, LOSS_OFFCPU_RINGBUF);
        return;
    }

    stack_ready = state->stack_ready;
    wakeup_ns = state->wakeup_ns;
    fill_header(&event->header, EVENT_OFFCPU_COMPLETE, info, now);
    event->switch_out_ns = state->switch_out_ns;
    event->thread_cpu_at_switch_out_ns = state->thread_cpu_at_switch_out_ns;
    event->wakeup_seen = state->wakeup_seen;
    event->runnable_wait = state->runnable_wait;
    event->reserved[0] = 0;
    event->reserved[1] = 0;
    event->reserved[2] = 0;
    event->reserved[3] = 0;
    event->reserved[4] = 0;
    event->reserved[5] = 0;
    copy_stack_snapshot(&event->user_stack, &state->user_stack);
    copy_stack_snapshot(&event->kernel_stack, &state->kernel_stack);
    state->switch_out_ns = 0;

    event->switch_in_ns = now;
    event->offcpu_ns = now > event->switch_out_ns ? now - event->switch_out_ns : 0;
    if (event->runnable_wait) {
        event->blocked_ns = 0;
        event->runqueue_wait_ns = event->offcpu_ns;
    } else if (event->wakeup_seen && wakeup_ns > event->switch_out_ns && now >= wakeup_ns) {
        event->blocked_ns = wakeup_ns - event->switch_out_ns;
        event->runqueue_wait_ns = now - wakeup_ns;
    } else {
        event->blocked_ns = event->offcpu_ns;
        event->runqueue_wait_ns = 0;
    }

    if (!stack_ready) {
        count_loss(info->slot, LOSS_OFFCPU_USER_STACK);
        count_loss(info->slot, LOSS_OFFCPU_KERNEL_STACK);
    }

    bpf_ringbuf_submit(event, 0);
}

/* sched_switch 负责关闭 prev 的 CPU 片段，并开启 next 的 CPU 片段。 */
SEC("tp_btf/sched_switch")
int BPF_PROG(handle_sched_switch, bool preempt, struct task_struct *prev,
             struct task_struct *next, unsigned int prev_state)
{
    struct thread_cpu_record *record;
    struct target_info prev_info = {};
    struct target_info next_info = {};
    unsigned long long now;
    unsigned int cpu;

    match_target_task(prev, &prev_info);
    match_target_task(next, &next_info);
    if (prev_info.tid == 0 && next_info.tid == 0)
        return 0;

    now = bpf_ktime_get_ns();
    cpu = bpf_get_smp_processor_id();

    if (prev_info.tid != 0) {
        record = lookup_thread_record(&prev_info);
        close_oncpu_slice(&prev_info, record, now, cpu);
        start_offcpu_interval(ctx, &prev_info, record, now, preempt || prev_state == 0);
    }

    if (next_info.tid != 0) {
        record = lookup_thread_record(&next_info);
        close_offcpu_interval(&next_info, now);
        if (record) {
            record->on_start_ns = now;
            record->oncpu_active = 1;
            record->last_cpu = cpu;
        }
    }

    return 0;
}

/* sched_wakeup 记录被阻塞目标线程变为可运行的时间。 */
SEC("tp_btf/sched_wakeup")
int BPF_PROG(handle_sched_wakeup, struct task_struct *p)
{
    struct target_info info = {};
    struct offcpu_state *state;
    unsigned long long now;
    unsigned int slot;

    if (!match_target_task(p, &info))
        return 0;

    slot = info.slot;
    state = bpf_map_lookup_elem(&offcpu_states, &slot);
    if (!state)
        return 0;

    now = bpf_ktime_get_ns();
    if (state->switch_out_ns != 0 &&
        state->tid == info.tid &&
        state->task_start_time_ns == info.task_start_time_ns &&
        !state->wakeup_seen) {
        state->wakeup_ns = now;
        state->wakeup_seen = 1;
    }
    return 0;
}

/* task-clock perf event 只在目标线程位于 CPU 上时采样用户栈和内核栈。 */
SEC("perf_event")
int sample_oncpu_stack(struct bpf_perf_event_data *ctx)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    struct oncpu_sample_event *event;
    struct thread_cpu_record *record;
    struct target_info info = {};
    unsigned long long now;
    unsigned long long cpu_time;
    unsigned long long sample_seq;

    if (!match_target_task(task, &info))
        return 0;

    record = lookup_thread_record(&info);
    if (!record || !record->oncpu_active || record->on_start_ns == 0)
        return 0;

    now = bpf_ktime_get_ns();
    if (now <= record->on_start_ns)
        return 0;

    cpu_time = record->oncpu_ns + (now - record->on_start_ns);
    sample_seq = record->sample_seq++;
    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        count_loss(info.slot, LOSS_ONCPU_RINGBUF);
        return 0;
    }

    fill_header(&event->header, EVENT_ONCPU_SAMPLE, &info, now);
    event->sample_seq = sample_seq;
    event->sample_thread_cpu_ns = cpu_time;
    capture_stack(ctx, &event->user_stack, BPF_F_USER_STACK, info.slot, LOSS_ONCPU_USER_STACK);
    capture_stack(ctx, &event->kernel_stack, 0, info.slot, LOSS_ONCPU_KERNEL_STACK);
    bpf_ringbuf_submit(event, 0);
    return 0;
}
