#ifndef __THREAD_CPU_MONITOR_H
#define __THREAD_CPU_MONITOR_H

#define MAX_TARGET_TIDS          1024              // 单次最多监控的目标线程数量。
#define MAX_STACK_DEPTH          64                // 每次用户栈或内核栈最多保存的调用帧数量。
#define DEFAULT_SAMPLE_HZ        500               // onCPU 调用栈采样频率。
#define NSEC_PER_SEC             1000000000ULL     // 纳秒和秒之间的换算常量。
#define MONITOR_RINGBUF_BYTES    (16 * 1024 * 1024)// BPF 到用户态事件队列大小。

#define SCRATCH_USER             0                 // per-CPU 临时栈 map 中的用户栈槽位。
#define SCRATCH_KERNEL           1                 // per-CPU 临时栈 map 中的内核栈槽位。
#define SCRATCH_SLOTS            2                 // 临时栈 map 总槽位数。

#define EVENT_ONCPU_SLICE        1                 // 线程完成一段 onCPU 运行后发送的事件。
#define EVENT_ONCPU_SAMPLE       2                 // onCPU 采样器捕获到调用栈后发送的事件。
#define EVENT_OFFCPU_COMPLETE    3                 // 线程完成一段 offCPU 等待后发送的事件。

#define THREAD_F_ONCPU           (1U << 0)         // BPF 状态位：线程当前正在 CPU 上运行。
#define THREAD_F_WAKEUP_SEEN     (1U << 1)         // BPF 状态位：offCPU 区间内已经看到唤醒事件。
#define THREAD_F_RUNNABLE_WAIT   (1U << 2)         // BPF 状态位：线程是 runnable 状态下被切出 CPU。

struct monitor_event_header {
    unsigned int type;                             // EVENT_* 事件类型，用户态先读它再分发事件。
    unsigned int tid;                              // 事件所属目标线程 ID。
    unsigned long long timestamp_ns;               // 事件发生时的 bpf_ktime_get_ns() 时间。
};

struct target_value {
    unsigned long long start_time_min_ns;          // /proc/<tid>/stat 启动 tick 换算后的最小可能 start_time。
    unsigned long long start_time_max_ns;          // /proc/<tid>/stat 启动 tick 换算后的最大可能 start_time。
    unsigned long long exact_start_time_ns;        // BPF 首次匹配目标后写入的精确 task->start_time。
};

struct stack_snapshot {
    unsigned int depth;                            // ips 数组中有效调用帧数量。
    unsigned long long ips[MAX_STACK_DEPTH];       // bpf_get_stack() 采集到的原始指令地址。
};

struct thread_record {
    unsigned int flags;                            // THREAD_F_* 运行状态位。
    unsigned long long task_start_time_ns;         // 当前 TID 对应 task 的精确启动时间，用于避免 TID 复用误匹配。
    unsigned long long on_start_ns;                // 当前 onCPU 区间开始时间，0 表示当前没有打开的 onCPU 区间。
    unsigned long long oncpu_ns;                   // 已完成 onCPU 区间累计时间。
    unsigned long long switch_out_ns;              // 当前 offCPU 区间开始时间，0 表示没有打开的 offCPU 区间。
    unsigned long long wakeup_ns;                  // 当前 offCPU 区间内观测到的唤醒时间。
    struct stack_snapshot offcpu_user_stack;       // 线程切出 CPU 时采集的用户态阻塞点栈。
    struct stack_snapshot offcpu_kernel_stack;     // 线程切出 CPU 时采集的内核态阻塞点栈。
};


// 以下是发送到用户态使用的数据结构定义。每种事件类型对应一个结构体。

struct oncpu_slice_event {
    struct monitor_event_header header;            // 公共事件头。
    unsigned int cpu;                              // 这段 onCPU 时间运行所在的 CPU。
    unsigned long long start_ns;                   // 这段 onCPU 时间的开始时间。
    unsigned long long cpu_total_ns;               // 发送事件后线程已完成的累计 onCPU 时间。
};

struct oncpu_sample_event {
    struct monitor_event_header header;            // 公共事件头。
    unsigned long long sample_thread_cpu_ns;       // 采样点对应的线程累计 CPU 时间。
    struct stack_snapshot user_stack;              // 采样点用户栈。
    struct stack_snapshot kernel_stack;            // 采样点内核栈。
};

struct offcpu_complete_event {
    struct monitor_event_header header;            // 公共事件头，timestamp_ns 是线程再次切入 CPU 的时间。
    unsigned int flags;                            // THREAD_F_WAKEUP_SEEN 和 THREAD_F_RUNNABLE_WAIT 的组合。
    unsigned long long switch_out_ns;              // 线程切出 CPU 的时间。
    unsigned long long wakeup_ns;                  // 线程被唤醒的时间，没有唤醒事件时为 0。
    struct stack_snapshot user_stack;              // offCPU 开始时的用户态阻塞点栈。
    struct stack_snapshot kernel_stack;            // offCPU 开始时的内核态阻塞点栈。
};

#endif
