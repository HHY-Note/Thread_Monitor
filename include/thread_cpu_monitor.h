#ifndef __THREAD_CPU_MONITOR_H
#define __THREAD_CPU_MONITOR_H

/*
 * BPF 程序与用户态采集器共用的协议定义。
 * 保持为普通 C 头文件，便于 clang -target bpf 和用户态编译器同时包含。
 */

#define MAX_TARGET_TIDS          1024
#define MAX_STACK_DEPTH          64
#define DEFAULT_SAMPLE_HZ        500
#define NSEC_PER_SEC             1000000000ULL
#define MONITOR_RINGBUF_BYTES    (16 * 1024 * 1024)
#define MAX_EVENT_BYTES_PER_SEC  (32 * 1024 * 1024)
#define EXPECTED_SWITCH_PER_SEC  1000

#define SCRATCH_USER             0
#define SCRATCH_KERNEL           1
#define SCRATCH_SLOTS            2

#define EVENT_ONCPU_SLICE        1
#define EVENT_ONCPU_SAMPLE       2
#define EVENT_OFFCPU_COMPLETE    3

#define LOSS_ONCPU_RINGBUF       0
#define LOSS_OFFCPU_RINGBUF      1
#define LOSS_ONCPU_USER_STACK    2
#define LOSS_ONCPU_KERNEL_STACK  3
#define LOSS_OFFCPU_USER_STACK   4
#define LOSS_OFFCPU_KERNEL_STACK 5
#define LOSS_SAMPLE_GAP          6
#define LOSS_ONCPU_TAIL_INCOMPLETE 7
#define LOSS_OFFCPU_TAIL_INCOMPLETE 8
#define LOSS_COUNTER_COUNT       9

/* 每个目标线程的完整性计数器；用户态会汇总到 SUMMARY 的 loss 字段。 */
struct loss_record {
    unsigned long long counters[LOSS_COUNTER_COUNT]; /* 各个 loss_counter_id 对应的计数值。 */
};

/* 一个目标项通过 TID 寻址，并指向固定的状态槽位。 */
struct target_value {
    unsigned int slot;                         /* 每目标 BPF 数组 map 中的索引。 */
    unsigned long long start_time_min_ns;      /* 从 /proc/<tid>/stat start tick 得到的下界。 */
    unsigned long long start_time_max_ns;      /* 从 /proc/<tid>/stat start tick 得到的上界。 */
    unsigned long long exact_start_time_ns;    /* BPF 观测到 task->start_time 后写入的精确值。 */
};

/* 会复制到 BPF 状态和每个事件中的目标身份信息。 */
struct monitor_event_header {
    unsigned int type;                         /* EVENT_* 类型。 */
    unsigned int tid;                          /* 目标线程 ID。 */
    unsigned long long task_start_time_ns;     /* task_struct start_time，用于规避 TID 复用。 */
    unsigned long long timestamp_ns;           /* bpf_ktime_get_ns() 返回的单调时间戳。 */
};

/* 存放在固定 BPF 数组槽位中的每目标 onCPU 统计状态。 */
struct thread_cpu_record {
    unsigned int tid;                          /* 当前绑定到该槽位的 TID。 */
    unsigned int last_cpu;                     /* 线程上一次运行所在的 CPU。 */
    unsigned int oncpu_active;                 /* 非零表示线程当前正在 CPU 上运行。 */
    unsigned long long task_start_time_ns;     /* 该记录对应的精确任务身份。 */
    unsigned long long on_start_ns;            /* 当前 onCPU 片段开始时间。 */
    unsigned long long oncpu_ns;               /* 已完成的 onCPU 总时间。 */
    unsigned long long sample_seq;             /* 单调递增的 onCPU 采样序号。 */
};

/* 有界栈快照；用户态只读取 ips[0, depth) 范围。 */
struct stack_snapshot {
    unsigned int depth;                        /* 有效 IP 数量；0 表示空栈或采集失败。 */
    unsigned long long ips[MAX_STACK_DEPTH];   /* bpf_get_stack() 返回的原始指令指针。 */
};

/* 目标线程离开 CPU 时发送的事件。 */
struct oncpu_slice_event {
    struct monitor_event_header header;        /* 通用事件身份信息。 */
    unsigned int cpu;                          /* 运行该片段的 CPU。 */
    unsigned int reserved;                     /* 保持后续 64 位字段对齐。 */
    unsigned long long start_ns;               /* 片段开始时间。 */
    unsigned long long end_ns;                 /* 片段结束时间。 */
    unsigned long long duration_ns;            /* end_ns - start_ns。 */
    unsigned long long thread_cpu_after_ns;    /* 该片段后已完成的线程 CPU 时间。 */
};

/* 固定频率 task-clock 采样器发送的事件。 */
struct oncpu_sample_event {
    struct monitor_event_header header;        /* 通用事件身份信息。 */
    unsigned long long sample_seq;             /* 每线程采样序号。 */
    unsigned long long sample_thread_cpu_ns;   /* 本次采样时的线程 CPU 时间。 */
    struct stack_snapshot user_stack;          /* 采样点捕获的用户栈。 */
    struct stack_snapshot kernel_stack;        /* 采样点捕获的内核栈。 */
};

/* 单个目标槽位中的 offCPU 状态数据。switch_out_ns 为 0 表示当前无未闭合区间。 */
struct offcpu_state {
    unsigned int tid;                          /* 绑定到该 offCPU 状态的 TID。 */
    unsigned int stack_ready;                  /* 非零表示切出点栈已经采集完成。 */
    unsigned long long task_start_time_ns;     /* 该状态对应的精确任务身份。 */
    unsigned long long switch_out_ns;          /* 线程离开 CPU 的时间。 */
    unsigned long long wakeup_ns;              /* 线程被唤醒的时间。 */
    unsigned long long thread_cpu_at_switch_out_ns; /* 线程切出时的 CPU 时间。 */
    unsigned char wakeup_seen;                 /* 非零表示已经观测到 sched_wakeup 或该区间本来就是可运行等待。 */
    unsigned char runnable_wait;               /* 非零表示线程以可运行状态被切出 CPU。 */
    unsigned char reserved[6];                 /* 保持栈快照按 8 字节对齐。 */
    struct stack_snapshot user_stack;          /* 切出时捕获的阻塞点用户栈。 */
    struct stack_snapshot kernel_stack;        /* 切出时捕获的阻塞点内核栈。 */
};

/* 下一次切入 CPU 关闭 offCPU 区间时发送的事件。 */
struct offcpu_complete_event {
    struct monitor_event_header header;        /* 通用事件身份信息。 */
    unsigned long long switch_out_ns;          /* 线程离开 CPU 的时间。 */
    unsigned long long switch_in_ns;           /* 线程再次运行的时间。 */
    unsigned long long offcpu_ns;              /* switch_in_ns - switch_out_ns。 */
    unsigned long long blocked_ns;             /* 唤醒前阻塞时间；无唤醒事件时等于 offcpu_ns。 */
    unsigned long long runqueue_wait_ns;       /* 可运行但等待 CPU 的时间。 */
    unsigned long long thread_cpu_at_switch_out_ns; /* 线程切出时的 CPU 时间。 */
    unsigned char wakeup_seen;                 /* 非零表示已观测唤醒或可运行等待。 */
    unsigned char runnable_wait;               /* 非零表示这是可运行状态下的调度等待。 */
    unsigned char reserved[6];                 /* 对齐填充。 */
    struct stack_snapshot user_stack;          /* 阻塞点用户栈。 */
    struct stack_snapshot kernel_stack;        /* 阻塞点内核栈。 */
};

#endif
