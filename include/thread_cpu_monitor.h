#ifndef __THREAD_CPU_MONITOR_H
#define __THREAD_CPU_MONITOR_H

#define MAX_THREAD_RECORDS 65536
#define MAX_TARGET_TIDS 1024

#define EVENT_ONCPU 1
#define EVENT_OFFCPU 2

// 每个线程使用 tgid + tid 作为唯一 key。
struct thread_key {
    int tgid;
    int tid;
};

// 单个线程的 on/off CPU 时间记录。
struct thread_cpu_record {
    unsigned long long on_start_ns;          // 当前 onCPU 片段的开始时间
    unsigned long long off_start_ns;         // 当前 offCPU 片段的开始时间
    unsigned long long oncpu_ns;             // 累计 onCPU 时间
    unsigned long long offcpu_ns;            // 累计 offCPU 时间
    unsigned long long last_on_start_ns;     // 最近一次 onCPU 片段开始时间
    unsigned long long last_on_end_ns;       // 最近一次 onCPU 片段结束时间
    unsigned long long last_on_duration_ns;  // 最近一次 onCPU 片段持续时间
    unsigned long long last_off_start_ns;    // 最近一次 offCPU 片段开始时间
    unsigned long long last_off_end_ns;      // 最近一次 offCPU 片段结束时间
    unsigned long long last_off_duration_ns; // 最近一次 offCPU 片段持续时间
    unsigned long long oncpu_slices;         // onCPU 片段次数
    unsigned long long offcpu_slices;        // offCPU 片段次数
    int last_cpu;                            // 最近一次运行所在 CPU
};


// 每一次 on/off CPU 调度片段事件。
struct thread_cpu_event {
    int tgid;                                // 线程所属进程 TGID
    int tid;                                 // 线程 TID
    int cpu;                                 // 事件发生所在 CPU
    int type;                                // EVENT_ONCPU 或 EVENT_OFFCPU
    unsigned long long start_ns;             // 片段开始时间
    unsigned long long end_ns;               // 片段结束时间
    unsigned long long duration_ns;          // 片段持续时间
};

#endif
