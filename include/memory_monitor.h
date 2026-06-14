#ifndef __MEMORY_MONITOR_H
#define __MEMORY_MONITOR_H

#define DEFAULT_MEM_INTERVAL_MS 1000          // 用户态默认采样周期
#define NSEC_PER_SEC            1000000000ULL // 秒到纳秒的换算常量
#define BIG_ALLOC_ORDER         9             // 大块页分配阈值，order >= 9
#define MAX_TARGET_TIDS         1024          // 单次运行最多支持的目标线程数量

// BPF 和用户态共享的每线程页分配累计计数。
struct memory_counters {
    unsigned long long alloc_events;      // 成功页分配次数累计值
    unsigned long long alloc_pages;       // 成功分配的基础页数量累计值
    unsigned long long alloc_fail_events; // 页分配失败次数累计值
    unsigned long long alloc_total_ns;    // 页分配总耗时累计值，单位纳秒
    unsigned long long alloc_max_ns;      // 监测启动以来观测到的最大单次分配耗时，单位纳秒
    unsigned long long huge_alloc_events; // 大块页分配次数累计值
    unsigned long long huge_alloc_pages;  // 大块页分配的基础页数量累计值
};

#endif
