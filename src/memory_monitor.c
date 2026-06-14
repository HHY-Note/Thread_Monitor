#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "memory_monitor.h"
#include "memory_monitor.skel.h"

// 单个进程的内存快照
struct proc_mem {
    unsigned long long vmsize_kb;        // 虚拟内存大小
    unsigned long long rss_kb;           // 物理内存
    unsigned long long rss_anon_kb;      // 匿名页 RSS
    unsigned long long rss_file_kb;      // 文件映射页 RSS
    unsigned long long rss_shmem_kb;     // 共享内存页 RSS
    unsigned long long vmdata_kb;        // 私有数据段大小
    unsigned long long vmstk_kb;         // 用户栈大小
    unsigned long long vmpte_kb;         // 页表大小
    unsigned long long vmswap_kb;        // Swap 使用量
    unsigned long long private_clean_kb; // 私有 clean 页面汇总
    unsigned long long private_dirty_kb; // 私有 dirty 页面汇总
    unsigned long long shared_clean_kb;  // 共享 clean 页面汇总
    unsigned long long shared_dirty_kb;  // 共享 dirty 页面汇总
};

// 系统级内存快照
struct sys_mem {
    unsigned long long mem_total_kb;      // 系统总内存
    unsigned long long nr_dirty;          // 当前脏页数量
    unsigned long long nr_writeback;      // 当前正在写回页数量
    unsigned long long nr_dirtied;        // 累计变脏页数量
    unsigned long long nr_written;        // 累计写回页数量
    unsigned long long pgscan_kswapd;     // kswapd 后台扫描页累计值
    unsigned long long pgscan_direct;     // direct reclaim 扫描页累计值
    unsigned long long pgsteal_kswapd;    // kswapd 后台回收页累计值
    unsigned long long pgsteal_direct;    // direct reclaim 回收页累计值
    unsigned long long zone_free_pages;   // 所有 zone 的 pages free 汇总
    unsigned long long zone_low_pages;    // 所有 zone 的 low 水位汇总
    unsigned long long zone_high_pages;   // 所有 zone 的 high 水位汇总
};

// 用户态维护的单个目标线程状态。
struct target {
    int tid;                              // 用户传入的目标线程 ID
    int tgid;                             // 目标线程所属进程 ID
    struct proc_mem last_mem;             // 上一轮进程内存快照，用于计算 rss_delta_kb
    struct memory_counters last_counters; // 上一轮 BPF 累计计数，用于计算周期 delta
    int active;                           // 目标是否仍然存活并参与监测
    int have_last;                        // 是否已有上一轮快照；第一轮 delta 输出 0
};

static int possible_cpus; // 当前系统 possible CPU 数

// 返回单调时钟纳秒时间，用于控制固定采样周期
static unsigned long long now_ns(void)
{
    struct timespec ts; // clock_gettime 输出的秒和纳秒

    clock_gettime(CLOCK_MONOTONIC, &ts); // 使用单调时钟，避免系统时间调整影响周期
    return (unsigned long long)ts.tv_sec * NSEC_PER_SEC + (unsigned long long)ts.tv_nsec;
}

// 计算无符号累计计数的非负增量
static unsigned long long delta(unsigned long long now, unsigned long long last)
{
    return now >= last ? now - last : 0; // 计数异常回退时返回 0，避免输出负数
}

// 解析命令行中的 ID
static int parse_id(const char *text, int *id)
{
    char *end = NULL; // strtol 写回的未解析尾部位置。
    long value;       // strtol 的长整型中间结果。

    errno = 0;                         // 清除旧 errno，便于判断本次转换结果
    value = strtol(text, &end, 10);    // 按十进制解析输入字符串
    if (errno || !end || *end || value <= 0 || value > INT_MAX) // 拒绝空串、尾部垃圾、非正数和溢出
        return -1;
    *id = (int)value;                  // 转换成功后写回 int ID
    return 0;
}

// 从 /proc/<tid>/status 读取 Tgid，得到线程所属进程
static int read_tgid(int tid)
{
    char path[64], key[64], line[256]; // path 是 proc 文件路径，key/line 用于解析文本行
    unsigned long long value;          // status 字段的数值
    FILE *f;                           // /proc/<tid>/status 文件句柄

    snprintf(path, sizeof(path), "/proc/%d/status", tid); // 线程 status 路径
    f = fopen(path, "r");
    if (!f)
        return -1;
    while (fgets(line, sizeof(line), f)) {                // 查找 Tgid
        if (sscanf(line, "%63[^:]: %llu", key, &value) == 2 && strcmp(key, "Tgid") == 0) {
            fclose(f);
            return (int)value;                            // 找到 Tgid 后返回进程 ID
        }
    }
    fclose(f);
    return -1;                                            // 没找到 Tgid 视为失败
}

// 读取一个进程的内存快照
static int read_proc_mem(int pid, struct proc_mem *m)
{
    char path[64], key[64], unit[32], line[256]; // path/key/unit/line 用于解析 proc 文本
    unsigned long long value;                    // proc 字段的数值，单位通常为 kB
    FILE *f;                                     // 当前打开的 proc 文件句柄

    memset(m, 0, sizeof(*m));
    snprintf(path, sizeof(path), "/proc/%d/status", pid); // 进程 status 路径
    f = fopen(path, "r");
    if (!f)
        return -1;
    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "%63[^:]: %llu %31s", key, &value, unit) < 2)
            continue;
        if (strcmp(key, "VmSize") == 0)
            m->vmsize_kb = value;
        else if (strcmp(key, "VmRSS") == 0)
            m->rss_kb = value;
        else if (strcmp(key, "RssAnon") == 0)
            m->rss_anon_kb = value;
        else if (strcmp(key, "RssFile") == 0)
            m->rss_file_kb = value;
        else if (strcmp(key, "RssShmem") == 0)
            m->rss_shmem_kb = value;
        else if (strcmp(key, "VmData") == 0)
            m->vmdata_kb = value;
        else if (strcmp(key, "VmStk") == 0)
            m->vmstk_kb = value;
        else if (strcmp(key, "VmPTE") == 0)
            m->vmpte_kb = value;
        else if (strcmp(key, "VmSwap") == 0)
            m->vmswap_kb = value;
    }
    fclose(f);

    snprintf(path, sizeof(path), "/proc/%d/smaps_rollup", pid); // 进程 smaps_rollup 路径
    f = fopen(path, "r");                                       // 打开 smaps_rollup，读取私有/共享汇总
    if (!f)
        return 0;                                               // smaps_rollup 不可读时保留 0，不终止监测
    while (fgets(line, sizeof(line), f)) {                      // 解析 Private_* 和 Shared_*
        if (sscanf(line, "%63[^:]: %llu %31s", key, &value, unit) < 2)
            continue;
        if (strcmp(key, "Private_Clean") == 0)
            m->private_clean_kb = value;
        else if (strcmp(key, "Private_Dirty") == 0)
            m->private_dirty_kb = value;
        else if (strcmp(key, "Shared_Clean") == 0)
            m->shared_clean_kb = value;
        else if (strcmp(key, "Shared_Dirty") == 0)
            m->shared_dirty_kb = value;
    }
    fclose(f);
    return 0;
}

// 读取系统级内存、zone 水位、回收和写回快照
static void read_sys_mem(struct sys_mem *m)
{
    char key[64], unit[32], line[256]; // key/unit/line 用于解析 proc 文本
    unsigned long long value;          // proc 字段数值
    FILE *f;

    memset(m, 0, sizeof(*m));

    f = fopen("/proc/meminfo", "r");  // 读取系统总内存
    if (f) {
        while (fgets(line, sizeof(line), f)) {
            if (sscanf(line, "%63[^:]: %llu %31s", key, &value, unit) >= 2 &&
                strcmp(key, "MemTotal") == 0) {
                m->mem_total_kb = value; // MemTotal 用于计算进程 RSS 占比
                break;
            }
        }
        fclose(f);
    }

    f = fopen("/proc/vmstat", "r"); // 读取页面扫描、回收、脏页和写回累计字段
    if (f) {
        while (fscanf(f, "%63s %llu", key, &value) == 2) {
            if (strcmp(key, "nr_dirty") == 0)
                m->nr_dirty = value;
            else if (strcmp(key, "nr_writeback") == 0)
                m->nr_writeback = value;
            else if (strcmp(key, "nr_dirtied") == 0)
                m->nr_dirtied = value;
            else if (strcmp(key, "nr_written") == 0)
                m->nr_written = value;
            else if (strcmp(key, "pgscan_kswapd") == 0)
                m->pgscan_kswapd = value;
            else if (strcmp(key, "pgscan_direct") == 0)
                m->pgscan_direct = value;
            else if (strcmp(key, "pgsteal_kswapd") == 0)
                m->pgsteal_kswapd = value;
            else if (strcmp(key, "pgsteal_direct") == 0)
                m->pgsteal_direct = value;
        }
        fclose(f);
    }

    f = fopen("/proc/zoneinfo", "r"); // 读取所有内存管理区的 free/low/high 水位
    if (f) {
        while (fgets(line, sizeof(line), f)) {
            if (sscanf(line, " pages free %llu", &value) == 1)
                m->zone_free_pages += value;
            else if (sscanf(line, " low %llu", &value) == 1)
                m->zone_low_pages += value;
            else if (sscanf(line, " high %llu", &value) == 1)
                m->zone_high_pages += value;
        }
        fclose(f);
    }
}

// 将单个 CPU 的 BPF 计数累加到用户态总计数中。
static void add_counters(struct memory_counters *dst, const struct memory_counters *src)
{
    dst->alloc_events += src->alloc_events;           // 累加成功分配次数
    dst->alloc_pages += src->alloc_pages;             // 累加成功分配页数
    dst->alloc_fail_events += src->alloc_fail_events; // 累加失败次数
    dst->alloc_total_ns += src->alloc_total_ns;       // 累加总耗时
    if (src->alloc_max_ns > dst->alloc_max_ns)        // 保留所有 CPU 中最大的单次耗时
        dst->alloc_max_ns = src->alloc_max_ns;
    dst->huge_alloc_events += src->huge_alloc_events; // 累加大块页分配次数
    dst->huge_alloc_pages += src->huge_alloc_pages;   // 累加大块页分配页数
}

// 从 per-CPU BPF map 读取一个 TID 的分配计数，并合并为单份总计数
static int read_counters(int fd, int tid, struct memory_counters *out)
{
    struct memory_counters *percpu; // libbpf 要求 per-CPU map lookup 提供 possible_cpus 个 value 空间
    int i;                          // CPU value 遍历下标

    memset(out, 0, sizeof(*out));
    percpu = calloc((size_t)possible_cpus, sizeof(*percpu)); // 分配 per-CPU value 缓冲区
    if (!percpu)
        return -1;
    if (bpf_map_lookup_elem(fd, &tid, percpu) != 0) { // 读取 counters[tid] 的所有 CPU value
        free(percpu);
        return -1;
    }
    for (i = 0; i < possible_cpus; i++)
        add_counters(out, &percpu[i]);
    free(percpu);
    return 0;
}

// 初始化一个目标 TID 的 BPF 侧状态
static int init_target(struct memory_monitor_bpf *skel, int tid)
{
    struct memory_counters *zero = calloc((size_t)possible_cpus, sizeof(*zero)); // per-CPU 零值计数
    unsigned char one = 1;                                                       // target_tids 的存在标记
    int ret;                                                                     // map 更新返回值

    if (!zero)
        return -1;
    ret = bpf_map_update_elem(bpf_map__fd(skel->maps.target_tids), &tid, &one, BPF_ANY); // 写入目标 TID
    if (ret == 0)
        ret = bpf_map_update_elem(bpf_map__fd(skel->maps.counters), &tid, zero, BPF_ANY); // 初始化计数 map
    free(zero);
    return ret;
}

// 输出一个目标 TID 的进程内存统计和线程分配统计
static void print_thread_sample(struct target *t, const struct proc_mem *pm, const struct sys_mem *sm,
                                const struct memory_counters *c)
{
    struct memory_counters d ={};   // 当前周期的分配计数增量
    unsigned long long alloc_count; // 当前周期成功和失败分配次数之和，用于计算平均耗时

    if (t->have_last) {  // 第二轮开始才有上一轮累计值可用于 delta。
        d.alloc_events = delta(c->alloc_events, t->last_counters.alloc_events);
        d.alloc_pages = delta(c->alloc_pages, t->last_counters.alloc_pages);
        d.alloc_fail_events = delta(c->alloc_fail_events, t->last_counters.alloc_fail_events);
        d.alloc_total_ns = delta(c->alloc_total_ns, t->last_counters.alloc_total_ns);
        d.huge_alloc_events = delta(c->huge_alloc_events, t->last_counters.huge_alloc_events);
        d.huge_alloc_pages = delta(c->huge_alloc_pages, t->last_counters.huge_alloc_pages);
    }
    alloc_count = d.alloc_events + d.alloc_fail_events; // 平均耗时分母包含成功和失败分配

    printf("type=MEM_RT_STAT tid=%d tgid=%d vmsize_kb=%llu rss_kb=%llu rss_delta_kb=%lld "
           "mem_pct_x100=%llu rss_anon_kb=%llu rss_file_kb=%llu rss_shmem_kb=%llu "
           "vmdata_kb=%llu vmstk_kb=%llu vmpte_kb=%llu vmswap_kb=%llu "
           "private_clean_kb=%llu private_dirty_kb=%llu shared_clean_kb=%llu shared_dirty_kb=%llu\n",
           t->tid, t->tgid, pm->vmsize_kb, pm->rss_kb,
           t->have_last ? (long long)pm->rss_kb - (long long)t->last_mem.rss_kb : 0,
           sm->mem_total_kb ? pm->rss_kb * 10000ULL / sm->mem_total_kb : 0,
           pm->rss_anon_kb, pm->rss_file_kb, pm->rss_shmem_kb, pm->vmdata_kb,
           pm->vmstk_kb, pm->vmpte_kb, pm->vmswap_kb, pm->private_clean_kb,
           pm->private_dirty_kb, pm->shared_clean_kb, pm->shared_dirty_kb);

    printf("type=MEM_RT_ALLOC tid=%d tgid=%d alloc_events=%llu alloc_pages=%llu "
           "alloc_fail=%llu avg_ns=%llu max_ns=%llu huge_alloc_events=%llu "
           "huge_alloc_pages=%llu zone_free_pages=%llu zone_low_pages=%llu zone_high_pages=%llu\n",
           t->tid, t->tgid, d.alloc_events, d.alloc_pages, d.alloc_fail_events,
           alloc_count ? d.alloc_total_ns / alloc_count : 0, c->alloc_max_ns,
           d.huge_alloc_events, d.huge_alloc_pages, sm->zone_free_pages,
           sm->zone_low_pages, sm->zone_high_pages);
}

// 输出系统级页面回收、脏页和写回进度
static void print_reclaim(const struct sys_mem *sm, const struct sys_mem *last)
{
    printf("type=MEM_RT_RECLAIM pgscan_kswapd=%llu pgscan_direct=%llu "
           "pgsteal_kswapd=%llu pgsteal_direct=%llu dirty_pages=%llu "
           "writeback_pages=%llu dirtied=%llu written=%llu\n",
           delta(sm->pgscan_kswapd, last->pgscan_kswapd),
           delta(sm->pgscan_direct, last->pgscan_direct),
           delta(sm->pgsteal_kswapd, last->pgsteal_kswapd),
           delta(sm->pgsteal_direct, last->pgsteal_direct),
           sm->nr_dirty, sm->nr_writeback,
           delta(sm->nr_dirtied, last->nr_dirtied),
           delta(sm->nr_written, last->nr_written));
}

// 附加一个 BPF 程序，并把 link 指针交给 skeleton 管理
static int attach(struct bpf_program *prog, struct bpf_link **link)
{
    *link = bpf_program__attach(prog);       // 让 libbpf 根据 SEC 名称自动附加程序
    return libbpf_get_error(*link) ? -1 : 0; // libbpf 用错误指针表示 attach 失败
}

// 用户态入口：解析 TID、加载 BPF、初始化 map，并周期输出三类内存监测数据
int main(int argc, char **argv)
{
    struct memory_monitor_bpf *skel;             // BPF skeleton 句柄，包含 map/prog/link 引用
    struct target targets[MAX_TARGET_TIDS] = {}; // 目标线程状态数组
    struct sys_mem sm = {}, last_sm = {};        // 当前和上一轮系统内存快照
    unsigned long long next_sample;              // 下一次采样的单调时间，单位纳秒
    int target_count;                            // 命令行传入的目标线程数量
    int i;                                       // 通用循环下标

    if (argc < 2 || argc - 1 > MAX_TARGET_TIDS) { // 至少一个 TID，且不能超过上限
        fprintf(stderr, "Usage: %s TID [TID ...]\n", argv[0]);
        return 1;
    }
    target_count = argc - 1;
    for (i = 0; i < target_count; i++) {
        if (parse_id(argv[i + 1], &targets[i].tid) != 0) {
            fprintf(stderr, "invalid TID: %s\n", argv[i + 1]);
            return 1;
        }
        targets[i].tgid = read_tgid(targets[i].tid);
        if (targets[i].tgid <= 0 || read_proc_mem(targets[i].tgid, &targets[i].last_mem) != 0) {
            fprintf(stderr, "failed to read target tid %d\n", targets[i].tid);
            return 1;
        }
        targets[i].active = 1;
    }

    possible_cpus = libbpf_num_possible_cpus(); // 获取 per-CPU map lookup 需要的 CPU value 数
    if (possible_cpus <= 0)
        return 1;

    skel = memory_monitor_bpf__open_and_load(); // 打开并加载 BPF 对象
    if (!skel) {
        fprintf(stderr, "failed to load BPF\n");
        return 1;
    }
    for (i = 0; i < target_count; i++) { // 将目标 TID 写入 BPF map
        if (init_target(skel, targets[i].tid) != 0) {
            fprintf(stderr, "failed to init target tid %d\n", targets[i].tid);
            return 1;
        }
    }
    if (attach(skel->progs.alloc_pages_enter, &skel->links.alloc_pages_enter) != 0 ||
        attach(skel->progs.alloc_pages_exit, &skel->links.alloc_pages_exit) != 0) {
        fprintf(stderr, "failed to attach BPF\n");
        return 1;
    }

    read_sys_mem(&last_sm); // 读取初始系统快照
    next_sample = now_ns(); // 进行第一次采样

    for (;;) {
        unsigned long long now = now_ns(); // 当前单调时间

        if (now < next_sample) { // 未到采样时间时短暂休眠，降低用户态 CPU 占用
            usleep(100000);
            continue;
        }

        read_sys_mem(&sm); // 每轮先读取一次系统内存快照，供所有目标共享
        for (i = 0; i < target_count; i++) {   // 逐个目标 TID 输出线程相关数据
            struct memory_counters c;          // 当前 TID 合并后的 BPF 累计计数
            struct proc_mem pm;                // 当前 TID 所属进程的内存快照
            int tgid;                          // 当前 TID 所属进程 ID

            if (!targets[i].active)
                continue;
            tgid = read_tgid(targets[i].tid);  // 每轮重读 TGID，用于发现线程退出
            if (tgid <= 0 || read_proc_mem(tgid, &pm) != 0) {
                printf("type=MEM_RT_STAT tid=%d status=EXITED\n", targets[i].tid);
                targets[i].active = 0;
                continue;
            }
            targets[i].tgid = tgid;            // 保存最新 TGID
            if (read_counters(bpf_map__fd(skel->maps.counters), targets[i].tid, &c) != 0)
                memset(&c, 0, sizeof(c));      // 读取失败时输出 0，避免中断所有目标

            print_thread_sample(&targets[i], &pm, &sm, &c); // 输出 MEM_RT_STAT 和 MEM_RT_ALLOC
            targets[i].last_mem = pm;                       // 保存本轮进程内存快照
            targets[i].last_counters = c;                   // 保存本轮 BPF 累计计数
            targets[i].have_last = 1;                       // 后续轮次可以计算 delta
        }
        print_reclaim(&sm, &last_sm);                       // 输出系统级 MEM_RT_RECLAIM
        last_sm = sm;                                       // 保存本轮系统快照
        next_sample = now + DEFAULT_MEM_INTERVAL_MS * 1000000ULL; // 计算下一次采样时间
        fflush(stdout);                                     // 及时刷新控制台输出
    }

    memory_monitor_bpf__destroy(skel); // 正常情况下主循环不会返回；保留清理代码
    return 0;
}
