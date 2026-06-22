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

#define ALLOC_LOG_FILE_NAME "memory_monitor_alloc.log"

// 进程的内存快照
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

// 目标线程状态
struct target {
    int tid;
    int tgid;
    struct proc_mem last_mem;             // 进程内存快照
    struct memory_fault_stats last_fault; // BPF 缺页统计快照
    unsigned long long last_fault_ts_ns;  // 上次读取 BPF 缺页统计的时间
    int active;                           // 目标是否仍然存活并参与监测
    int have_last;                        // 是否有快照
    int have_last_fault;                  // 是否有缺页统计快照
};

struct alloc_event_context {
    FILE *log_file;
    const struct sys_mem *sys_mem;
};

// 返回单调时钟纳秒时间，用于控制固定采样周期
static unsigned long long now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long long)ts.tv_sec * NSEC_PER_SEC + (unsigned long long)ts.tv_nsec;
}

// 解析命令行中的 ID
static int parse_id(const char *text, int *id)
{
    char *end = NULL;
    long value;

    errno = 0;
    value = strtol(text, &end, 10);    // 按十进制解析输入字符串
    if (errno || !end || *end || value <= 0 || value > INT_MAX) // 拒绝空串、尾部垃圾、非正数和溢出
        return -1;
    *id = (int)value;
    return 0;
}

// 从 /proc/<tid>/status 读取 Tgid，得到线程所属进程
static int read_tgid(int tid)
{
    char path[64], key[64], line[256]; // path 是 proc 文件路径，key/line 用于解析文本行
    unsigned long long value;          // status 字段的数值
    FILE *f;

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
    FILE *f;
    memset(m, 0, sizeof(*m));
    snprintf(path, sizeof(path), "/proc/%d/status", pid); // 进程 status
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

    snprintf(path, sizeof(path), "/proc/%d/smaps_rollup", pid); // 进程 smaps_rollup
    f = fopen(path, "r");
    if (!f)
        return 0;
    while (fgets(line, sizeof(line), f)) {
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
                m->mem_total_kb = value;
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

// 初始化一个目标 TID 的 BPF 侧过滤状态
static int init_target(struct memory_monitor_bpf *skel, int tid)
{
    unsigned char one = 1;
    unsigned int key = (unsigned int)tid;
    return bpf_map_update_elem(bpf_map__fd(skel->maps.target_tids), &key, &one, BPF_ANY);
}

static unsigned long long delta_u64(unsigned long long now, unsigned long long last)
{
    return now >= last ? now - last : 0;
}

// BPF map 保存累计值；终端实时输出需要本采样周期的增量。
static void subtract_fault_stats(struct memory_fault_stats *dst, const struct memory_fault_stats *now,
                                 const struct memory_fault_stats *last)
{
    dst->total = delta_u64(now->total, last->total);
    dst->minor = delta_u64(now->minor, last->minor);
    dst->major = delta_u64(now->major, last->major);
    dst->read = delta_u64(now->read, last->read);
    dst->write = delta_u64(now->write, last->write);
    dst->instruction = delta_u64(now->instruction, last->instruction);
    dst->anon = delta_u64(now->anon, last->anon);
    dst->file = delta_u64(now->file, last->file);
    dst->cow = delta_u64(now->cow, last->cow);
    dst->oom = delta_u64(now->oom, last->oom);
    dst->sigbus = delta_u64(now->sigbus, last->sigbus);
    dst->sigsegv = delta_u64(now->sigsegv, last->sigsegv);
    dst->duration_total_ns = delta_u64(now->duration_total_ns, last->duration_total_ns);
}

// 输出一个目标 TID 的进程内存统计
static void print_thread_sample(struct target *t, const struct proc_mem *pm, const struct sys_mem *sm)
{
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
}

// 输出一个目标 TID 的缺页统计增量
static void print_fault_sample(struct target *t, const struct memory_fault_stats *cur,
                               unsigned long long ts_ns)
{
    struct memory_fault_stats delta = {};
    unsigned long long interval_ns = t->have_last_fault ? delta_u64(ts_ns, t->last_fault_ts_ns) : DEFAULT_MEM_INTERVAL_MS * 1000000ULL;
    unsigned long long fault_rate_x100;

    if (t->have_last_fault)
        subtract_fault_stats(&delta, cur, &t->last_fault);
    else
        delta = *cur;

    if (!interval_ns)
        interval_ns = DEFAULT_MEM_INTERVAL_MS * 1000000ULL;
    // fault_rate_x100 表示每秒缺页次数 * 100，保留两位小数但避免浮点。
    fault_rate_x100 = delta.total * 100ULL * NSEC_PER_SEC / interval_ns;

    printf("type=MEM_RT_FAULT tid=%d tgid=%d faults=%llu fault_rate_x100=%llu "
           "minor=%llu major=%llu read=%llu write=%llu instruction=%llu "
           "anon=%llu file=%llu cow=%llu oom=%llu sigbus=%llu "
           "sigsegv=%llu duration_total_ns=%llu\n",
           t->tid, t->tgid, delta.total, fault_rate_x100, delta.minor, delta.major,
           delta.read, delta.write, delta.instruction, delta.anon, delta.file,
           delta.cow, delta.oom, delta.sigbus, delta.sigsegv,
           delta.duration_total_ns);

    t->last_fault = *cur;
    t->last_fault_ts_ns = ts_ns;
    t->have_last_fault = 1;
}

// 输出系统级页面回收、脏页和写回进度
static void print_reclaim(const struct sys_mem *sm, const struct sys_mem *last)
{
    unsigned long long pgscan_kswapd = sm->pgscan_kswapd >= last->pgscan_kswapd ? sm->pgscan_kswapd - last->pgscan_kswapd : 0;
    unsigned long long pgscan_direct = sm->pgscan_direct >= last->pgscan_direct ? sm->pgscan_direct - last->pgscan_direct : 0;
    unsigned long long pgsteal_kswapd = sm->pgsteal_kswapd >= last->pgsteal_kswapd ? sm->pgsteal_kswapd - last->pgsteal_kswapd : 0;
    unsigned long long pgsteal_direct = sm->pgsteal_direct >= last->pgsteal_direct ? sm->pgsteal_direct - last->pgsteal_direct : 0;
    unsigned long long dirtied = sm->nr_dirtied >= last->nr_dirtied ? sm->nr_dirtied - last->nr_dirtied : 0;
    unsigned long long written = sm->nr_written >= last->nr_written ? sm->nr_written - last->nr_written : 0;
    printf("type=MEM_RT_RECLAIM pgscan_kswapd=%llu pgscan_direct=%llu "
           "pgsteal_kswapd=%llu pgsteal_direct=%llu dirty_pages=%llu "
           "writeback_pages=%llu dirtied=%llu written=%llu\n",
           pgscan_kswapd, pgscan_direct, pgsteal_kswapd, pgsteal_direct,
           sm->nr_dirty, sm->nr_writeback, dirtied, written);
}

// 附加一个 BPF 程序，并把 link 指针交给 skeleton 管理
static int attach(struct bpf_program *prog, struct bpf_link **link)
{
    *link = bpf_program__attach(prog);       // 让 libbpf 根据 SEC 名称自动附加程序
    return libbpf_get_error(*link) ? -1 : 0; // libbpf 用错误指针表示 attach 失败
}

// 分配完成事件回调：每个 BPF 事件立即写入分配日志，不输出到终端
static int handle_alloc_event(void *ctx, void *data, size_t data_sz)
{
    struct alloc_event_context *event_ctx = ctx;
    const struct memory_alloc_event *event = data;
    const struct sys_mem *sm;
    unsigned int success;
    unsigned int huge;

    if (data_sz < sizeof(*event) || !event_ctx || !event_ctx->log_file)
        return 0;

    sm = event_ctx->sys_mem;
    success = !!(event->flags & MEMORY_ALLOC_F_SUCCESS);
    huge = !!(event->flags & MEMORY_ALLOC_F_HUGE);

    fprintf(event_ctx->log_file,
            "type=MEM_ALLOC_EVENT tid=%u tgid=%u ts_ns=%llu cpu=%u "
            "gfp_flags=0x%x preferred_nid=%d order=%u pages=%llu success=%u "
            "alloc_fail=%u duration_ns=%llu huge=%u huge_pages=%llu "
            "zone_free_pages=%llu zone_low_pages=%llu zone_high_pages=%llu\n",
            event->tid, event->tgid, event->timestamp_ns, event->cpu,
            event->gfp_flags, event->preferred_nid, event->order, event->pages,
            success, success ? 0 : 1, event->duration_ns, huge,
            success && huge ? event->pages : 0,
            sm ? sm->zone_free_pages : 0, sm ? sm->zone_low_pages : 0,
            sm ? sm->zone_high_pages : 0);
    fflush(event_ctx->log_file);
    return 0;
}


int main(int argc, char **argv)
{
    struct memory_monitor_bpf *skel;
    struct ring_buffer *rb;
    struct alloc_event_context alloc_ctx = {};   // 分配事件日志上下文
    struct target targets[MAX_TARGET_TIDS] = {}; // 目标线程状态数组
    struct sys_mem sm = {}, last_sm = {};
    unsigned long long next_sample;              // 下一次采样的时间
    int target_count;
    int i;

    if (argc < 2 || argc - 1 > MAX_TARGET_TIDS) {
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

    alloc_ctx.log_file = fopen(ALLOC_LOG_FILE_NAME, "w");
    if (!alloc_ctx.log_file) {
        fprintf(stderr, "failed to open allocation log: %s\n", strerror(errno));
        return 1;
    }
    alloc_ctx.sys_mem = &sm;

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
    rb = ring_buffer__new(bpf_map__fd(skel->maps.alloc_events), handle_alloc_event, &alloc_ctx, NULL);
    if (!rb) {
        fprintf(stderr, "failed to create allocation ring buffer\n");
        return 1;
    }
    if (attach(skel->progs.alloc_pages_enter, &skel->links.alloc_pages_enter) != 0 ||
        attach(skel->progs.alloc_pages_exit, &skel->links.alloc_pages_exit) != 0 ||
        attach(skel->progs.mm_fault_enter, &skel->links.mm_fault_enter) != 0 ||
        attach(skel->progs.mm_fault_exit, &skel->links.mm_fault_exit) != 0) {
        fprintf(stderr, "failed to attach BPF\n");
        return 1;
    }

    read_sys_mem(&last_sm); // 读取初始系统快照
    sm = last_sm;
    next_sample = now_ns(); // 进行第一次采样

    for (;;) {
        unsigned long long now = now_ns(); // 当前单调时间

        if (now < next_sample) { // 未到采样时间时短暂休眠，降低用户态 CPU 占用
            unsigned long long wait_ns = next_sample - now;
            int timeout_ms = (int)(wait_ns / 1000000ULL);
            int poll_ret;
            if (timeout_ms < 1)
                timeout_ms = 1;
            else if (timeout_ms > 100)
                timeout_ms = 100;
            poll_ret = ring_buffer__poll(rb, timeout_ms);
            if (poll_ret < 0 && poll_ret != -EINTR) {
                fprintf(stderr, "allocation ring buffer poll failed: %d\n", poll_ret);
                return -poll_ret;
            }
            continue;
        }

        read_sys_mem(&sm);
        for (i = 0; i < target_count; i++) {   // 逐个目标 TID 输出线程相关数据
            struct proc_mem pm;
            int tgid;

            if (!targets[i].active)
                continue;
            tgid = read_tgid(targets[i].tid);
            if (tgid <= 0 || read_proc_mem(tgid, &pm) != 0) {
                printf("type=MEM_RT_STAT tid=%d status=EXITED\n", targets[i].tid);
                targets[i].active = 0;
                continue;
            }
            targets[i].tgid = tgid;

            print_thread_sample(&targets[i], &pm, &sm);     // 输出 MEM_RT_STAT
            {
                struct memory_fault_stats fault = {};
                unsigned int key = (unsigned int)targets[i].tid;

                // 缺页统计完全来自 BPF；map 中没有记录表示本周期还未观察到缺页。
                if (bpf_map_lookup_elem(bpf_map__fd(skel->maps.fault_stats), &key, &fault) != 0)
                    memset(&fault, 0, sizeof(fault));
                print_fault_sample(&targets[i], &fault, now); // 输出 MEM_RT_FAULT
            }
            targets[i].last_mem = pm;                       // 保存本轮进程内存快照
            targets[i].have_last = 1;                       // 后续轮次可以计算差值
        }
        print_reclaim(&sm, &last_sm);                       // 输出系统级 MEM_RT_RECLAIM
        last_sm = sm;                                       // 保存本轮系统快照
        next_sample = now + DEFAULT_MEM_INTERVAL_MS * 1000000ULL; // 下一次采样时间
        fflush(stdout);                                     // 及时刷新控制台输出
    }

    ring_buffer__free(rb);
    fclose(alloc_ctx.log_file);
    memory_monitor_bpf__destroy(skel);
    return 0;
}
