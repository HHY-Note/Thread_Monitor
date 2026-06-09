#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "memory_monitor.h"
#include "memory_monitor.skel.h"

#define FAULT_LOG_FILE_NAME "thread_memory_monitor_fault.log"
#define ALLOC_LOG_FILE_NAME "thread_memory_monitor_alloc.log"
#define RECLAIM_LOG_FILE_NAME "thread_memory_monitor_reclaim.log"
#define STACK_TEXT_LEN 4096

// 单个目标进程从 /proc 读取到的周期内存快照。
struct proc_memory_snapshot {
    unsigned long long vmsize_kb;
    unsigned long long rss_kb;
    unsigned long long rss_anon_kb;
    unsigned long long rss_file_kb;
    unsigned long long rss_shmem_kb;
    unsigned long long vmdata_kb;
    unsigned long long vmstk_kb;
    unsigned long long vmpte_kb;
    unsigned long long vmswap_kb;
    unsigned long long private_clean_kb;
    unsigned long long private_dirty_kb;
    unsigned long long shared_clean_kb;
    unsigned long long shared_dirty_kb;
    unsigned long long minflt;
    unsigned long long majflt;
};

// 系统级内存背景快照，所有目标进程共享一份。
struct system_memory_snapshot {
    unsigned long long mem_total_kb;
    unsigned long long nr_dirty;
    unsigned long long nr_writeback;
    unsigned long long nr_dirtied;
    unsigned long long nr_written;
    unsigned long long pgscan_kswapd;
    unsigned long long pgscan_direct;
    unsigned long long pgsteal_kswapd;
    unsigned long long pgsteal_direct;
    unsigned long long zone_free_pages;
    unsigned long long zone_low_pages;
    unsigned long long zone_high_pages;
};

// 用户态为每个目标 PID 保存的最小状态。
struct process_state {
    int pid;
    unsigned long long start_time_ticks;
    struct proc_memory_snapshot last_proc;
    struct memory_counters last_counters;
    bool active;
    bool have_last;
};

// 三类详情日志文件，周期性总量只输出到控制台。
static FILE *fault_log_file;
static FILE *alloc_log_file;
static FILE *reclaim_log_file;
static int possible_cpus;

// 返回单调时钟纳秒时间，用于控制台和详情日志时间戳。
static unsigned long long now_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long long)ts.tv_sec * NSEC_PER_SEC + (unsigned long long)ts.tv_nsec;
}

// 解析无符号整数字段，供 /proc/<pid>/stat 使用。
static int parse_ull(const char *text, unsigned long long *value)
{
    char *end = NULL;

    errno = 0;
    *value = strtoull(text, &end, 10);
    return errno == 0 && end && end != text;
}

// 读取 /proc/<pid>/status 中的进程内存总量字段。
static int read_status_file(int pid, struct proc_memory_snapshot *snap)
{
    char path[64];
    char key[64];
    char unit[32];
    unsigned long long value;
    FILE *file;
    char line[256];

    snprintf(path, sizeof(path), "/proc/%d/status", pid);
    file = fopen(path, "r");
    if (!file)
        return -1;

    while (fgets(line, sizeof(line), file)) {
        unit[0] = '\0';
        if (sscanf(line, "%63[^:]: %llu %31s", key, &value, unit) < 2)
            continue;
        if (strcmp(key, "VmSize") == 0)
            snap->vmsize_kb = value;
        else if (strcmp(key, "VmRSS") == 0)
            snap->rss_kb = value;
        else if (strcmp(key, "RssAnon") == 0)
            snap->rss_anon_kb = value;
        else if (strcmp(key, "RssFile") == 0)
            snap->rss_file_kb = value;
        else if (strcmp(key, "RssShmem") == 0)
            snap->rss_shmem_kb = value;
        else if (strcmp(key, "VmData") == 0)
            snap->vmdata_kb = value;
        else if (strcmp(key, "VmStk") == 0)
            snap->vmstk_kb = value;
        else if (strcmp(key, "VmPTE") == 0)
            snap->vmpte_kb = value;
        else if (strcmp(key, "VmSwap") == 0)
            snap->vmswap_kb = value;
    }

    fclose(file);
    return 0;
}

// 读取 /proc/<pid>/smaps_rollup 中的私有页和共享页汇总。
static int read_smaps_rollup(int pid, struct proc_memory_snapshot *snap)
{
    char path[64];
    char key[64];
    char unit[32];
    unsigned long long value;
    FILE *file;
    char line[256];

    snprintf(path, sizeof(path), "/proc/%d/smaps_rollup", pid);
    file = fopen(path, "r");
    if (!file)
        return 0;

    while (fgets(line, sizeof(line), file)) {
        unit[0] = '\0';
        if (sscanf(line, "%63[^:]: %llu %31s", key, &value, unit) < 2)
            continue;
        if (strcmp(key, "Private_Clean") == 0)
            snap->private_clean_kb = value;
        else if (strcmp(key, "Private_Dirty") == 0)
            snap->private_dirty_kb = value;
        else if (strcmp(key, "Shared_Clean") == 0)
            snap->shared_clean_kb = value;
        else if (strcmp(key, "Shared_Dirty") == 0)
            snap->shared_dirty_kb = value;
    }

    fclose(file);
    return 0;
}

// 读取 /proc/<pid>/stat 中的缺页累计计数和进程 start_time。
static int read_stat_file(int pid, struct proc_memory_snapshot *snap,
                          unsigned long long *start_time_ticks)
{
    char path[64];
    char line[4096];
    char *end_comm;
    char *cursor;
    int index = 0;
    FILE *file;

    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    file = fopen(path, "r");
    if (!file)
        return -1;
    if (!fgets(line, sizeof(line), file)) {
        fclose(file);
        return -1;
    }
    fclose(file);

    end_comm = strrchr(line, ')');
    if (!end_comm)
        return -1;

    cursor = end_comm + 2;
    while (cursor && *cursor) {
        char *next = strchr(cursor, ' ');
        unsigned long long value;

        if (next)
            *next = '\0';
        if (index == 7 && parse_ull(cursor, &value))
            snap->minflt = value;
        else if (index == 9 && parse_ull(cursor, &value))
            snap->majflt = value;
        else if (index == 19 && start_time_ticks && parse_ull(cursor, &value))
            *start_time_ticks = value;

        if (!next)
            break;
        cursor = next + 1;
        index++;
    }

    return 0;
}

// 聚合读取一个目标进程的 /proc 内存快照。
static int read_proc_memory(int pid, struct proc_memory_snapshot *snap,
                            unsigned long long *start_time_ticks)
{
    memset(snap, 0, sizeof(*snap));
    if (read_status_file(pid, snap) != 0)
        return -1;
    if (read_stat_file(pid, snap, start_time_ticks) != 0)
        return -1;
    return read_smaps_rollup(pid, snap);
}

// 读取 /proc/meminfo 中用于计算进程内存占比的 MemTotal。
static void read_meminfo(struct system_memory_snapshot *snap)
{
    char key[64];
    char unit[32];
    unsigned long long value;
    FILE *file;
    char line[256];

    file = fopen("/proc/meminfo", "r");
    if (!file)
        return;

    while (fgets(line, sizeof(line), file)) {
        unit[0] = '\0';
        if (sscanf(line, "%63[^:]: %llu %31s", key, &value, unit) < 2)
            continue;
        if (strcmp(key, "MemTotal") == 0) {
            snap->mem_total_kb = value;
            break;
        }
    }
    fclose(file);
}

// 读取 /proc/vmstat 中的回收、脏页和写回进度字段。
static void read_vmstat(struct system_memory_snapshot *snap)
{
    char key[64];
    unsigned long long value;
    FILE *file;

    file = fopen("/proc/vmstat", "r");
    if (!file)
        return;

    while (fscanf(file, "%63s %llu", key, &value) == 2) {
        if (strcmp(key, "nr_dirty") == 0)
            snap->nr_dirty = value;
        else if (strcmp(key, "nr_writeback") == 0)
            snap->nr_writeback = value;
        else if (strcmp(key, "nr_dirtied") == 0)
            snap->nr_dirtied = value;
        else if (strcmp(key, "nr_written") == 0)
            snap->nr_written = value;
        else if (strcmp(key, "pgscan_kswapd") == 0)
            snap->pgscan_kswapd = value;
        else if (strcmp(key, "pgscan_direct") == 0)
            snap->pgscan_direct = value;
        else if (strcmp(key, "pgsteal_kswapd") == 0)
            snap->pgsteal_kswapd = value;
        else if (strcmp(key, "pgsteal_direct") == 0)
            snap->pgsteal_direct = value;
    }
    fclose(file);
}

// 读取 /proc/zoneinfo 中所有 zone 的 free/low/high 页数。
static void read_zoneinfo(struct system_memory_snapshot *snap)
{
    char line[256];
    unsigned long long value;
    FILE *file;

    file = fopen("/proc/zoneinfo", "r");
    if (!file)
        return;

    while (fgets(line, sizeof(line), file)) {
        if (sscanf(line, " pages free %llu", &value) == 1)
            snap->zone_free_pages += value;
        else if (sscanf(line, " low %llu", &value) == 1)
            snap->zone_low_pages += value;
        else if (sscanf(line, " high %llu", &value) == 1)
            snap->zone_high_pages += value;
    }
    fclose(file);
}

// 聚合读取系统级内存背景快照。
static void read_system_memory(struct system_memory_snapshot *snap)
{
    memset(snap, 0, sizeof(*snap));
    read_meminfo(snap);
    read_vmstat(snap);
    read_zoneinfo(snap);
}

// 计算非负 delta，处理计数器异常回退。
static unsigned long long delta_u64(unsigned long long now, unsigned long long last)
{
    return now >= last ? now - last : 0;
}

// 把单个 CPU 的 BPF 计数累加到总计数中。
static void add_counters(struct memory_counters *dst, const struct memory_counters *src)
{
    dst->fault_minor += src->fault_minor;
    dst->fault_major += src->fault_major;
    dst->fault_read += src->fault_read;
    dst->fault_write += src->fault_write;
    dst->fault_slow += src->fault_slow;
    dst->fault_total_ns += src->fault_total_ns;
    if (src->fault_max_ns > dst->fault_max_ns)
        dst->fault_max_ns = src->fault_max_ns;

    dst->alloc_events += src->alloc_events;
    dst->alloc_pages += src->alloc_pages;
    dst->free_events += src->free_events;
    dst->free_pages += src->free_pages;
    dst->alloc_fail_events += src->alloc_fail_events;
    dst->alloc_slow += src->alloc_slow;
    dst->alloc_total_ns += src->alloc_total_ns;
    if (src->alloc_max_ns > dst->alloc_max_ns)
        dst->alloc_max_ns = src->alloc_max_ns;
    dst->huge_alloc_events += src->huge_alloc_events;
    dst->huge_alloc_pages += src->huge_alloc_pages;

    dst->reclaim_events += src->reclaim_events;
    dst->reclaim_pages += src->reclaim_pages;
    dst->reclaim_slow += src->reclaim_slow;
    dst->reclaim_total_ns += src->reclaim_total_ns;
    if (src->reclaim_max_ns > dst->reclaim_max_ns)
        dst->reclaim_max_ns = src->reclaim_max_ns;
}

// 读取 per-CPU BPF map value 并合并成一份进程计数。
static int read_bpf_counters(int map_fd, int pid, struct memory_counters *out)
{
    struct memory_counters *percpu;
    int i;

    memset(out, 0, sizeof(*out));
    percpu = calloc((size_t)possible_cpus, sizeof(*percpu));
    if (!percpu)
        return -1;

    if (bpf_map_lookup_elem(map_fd, &pid, percpu) != 0) {
        free(percpu);
        return -1;
    }

    for (i = 0; i < possible_cpus; i++)
        add_counters(out, &percpu[i]);

    free(percpu);
    return 0;
}

// 按当前快照和上一轮状态输出四类控制台实时行。
static void print_realtime(struct process_state *proc, const struct proc_memory_snapshot *cur_proc,
                           const struct memory_counters *cur_counters,
                           const struct system_memory_snapshot *cur_sys,
                           const struct system_memory_snapshot *last_sys,
                           unsigned int interval_ms)
{
    struct memory_counters delta = {};
    unsigned long long ts = now_ns();
    unsigned long long mem_pct_x100 = cur_sys->mem_total_kb ?
        cur_proc->rss_kb * 10000ULL / cur_sys->mem_total_kb : 0;
    unsigned long long fault_count;
    unsigned long long alloc_count;
    unsigned long long reclaim_count;

    // 只有第二轮采样开始才有有效 delta。
    if (proc->have_last) {
        delta.fault_minor = delta_u64(cur_counters->fault_minor, proc->last_counters.fault_minor);
        delta.fault_major = delta_u64(cur_counters->fault_major, proc->last_counters.fault_major);
        delta.fault_read = delta_u64(cur_counters->fault_read, proc->last_counters.fault_read);
        delta.fault_write = delta_u64(cur_counters->fault_write, proc->last_counters.fault_write);
        delta.fault_slow = delta_u64(cur_counters->fault_slow, proc->last_counters.fault_slow);
        delta.fault_total_ns = delta_u64(cur_counters->fault_total_ns, proc->last_counters.fault_total_ns);

        delta.alloc_events = delta_u64(cur_counters->alloc_events, proc->last_counters.alloc_events);
        delta.alloc_pages = delta_u64(cur_counters->alloc_pages, proc->last_counters.alloc_pages);
        delta.free_events = delta_u64(cur_counters->free_events, proc->last_counters.free_events);
        delta.free_pages = delta_u64(cur_counters->free_pages, proc->last_counters.free_pages);
        delta.alloc_fail_events = delta_u64(cur_counters->alloc_fail_events, proc->last_counters.alloc_fail_events);
        delta.alloc_slow = delta_u64(cur_counters->alloc_slow, proc->last_counters.alloc_slow);
        delta.alloc_total_ns = delta_u64(cur_counters->alloc_total_ns, proc->last_counters.alloc_total_ns);
        delta.huge_alloc_events = delta_u64(cur_counters->huge_alloc_events, proc->last_counters.huge_alloc_events);
        delta.huge_alloc_pages = delta_u64(cur_counters->huge_alloc_pages, proc->last_counters.huge_alloc_pages);

        delta.reclaim_events = delta_u64(cur_counters->reclaim_events, proc->last_counters.reclaim_events);
        delta.reclaim_pages = delta_u64(cur_counters->reclaim_pages, proc->last_counters.reclaim_pages);
        delta.reclaim_slow = delta_u64(cur_counters->reclaim_slow, proc->last_counters.reclaim_slow);
        delta.reclaim_total_ns = delta_u64(cur_counters->reclaim_total_ns, proc->last_counters.reclaim_total_ns);
    }

    fault_count = delta.fault_minor + delta.fault_major;
    alloc_count = delta.alloc_events + delta.alloc_fail_events;
    reclaim_count = delta.reclaim_events;

    printf("type=MEM_RT_STAT pid=%d ts=%llu interval_ms=%u "
           "vmsize_kb=%llu rss_kb=%llu rss_delta_kb=%lld mem_pct_x100=%llu "
           "rss_anon_kb=%llu rss_file_kb=%llu rss_shmem_kb=%llu "
           "vmdata_kb=%llu vmstk_kb=%llu vmpte_kb=%llu vmswap_kb=%llu "
           "private_clean_kb=%llu private_dirty_kb=%llu shared_clean_kb=%llu shared_dirty_kb=%llu\n",
           proc->pid, ts, interval_ms, cur_proc->vmsize_kb, cur_proc->rss_kb,
           proc->have_last ? (long long)cur_proc->rss_kb - (long long)proc->last_proc.rss_kb : 0,
           mem_pct_x100, cur_proc->rss_anon_kb, cur_proc->rss_file_kb,
           cur_proc->rss_shmem_kb, cur_proc->vmdata_kb, cur_proc->vmstk_kb,
           cur_proc->vmpte_kb, cur_proc->vmswap_kb, cur_proc->private_clean_kb,
           cur_proc->private_dirty_kb, cur_proc->shared_clean_kb, cur_proc->shared_dirty_kb);

    printf("type=MEM_RT_FAULT pid=%d ts=%llu interval_ms=%u "
           "minor=%llu major=%llu read=%llu write=%llu slow=%llu "
           "minor_per_sec_x100=%llu major_per_sec_x100=%llu "
           "avg_ns=%llu max_ns=%llu proc_minflt=%llu proc_majflt=%llu\n",
           proc->pid, ts, interval_ms, delta.fault_minor, delta.fault_major,
           delta.fault_read, delta.fault_write, delta.fault_slow,
           interval_ms ? delta.fault_minor * 100000ULL / interval_ms : 0,
           interval_ms ? delta.fault_major * 100000ULL / interval_ms : 0,
           fault_count ? delta.fault_total_ns / fault_count : 0, cur_counters->fault_max_ns,
           proc->have_last ? delta_u64(cur_proc->minflt, proc->last_proc.minflt) : 0,
           proc->have_last ? delta_u64(cur_proc->majflt, proc->last_proc.majflt) : 0);

    printf("type=MEM_RT_ALLOC pid=%d ts=%llu interval_ms=%u "
           "alloc_events=%llu alloc_pages=%llu free_events=%llu free_pages=%llu "
           "alloc_fail=%llu slow=%llu avg_ns=%llu max_ns=%llu "
           "huge_alloc_events=%llu huge_alloc_pages=%llu "
           "zone_free_pages=%llu zone_low_pages=%llu zone_high_pages=%llu\n",
           proc->pid, ts, interval_ms, delta.alloc_events, delta.alloc_pages,
           delta.free_events, delta.free_pages, delta.alloc_fail_events, delta.alloc_slow,
           alloc_count ? delta.alloc_total_ns / alloc_count : 0, cur_counters->alloc_max_ns,
           delta.huge_alloc_events, delta.huge_alloc_pages, cur_sys->zone_free_pages,
           cur_sys->zone_low_pages, cur_sys->zone_high_pages);

    printf("type=MEM_RT_RECLAIM pid=%d ts=%llu interval_ms=%u "
           "events=%llu pages=%llu slow=%llu avg_ns=%llu max_ns=%llu "
           "pgscan_kswapd=%llu pgscan_direct=%llu pgsteal_kswapd=%llu pgsteal_direct=%llu "
           "dirty_pages=%llu writeback_pages=%llu dirtied=%llu written=%llu\n",
           proc->pid, ts, interval_ms, delta.reclaim_events, delta.reclaim_pages,
           delta.reclaim_slow, reclaim_count ? delta.reclaim_total_ns / reclaim_count : 0,
           cur_counters->reclaim_max_ns,
           delta_u64(cur_sys->pgscan_kswapd, last_sys->pgscan_kswapd),
           delta_u64(cur_sys->pgscan_direct, last_sys->pgscan_direct),
           delta_u64(cur_sys->pgsteal_kswapd, last_sys->pgsteal_kswapd),
           delta_u64(cur_sys->pgsteal_direct, last_sys->pgsteal_direct),
           cur_sys->nr_dirty, cur_sys->nr_writeback,
           delta_u64(cur_sys->nr_dirtied, last_sys->nr_dirtied),
           delta_u64(cur_sys->nr_written, last_sys->nr_written));
    fflush(stdout);
}

// 把 BPF 栈 IP 快照格式化成分号分隔的十六进制地址。
static void format_stack(const struct stack_snapshot *stack, char *buf, size_t buf_len)
{
    size_t used = 0;
    unsigned int i;

    if (buf_len == 0)
        return;
    buf[0] = '\0';

    for (i = 0; i < stack->depth && i < MAX_STACK_DEPTH; i++) {
        int written = snprintf(buf + used, buf_len - used, "%s0x%llx",
                               used ? ";" : "", stack->ips[i]);
        if (written < 0)
            return;
        if ((size_t)written >= buf_len - used) {
            buf[buf_len - 1] = '\0';
            return;
        }
        used += (size_t)written;
    }
}

// 写入 major/slow fault 详情日志。
static void handle_fault_detail(const struct mem_fault_detail_event *event)
{
    char user_stack[STACK_TEXT_LEN];
    char kernel_stack[STACK_TEXT_LEN];

    format_stack(&event->user_stack, user_stack, sizeof(user_stack));
    format_stack(&event->kernel_stack, kernel_stack, sizeof(kernel_stack));
    fprintf(fault_log_file,
            "type=MEM_FAULT_DETAIL tid=%u ts=%llu addr=0x%llx dur=%llu flags=0x%x result=0x%x user_stack=%s kernel_stack=%s\n",
            event->header.tid, now_ns(), event->address, event->duration_ns,
            event->flags, event->result, user_stack, kernel_stack);
    fflush(fault_log_file);
}

// 写入失败、慢分配或大块分配详情日志。
static void handle_alloc_detail(const struct mem_alloc_detail_event *event)
{
    char user_stack[STACK_TEXT_LEN];
    char kernel_stack[STACK_TEXT_LEN];

    format_stack(&event->user_stack, user_stack, sizeof(user_stack));
    format_stack(&event->kernel_stack, kernel_stack, sizeof(kernel_stack));
    fprintf(alloc_log_file,
            "type=MEM_ALLOC_DETAIL tid=%u ts=%llu order=%u gfp=0x%x failed=%u dur=%llu user_stack=%s kernel_stack=%s\n",
            event->header.tid, now_ns(), event->order, event->gfp_flags,
            event->failed, event->duration_ns, user_stack, kernel_stack);
    fflush(alloc_log_file);
}

// 写入 direct reclaim 详情日志。
static void handle_reclaim_detail(const struct mem_reclaim_detail_event *event)
{
    char user_stack[STACK_TEXT_LEN];
    char kernel_stack[STACK_TEXT_LEN];

    format_stack(&event->user_stack, user_stack, sizeof(user_stack));
    format_stack(&event->kernel_stack, kernel_stack, sizeof(kernel_stack));
    fprintf(reclaim_log_file,
            "type=MEM_RECLAIM_DETAIL tid=%u ts=%llu pages=%llu dur=%llu user_stack=%s kernel_stack=%s\n",
            event->header.tid, now_ns(), event->reclaimed_pages, event->duration_ns,
            user_stack, kernel_stack);
    fflush(reclaim_log_file);
}

// ring buffer 回调，根据公共事件头分发详情事件。
static int handle_event(void *ctx, void *data, size_t data_sz)
{
    const struct memory_event_header *header = data;

    (void)ctx;
    if (data_sz < sizeof(*header))
        return 0;

    switch (header->type) {
    case EVENT_MEM_FAULT_DETAIL:
        if (data_sz >= sizeof(struct mem_fault_detail_event))
            handle_fault_detail(data);
        break;
    case EVENT_MEM_ALLOC_DETAIL:
        if (data_sz >= sizeof(struct mem_alloc_detail_event))
            handle_alloc_detail(data);
        break;
    case EVENT_MEM_RECLAIM_DETAIL:
        if (data_sz >= sizeof(struct mem_reclaim_detail_event))
            handle_reclaim_detail(data);
        break;
    default:
        break;
    }
    return 0;
}

// 初始化目标 PID map 和 per-CPU 计数 map。
static int init_bpf_targets(struct memory_monitor_bpf *skel, struct process_state *procs,
                            size_t proc_count)
{
    struct memory_counters *zero = calloc((size_t)possible_cpus, sizeof(*zero));
    size_t i;

    if (!zero)
        return -1;

    for (i = 0; i < proc_count; i++) {
        unsigned int key = (unsigned int)procs[i].pid;
        unsigned char target = 1;

        if (bpf_map_update_elem(bpf_map__fd(skel->maps.target_pids), &key, &target, BPF_ANY) != 0) {
            fprintf(stderr, "failed to add target pid %d: %s\n", procs[i].pid, strerror(errno));
            free(zero);
            return -1;
        }
        if (bpf_map_update_elem(bpf_map__fd(skel->maps.memory_counters), &key, zero, BPF_ANY) != 0) {
            fprintf(stderr, "failed to init counters for pid %d: %s\n", procs[i].pid, strerror(errno));
            free(zero);
            return -1;
        }
    }

    free(zero);
    return 0;
}

// 附加单个 BPF 程序；失败只报警，允许其它挂点继续工作。
static int attach_program(struct bpf_program *prog, struct bpf_link **link, const char *name)
{
    *link = bpf_program__attach(prog);
    if (libbpf_get_error(*link)) {
        fprintf(stderr, "warning: failed to attach %s\n", name);
        *link = NULL;
        return -1;
    }
    return 0;
}

// 附加当前内核可用的所有内存监测挂点。
static void attach_available_programs(struct memory_monitor_bpf *skel)
{
    attach_program(skel->progs.handle_mm_fault_enter, &skel->links.handle_mm_fault_enter,
                   "fentry/handle_mm_fault");
    attach_program(skel->progs.handle_mm_fault_exit, &skel->links.handle_mm_fault_exit,
                   "fexit/handle_mm_fault");
    attach_program(skel->progs.alloc_pages_enter, &skel->links.alloc_pages_enter,
                   "fentry/__alloc_pages");
    attach_program(skel->progs.alloc_pages_exit, &skel->links.alloc_pages_exit,
                   "fexit/__alloc_pages");
    attach_program(skel->progs.handle_mm_page_free, &skel->links.handle_mm_page_free,
                   "tracepoint/kmem/mm_page_free");
    attach_program(skel->progs.handle_direct_reclaim_begin, &skel->links.handle_direct_reclaim_begin,
                   "tracepoint/vmscan/mm_vmscan_direct_reclaim_begin");
    attach_program(skel->progs.handle_direct_reclaim_end, &skel->links.handle_direct_reclaim_end,
                   "tracepoint/vmscan/mm_vmscan_direct_reclaim_end");
}

// 解析命令行 PID 参数。
static int parse_pid_arg(const char *text, int *pid)
{
    char *end = NULL;
    long value;

    errno = 0;
    value = strtol(text, &end, 10);
    if (errno || !end || *end != '\0' || value <= 0 || value > INT_MAX)
        return -1;
    *pid = (int)value;
    return 0;
}

// 用户态入口：加载 BPF、初始化目标、轮询事件并周期刷新控制台。
int main(int argc, char **argv)
{
    struct memory_monitor_bpf *skel;
    struct ring_buffer *rb;
    struct process_state *procs;
    struct system_memory_snapshot last_sys = {};
    struct system_memory_snapshot cur_sys = {};
    unsigned long long next_sample;
    size_t proc_count;
    size_t i;

    if (argc < 2) {
        fprintf(stderr, "Usage: %s PID [PID ...]\n", argv[0]);
        return 1;
    }

    proc_count = (size_t)(argc - 1);
    if (proc_count > MAX_TARGET_PIDS) {
        fprintf(stderr, "too many PIDs, max %d\n", MAX_TARGET_PIDS);
        return 1;
    }

    possible_cpus = libbpf_num_possible_cpus();
    if (possible_cpus <= 0)
        return 1;

    procs = calloc(proc_count, sizeof(*procs));
    if (!procs)
        return 1;

    // 启动前读取 start_time，后续用它识别 PID 复用。
    for (i = 0; i < proc_count; i++) {
        struct proc_memory_snapshot snap;
        unsigned long long start_time = 0;

        if (parse_pid_arg(argv[i + 1], &procs[i].pid) != 0) {
            fprintf(stderr, "invalid PID: %s\n", argv[i + 1]);
            return 1;
        }
        if (read_proc_memory(procs[i].pid, &snap, &start_time) != 0) {
            fprintf(stderr, "failed to read target pid %d: %s\n", procs[i].pid, strerror(errno));
            return 1;
        }
        procs[i].start_time_ticks = start_time;
        procs[i].last_proc = snap;
        procs[i].active = true;
    }

    // BPF 加载成功后才打开日志，避免权限失败时留下空文件。
    skel = memory_monitor_bpf__open_and_load();
    if (!skel) {
        fprintf(stderr, "failed to open/load BPF skeleton\n");
        return 1;
    }

    if (init_bpf_targets(skel, procs, proc_count) != 0)
        return 1;

    fault_log_file = fopen(FAULT_LOG_FILE_NAME, "w");
    alloc_log_file = fopen(ALLOC_LOG_FILE_NAME, "w");
    reclaim_log_file = fopen(RECLAIM_LOG_FILE_NAME, "w");
    if (!fault_log_file || !alloc_log_file || !reclaim_log_file) {
        fprintf(stderr, "failed to open detail log files: %s\n", strerror(errno));
        return 1;
    }

    rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "failed to create ring buffer\n");
        return 1;
    }

    attach_available_programs(skel);
    read_system_memory(&last_sys);
    next_sample = now_ns();

    // 主循环只做两件事：消费详情事件，按固定周期刷新实时状态。
    for (;;) {
        int poll_ret = ring_buffer__poll(rb, 100);
        unsigned long long now = now_ns();

        if (poll_ret < 0 && poll_ret != -EINTR) {
            fprintf(stderr, "ring buffer poll failed: %d\n", poll_ret);
            return -poll_ret;
        }

        if (now < next_sample)
            continue;

        read_system_memory(&cur_sys);
        for (i = 0; i < proc_count; i++) {
            struct proc_memory_snapshot cur_proc;
            struct memory_counters cur_counters;
            unsigned long long start_time = 0;

            if (!procs[i].active)
                continue;
            if (read_proc_memory(procs[i].pid, &cur_proc, &start_time) != 0) {
                printf("type=MEM_RT_STAT pid=%d ts=%llu status=EXITED\n", procs[i].pid, now);
                procs[i].active = false;
                continue;
            }
            if (start_time != procs[i].start_time_ticks) {
                printf("type=MEM_RT_STAT pid=%d ts=%llu status=PID_REUSED\n", procs[i].pid, now);
                procs[i].active = false;
                continue;
            }
            if (read_bpf_counters(bpf_map__fd(skel->maps.memory_counters), procs[i].pid, &cur_counters) != 0)
                memset(&cur_counters, 0, sizeof(cur_counters));

            print_realtime(&procs[i], &cur_proc, &cur_counters, &cur_sys, &last_sys,
                           DEFAULT_MEM_INTERVAL_MS);
            procs[i].last_proc = cur_proc;
            procs[i].last_counters = cur_counters;
            procs[i].have_last = true;
        }
        last_sys = cur_sys;
        next_sample = now + DEFAULT_MEM_INTERVAL_MS * 1000000ULL;
    }

    ring_buffer__free(rb);
    memory_monitor_bpf__destroy(skel);
    free(procs);
    return 0;
}
