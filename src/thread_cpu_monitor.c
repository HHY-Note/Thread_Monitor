#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <gelf.h>
#include <limits.h>
#include <linux/perf_event.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "thread_cpu_monitor.h"
#include "thread_cpu_monitor.skel.h"

#define CPU_LOG_FILE_NAME "thread_cpu_monitor_cpu.log"
#define CALL_LOG_FILE_NAME "thread_cpu_monitor_call.log"
#define WAIT_LOG_FILE_NAME "thread_cpu_monitor_wait.log"
#define SUMMARY_LOG_FILE_NAME "thread_cpu_monitor_summary.log"
#define MAX_SYMBOL_LEN 96
#define MAX_STACK_TEXT_LEN 4096
#define MAX_KERNEL_SYMBOLS 65536
#define WAIT_LOCK 0
#define WAIT_IO 1
#define WAIT_SCHED 2
#define WAIT_UNKNOWN 3
#define WAIT_CLASS_COUNT 4

static volatile sig_atomic_t stop;
static FILE *cpu_log_file;
static FILE *call_log_file;
static FILE *wait_log_file;
static FILE *summary_log_file;

struct observed_frame {
    unsigned long long enter_cpu;             /* 首次观测到该帧时的线程 CPU 时间。 */
    unsigned long long last_cpu;              /* 最后一次观测到该帧时的线程 CPU 时间。 */
    unsigned int samples;                     /* 连续包含该帧的有效采样数量。 */
    char caller[MAX_SYMBOL_LEN];              /* 创建该帧记录时的父级符号。 */
    char callee[MAX_SYMBOL_LEN];              /* 当前栈帧符号。 */
    char stack[MAX_STACK_TEXT_LEN];           /* 从栈底到当前 callee 的调用路径。 */
    char user_stack[MAX_STACK_TEXT_LEN];      /* 最近一次样本对应的完整用户栈。 */
    char kernel_stack[MAX_STACK_TEXT_LEN];    /* 最近一次样本对应的完整内核栈。 */
};

struct observed_stack {
    unsigned long long last_sample_seq;       /* 已消费的最后一个 BPF 采样序号。 */
    int depth;                                /* 当前活跃观测帧数量。 */
    struct observed_frame frames[MAX_STACK_DEPTH]; /* 当前采样用户栈的生命周期状态。 */
};

struct kernel_symbol {
    unsigned long long addr;                  /* 内核符号起始地址。 */
    char name[MAX_SYMBOL_LEN];                /* 来自 /proc/kallsyms 的符号名。 */
};

struct user_symbol {
    unsigned long long addr;                  /* 用户态符号运行时地址。 */
    unsigned long long module_start;          /* 所属可执行映射起始地址。 */
    unsigned long long module_end;            /* 所属可执行映射结束地址。 */
    char name[MAX_SYMBOL_LEN];                /* ELF 符号名。 */
};

struct thread_state {
    int tid;                                  /* 目标线程 ID。 */
    int tgid;                                 /* 所属进程 ID。 */
    unsigned int slot;                        /* 分配给该目标的 BPF 数组槽位。 */
    unsigned long long task_start_time_ns;    /* 从 BPF 事件中学习到的精确任务身份。 */
    unsigned long long cpu_total;             /* 最近一次已完成的 onCPU 总时间。 */
    unsigned long long offcpu_total;          /* 所有 offCPU 区间总和。 */
    unsigned long long runq_total;            /* 从唤醒到切入 CPU 的时间总和。 */
    unsigned long long wait[WAIT_CLASS_COUNT]; /* LOCK/IO/SCHED/UNKNOWN 阻塞时间总和。 */
    unsigned long long incomplete_offcpu;     /* 缺少唤醒事件或退出时未闭合的 offCPU 时间。 */
    unsigned long long local_loss[LOSS_COUNTER_COUNT]; /* 用户态产生的分项丢失和未完成计数。 */
    struct observed_stack observed;           /* 当前活跃的 onCPU 采样栈。 */
};

struct perf_attachment {
    int fd;                                   /* 单个目标 TID 对应的 perf_event fd。 */
    struct bpf_link *link;                    /* BPF perf-event 链接对象。 */
};

static struct thread_state *thread_states;
static size_t thread_state_count;
static struct kernel_symbol *kernel_symbols;
static size_t kernel_symbol_count;
static struct user_symbol *user_symbols;
static size_t user_symbol_count;
static size_t user_symbol_cap;

static void destroy_samplers(struct perf_attachment *attachments);
static void format_stack_text(const struct stack_snapshot *snapshot, int kernel,
                              char *buf, size_t buf_len);
static int should_skip_kernel_frame(const char *symbol);

/* 读取与 bpf_ktime_get_ns() 同源的单调时钟，用于退出时估算未闭合尾段。 */
static unsigned long long monotonic_now_ns(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (unsigned long long)ts.tv_sec * NSEC_PER_SEC + (unsigned long long)ts.tv_nsec;
}

static void count_local_loss(struct thread_state *thread, unsigned int id, int once)
{
    if (!thread || id >= LOSS_COUNTER_COUNT || (once && thread->local_loss[id] != 0))
        return;
    if (once)
        thread->local_loss[id] = 1;
    else
        thread->local_loss[id]++;
}

static void request_stop(int signo)
{
    (void)signo;
    stop = 1;
}

/* BPF 启动前从 /proc/<tid>/status 读取目标 TGID。 */
static int read_tgid(int tid)
{
    char path[64];
    char line[256];
    FILE *file;
    int tgid = -1;

    snprintf(path, sizeof(path), "/proc/%d/status", tid);
    file = fopen(path, "r");
    if (!file)
        return -1;

    while (fgets(line, sizeof(line), file)) {
        if (sscanf(line, "Tgid:\t%d", &tgid) == 1)
            break;
    }
    fclose(file);
    return tgid;
}

/* 从 /proc/<tid>/stat 的时钟 tick 中获取粗略任务启动时间窗口。 */
static int read_start_time_window(int tid, unsigned long long *min_ns,
                                  unsigned long long *max_ns)
{
    char path[64];
    char buf[4096];
    char *right_paren;
    char *cursor;
    FILE *file;
    long ticks_per_sec;
    unsigned long long start_ticks = 0;
    unsigned long long tick_ns;
    int field = 3;

    *min_ns = 0;
    *max_ns = ~0ULL;
    snprintf(path, sizeof(path), "/proc/%d/stat", tid);
    file = fopen(path, "r");
    if (!file)
        return -1;

    if (!fgets(buf, sizeof(buf), file)) {
        fclose(file);
        return -1;
    }
    fclose(file);

    right_paren = strrchr(buf, ')');
    if (!right_paren)
        return -1;

    cursor = right_paren + 2;
    while (field <= 22 && cursor && *cursor) {
        char *next = strchr(cursor, ' ');
        if (field == 22) {
            start_ticks = strtoull(cursor, NULL, 10);
            break;
        }
        if (!next)
            return -1;
        cursor = next + 1;
        field++;
    }

    ticks_per_sec = sysconf(_SC_CLK_TCK);
    if (ticks_per_sec <= 0 || start_ticks == 0)
        return -1;

    tick_ns = NSEC_PER_SEC / (unsigned long long)ticks_per_sec;
    *min_ns = start_ticks * tick_ns;
    *max_ns = *min_ns + tick_ns - 1;
    return 0;
}

/* 按 TID 查找用户态状态，用于事件分发。 */
static struct thread_state *find_thread_by_tid(unsigned int tid)
{
    size_t i;

    for (i = 0; i < thread_state_count; i++) {
        if ((unsigned int)thread_states[i].tid == tid)
            return &thread_states[i];
    }
    return NULL;
}

/* 按地址排序符号，使查找可以使用简单二分。 */
static int compare_symbol_addr(const void *a, const void *b)
{
    unsigned long long left;
    unsigned long long right;

    memcpy(&left, a, sizeof(left));
    memcpy(&right, b, sizeof(right));
    return (left > right) - (left < right);
}

/* 加载 /proc/kallsyms，用于等待分类和内核栈文本。 */
static void load_kernel_symbols(void)
{
    FILE *file;
    char line[512];

    kernel_symbols = calloc(MAX_KERNEL_SYMBOLS, sizeof(*kernel_symbols));
    if (!kernel_symbols)
        return;

    file = fopen("/proc/kallsyms", "r");
    if (!file)
        return;

    while (kernel_symbol_count < MAX_KERNEL_SYMBOLS && fgets(line, sizeof(line), file)) {
        unsigned long long addr;
        char type;
        char name[MAX_SYMBOL_LEN];

        if (sscanf(line, "%llx %c %95s", &addr, &type, name) != 3)
            continue;
        if (addr == 0)
            continue;

        kernel_symbols[kernel_symbol_count].addr = addr;
        snprintf(kernel_symbols[kernel_symbol_count].name,
                 sizeof(kernel_symbols[kernel_symbol_count].name), "%s", name);
        kernel_symbol_count++;
    }
    fclose(file);

    qsort(kernel_symbols, kernel_symbol_count, sizeof(*kernel_symbols), compare_symbol_addr);
}

/* 保存一个 ELF 函数符号的运行时地址。 */
static int add_user_symbol(unsigned long long addr, unsigned long long start,
                           unsigned long long end, const char *name)
{
    struct user_symbol *new_symbols;
    size_t new_cap;

    if (!name || name[0] == '\0')
        return 0;

    if (user_symbol_count == user_symbol_cap) {
        new_cap = user_symbol_cap ? user_symbol_cap * 2 : 4096;
        new_symbols = realloc(user_symbols, new_cap * sizeof(*user_symbols));
        if (!new_symbols)
            return -1;
        user_symbols = new_symbols;
        user_symbol_cap = new_cap;
    }

    user_symbols[user_symbol_count].addr = addr;
    user_symbols[user_symbol_count].module_start = start;
    user_symbols[user_symbol_count].module_end = end;
    snprintf(user_symbols[user_symbol_count].name,
             sizeof(user_symbols[user_symbol_count].name), "%s", name);
    user_symbol_count++;
    return 0;
}

/* 从一个 ELF 符号表节中加载函数符号。 */
static void load_symbols_from_section(Elf *elf, GElf_Ehdr *ehdr, Elf_Scn *section,
                                      GElf_Shdr *shdr, unsigned long long load_bias,
                                      unsigned long long start, unsigned long long end)
{
    Elf_Data *data;
    size_t count;
    size_t i;

    data = elf_getdata(section, NULL);
    if (!data || shdr->sh_entsize == 0)
        return;

    count = shdr->sh_size / shdr->sh_entsize;
    for (i = 0; i < count; i++) {
        GElf_Sym sym;
        const char *name;
        unsigned long long addr;

        if (!gelf_getsym(data, (int)i, &sym))
            continue;
        if (GELF_ST_TYPE(sym.st_info) != STT_FUNC || sym.st_value == 0)
            continue;

        if (ehdr->e_type == ET_EXEC)
            addr = sym.st_value;
        else
            addr = load_bias + sym.st_value;

        if (addr < start || addr >= end)
            continue;

        name = elf_strptr(elf, shdr->sh_link, sym.st_name);
        if (add_user_symbol(addr, start, end, name) != 0)
            return;
    }
}

/* 读取一个可执行映射对应 ELF 文件中的函数符号。 */
static void load_elf_symbols(const char *path, unsigned long long start,
                             unsigned long long end, unsigned long long offset)
{
    GElf_Ehdr ehdr;
    Elf_Scn *section = NULL;
    Elf *elf;
    unsigned long long load_bias;
    int fd;

    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return;

    elf = elf_begin(fd, ELF_C_READ, NULL);
    if (!elf) {
        close(fd);
        return;
    }

    if (!gelf_getehdr(elf, &ehdr)) {
        elf_end(elf);
        close(fd);
        return;
    }

    load_bias = start - offset;
    while ((section = elf_nextscn(elf, section)) != NULL) {
        GElf_Shdr shdr;

        if (!gelf_getshdr(section, &shdr))
            continue;
        if (shdr.sh_type != SHT_SYMTAB && shdr.sh_type != SHT_DYNSYM)
            continue;
        load_symbols_from_section(elf, &ehdr, section, &shdr, load_bias, start, end);
    }

    elf_end(elf);
    close(fd);
}

/* 从目标进程 maps 中加载用户态可执行映射的符号。 */
static void load_user_symbols_for_tgid(int tgid)
{
    char maps_path[64];
    char line[PATH_MAX + 128];
    FILE *file;

    snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", tgid);
    file = fopen(maps_path, "r");
    if (!file)
        return;

    while (fgets(line, sizeof(line), file)) {
        unsigned long long start;
        unsigned long long end;
        unsigned long long offset;
        unsigned long long inode;
        char perms[8];
        char dev[32];
        char path[PATH_MAX];

        path[0] = '\0';
        if (sscanf(line, "%llx-%llx %7s %llx %31s %llu %1023[^\n]",
                   &start, &end, perms, &offset, dev, &inode, path) < 7)
            continue;
        if (perms[2] != 'x' || path[0] != '/')
            continue;

        load_elf_symbols(path, start, end, offset);
    }
    fclose(file);
}

/* 为所有目标线程所属进程加载用户态符号。 */
static void load_user_symbols_for_targets(void)
{
    size_t i;

    for (i = 0; i < thread_state_count; i++) {
        int tgid = thread_states[i].tgid > 0 ? thread_states[i].tgid : thread_states[i].tid;
        size_t j;
        int seen = 0;

        for (j = 0; j < i; j++) {
            int previous = thread_states[j].tgid > 0 ? thread_states[j].tgid : thread_states[j].tid;
            if (previous == tgid) {
                seen = 1;
                break;
            }
        }
        if (!seen)
            load_user_symbols_for_tgid(tgid);
    }

    qsort(user_symbols, user_symbol_count, sizeof(*user_symbols), compare_symbol_addr);
}

/* 将用户态 IP 解析为同一可执行映射内的最近函数符号。 */
static int resolve_user_symbol(unsigned long long ip, char *buf, size_t buf_len)
{
    size_t left = 0;
    size_t right = user_symbol_count;
    size_t best = SIZE_MAX;
    size_t i;

    if (!user_symbols || user_symbol_count == 0 || ip == 0)
        return 0;

    while (left < right) {
        size_t mid = left + (right - left) / 2;

        if (user_symbols[mid].addr <= ip) {
            best = mid;
            left = mid + 1;
        } else {
            right = mid;
        }
    }

    if (best == SIZE_MAX)
        return 0;

    for (i = best + 1; i > 0; i--) {
        const struct user_symbol *symbol = &user_symbols[i - 1];

        if (symbol->addr > ip)
            continue;
        if (symbol->addr < symbol->module_start)
            break;
        if (ip >= symbol->module_start && ip < symbol->module_end) {
            snprintf(buf, buf_len, "%s", symbol->name);
            return 1;
        }
    }
    return 0;
}

/* 将内核 IP 解析为不大于该 IP 的最近符号。 */
static int resolve_kernel_symbol(unsigned long long ip, char *buf, size_t buf_len)
{
    size_t left = 0;
    size_t right = kernel_symbol_count;
    size_t best = SIZE_MAX;

    if (!kernel_symbols || kernel_symbol_count == 0 || ip == 0)
        return 0;

    while (left < right) {
        size_t mid = left + (right - left) / 2;

        if (kernel_symbols[mid].addr <= ip) {
            best = mid;
            left = mid + 1;
        } else {
            right = mid;
        }
    }

    if (best == SIZE_MAX)
        return 0;

    snprintf(buf, buf_len, "%s", kernel_symbols[best].name);
    return 1;
}

/* 将一份有效栈快照转换为已解析栈帧文本。 */
static int resolve_stack(const struct stack_snapshot *snapshot, char frames[][MAX_SYMBOL_LEN],
                         int kernel)
{
    int depth;
    int i;

    depth = snapshot->depth;
    if (depth > MAX_STACK_DEPTH)
        depth = MAX_STACK_DEPTH;

    for (i = 0; i < depth; i++) {
        if (kernel) {
            if (!resolve_kernel_symbol(snapshot->ips[i], frames[i], MAX_SYMBOL_LEN))
                snprintf(frames[i], MAX_SYMBOL_LEN,
                         snapshot->ips[i] ? "0x%llx" : "-", snapshot->ips[i]);
        } else {
            if (!resolve_user_symbol(snapshot->ips[i], frames[i], MAX_SYMBOL_LEN))
                snprintf(frames[i], MAX_SYMBOL_LEN,
                         snapshot->ips[i] ? "0x%llx" : "-", snapshot->ips[i]);
        }
    }
    return depth;
}

/* 构造 CALL 生命周期使用的调用栈：优先用户栈，用户栈为空时退化为内核栈。 */
static int build_sample_call_frames(const struct oncpu_sample_event *event,
                                    char frames[][MAX_SYMBOL_LEN])
{
    char raw_frames[MAX_STACK_DEPTH][MAX_SYMBOL_LEN];
    int depth;
    int out_depth = 0;
    int i;

    depth = resolve_stack(&event->user_stack, raw_frames, 0);
    if (depth > 0) {
        for (i = 0; i < depth; i++)
            snprintf(frames[i], MAX_SYMBOL_LEN, "%s", raw_frames[depth - i - 1]);
        return depth;
    }

    depth = resolve_stack(&event->kernel_stack, raw_frames, 1);
    if (depth <= 0)
        return 0;

    for (i = depth - 1; i >= 0 && out_depth < MAX_STACK_DEPTH; i--) {
        if (should_skip_kernel_frame(raw_frames[i]))
            continue;
        snprintf(frames[out_depth++], MAX_SYMBOL_LEN, "%s", raw_frames[i]);
    }
    return out_depth;
}

/* 识别明确的阻塞/等待 API，用于切出 CPU 时收敛已经离开的 onCPU 栈帧。 */
static int is_wait_api_symbol(const char *symbol)
{
    static const char *substring_tokens[] = {
        "clock_nanosleep", "nanosleep", "epoll_wait",
        "pthread_cond_wait", "pthread_cond_timedwait", "pthread_mutex_lock",
        "__lll_lock_wait", "futex", NULL
    };
    static const char *exact_tokens[] = {
        "poll", "__poll", "ppoll", "__ppoll", "select", "__select",
        "pselect", "__pselect", "read", "__read", NULL
    };
    int i;

    if (!symbol)
        return 0;

    for (i = 0; substring_tokens[i]; i++) {
        if (strstr(symbol, substring_tokens[i]))
            return 1;
    }
    for (i = 0; exact_tokens[i]; i++) {
        if (strcmp(symbol, exact_tokens[i]) == 0)
            return 1;
    }
    return 0;
}

/* 输出一条 CALL 观测事件；sample 表示实时增量，exit/flush 表示生命周期结束。 */
static void record_call(const struct thread_state *thread, const struct observed_frame *frame,
                        unsigned long long event_ts, unsigned long long exit_cpu,
                        int depth, int complete, const char *reason)
{
    unsigned long long cpu_dur = 0;

    if (exit_cpu >= frame->enter_cpu)
        cpu_dur = exit_cpu - frame->enter_cpu;

    if (strcmp(frame->caller, "<root>") == 0)
        return;
    if (!complete && cpu_dur == 0 && frame->samples <= 1)
        return;

    fprintf(call_log_file,
            "type=CALL tid=%d ts=%llu reason=%s caller=%s callee=%s depth=%d cpu_at=%llu cpu_dur=%llu samples=%u complete=%d stack=%s user_stack=%s kernel_stack=%s\n",
            thread->tid, event_ts, reason, frame->caller, frame->callee,
            depth, exit_cpu, cpu_dur, frame->samples, complete, frame->stack,
            frame->user_stack, frame->kernel_stack);
    fflush(call_log_file);
}

/* 关闭一个线程当前所有活跃的观测栈帧。 */
static void close_observed_stack(struct thread_state *thread, int complete,
                                 unsigned long long event_ts)
{
    struct observed_stack *stack = &thread->observed;
    const char *reason = complete ? "exit" : "flush";
    int i;

    if (stack->depth == 0)
        return;

    for (i = stack->depth - 1; i >= 0; i--)
        record_call(thread, &stack->frames[i], event_ts, stack->frames[i].last_cpu,
                    i, complete, reason);

    memset(stack, 0, sizeof(*stack));
}

/* 线程切出 CPU 时，用切出点栈关闭已经不在栈上的 onCPU 调用帧。 */
static void close_observed_stack_at_wait(struct thread_state *thread,
                                         const struct stack_snapshot *snapshot,
                                         unsigned long long switch_out_cpu,
                                         unsigned long long event_ts)
{
    char raw_frames[MAX_STACK_DEPTH][MAX_SYMBOL_LEN];
    char frames[MAX_STACK_DEPTH][MAX_SYMBOL_LEN];
    struct observed_stack *stack = &thread->observed;
    int depth;
    int common = 0;
    int i;

    if (stack->depth == 0)
        return;

    depth = resolve_stack(snapshot, raw_frames, 0);
    if (depth <= 0) {
        close_observed_stack(thread, 0, event_ts);
        return;
    }

    for (i = 0; i < depth; i++)
        snprintf(frames[i], MAX_SYMBOL_LEN, "%s", raw_frames[depth - i - 1]);

    for (i = 0; i < depth && !is_wait_api_symbol(frames[i]); i++)
        ;
    if (i == depth)
        return;

    while (common < stack->depth && common < depth &&
           strcmp(stack->frames[common].callee, frames[common]) == 0) {
        if (switch_out_cpu >= stack->frames[common].last_cpu)
            stack->frames[common].last_cpu = switch_out_cpu;
        common++;
    }

    for (i = stack->depth - 1; i >= common; i--)
        record_call(thread, &stack->frames[i], event_ts, switch_out_cpu, i, 1, "exit");

    stack->depth = common;
    if (common == 0)
        memset(stack, 0, sizeof(*stack));
}

/* 更新采样栈生命周期，并为当前活跃帧输出实时 CALL 记录。 */
static void handle_sample_event(const struct oncpu_sample_event *event)
{
    char frames[MAX_STACK_DEPTH][MAX_SYMBOL_LEN];
    struct thread_state *thread;
    struct observed_stack *stack;
    char sample_user_stack[MAX_STACK_TEXT_LEN];
    char sample_kernel_stack[MAX_STACK_TEXT_LEN];
    int new_depth;
    int common = 0;
    int i;

    thread = find_thread_by_tid(event->header.tid);
    if (!thread)
        return;

    if (thread->task_start_time_ns == 0)
        thread->task_start_time_ns = event->header.task_start_time_ns;
    if (thread->task_start_time_ns != event->header.task_start_time_ns) {
        close_observed_stack(thread, 0, event->header.timestamp_ns);
        thread->task_start_time_ns = event->header.task_start_time_ns;
    }

    stack = &thread->observed;
    if (stack->depth > 0 && event->sample_seq != stack->last_sample_seq + 1) {
        close_observed_stack(thread, 0, event->header.timestamp_ns);
        count_local_loss(thread, LOSS_SAMPLE_GAP, 0);
    }

    format_stack_text(&event->user_stack, 0, sample_user_stack, sizeof(sample_user_stack));
    format_stack_text(&event->kernel_stack, 1, sample_kernel_stack, sizeof(sample_kernel_stack));
    new_depth = build_sample_call_frames(event, frames);
    if (new_depth <= 0) {
        close_observed_stack(thread, 0, event->header.timestamp_ns);
        return;
    }

    if (stack->depth > 0) {
        while (common < stack->depth && common < new_depth &&
               strcmp(stack->frames[common].callee, frames[common]) == 0) {
            stack->frames[common].last_cpu = event->sample_thread_cpu_ns;
            stack->frames[common].samples++;
            snprintf(stack->frames[common].user_stack,
                     sizeof(stack->frames[common].user_stack), "%s", sample_user_stack);
            snprintf(stack->frames[common].kernel_stack,
                     sizeof(stack->frames[common].kernel_stack), "%s", sample_kernel_stack);
            common++;
        }

        for (i = stack->depth - 1; i >= common; i--)
            record_call(thread, &stack->frames[i], event->header.timestamp_ns,
                        event->sample_thread_cpu_ns, i, 1, "exit");
    }

    for (i = common; i < new_depth; i++) {
        struct observed_frame *frame = &stack->frames[i];

        frame->enter_cpu = event->sample_thread_cpu_ns;
        frame->last_cpu = event->sample_thread_cpu_ns;
        frame->samples = 1;
        if (i == 0)
            snprintf(frame->caller, sizeof(frame->caller), "<root>");
        else
            snprintf(frame->caller, sizeof(frame->caller), "%s", frames[i - 1]);
        snprintf(frame->callee, sizeof(frame->callee), "%s", frames[i]);
        if (i == 0)
            snprintf(frame->stack, sizeof(frame->stack), "%.95s", frames[i]);
        else
            snprintf(frame->stack, sizeof(frame->stack), "%.3999s;%.95s",
                     stack->frames[i - 1].stack, frames[i]);
        snprintf(frame->user_stack, sizeof(frame->user_stack), "%s", sample_user_stack);
        snprintf(frame->kernel_stack, sizeof(frame->kernel_stack), "%s", sample_kernel_stack);
    }

    stack->depth = new_depth;
    stack->last_sample_seq = event->sample_seq;

    for (i = stack->depth - 1; i >= 0; i--)
        record_call(thread, &stack->frames[i], event->header.timestamp_ns,
                    event->sample_thread_cpu_ns, i, 0, "sample");
}

/* 过滤内核栈中由 BPF tracepoint 和调度框架引入的非阻塞点帧。 */
static int should_skip_kernel_frame(const char *symbol)
{
    static const char *prefixes[] = {
        "__pfx_", "__bpf_trace_", "bpf_trace_run", "bpf_prog_",
        "__traceiter_", "trace_event_raw_event_", "perf_trace_", NULL
    };
    static const char *exact[] = {
        "schedule", "__schedule", "context_switch", "finish_task_switch", NULL
    };
    int i;

    if (!symbol)
        return 1;

    for (i = 0; prefixes[i]; i++) {
        if (strncmp(symbol, prefixes[i], strlen(prefixes[i])) == 0)
            return 1;
    }
    for (i = 0; exact[i]; i++) {
        if (strcmp(symbol, exact[i]) == 0)
            return 1;
    }
    return 0;
}

/* 将栈快照转换为日志使用的紧凑符号文本。 */
static void format_stack_text(const struct stack_snapshot *snapshot, int kernel,
                              char *buf, size_t buf_len)
{
    char frames[MAX_STACK_DEPTH][MAX_SYMBOL_LEN];
    int depth;
    int used = 0;
    int i;

    if (buf_len == 0)
        return;
    buf[0] = '\0';

    depth = resolve_stack(snapshot, frames, kernel);
    for (i = 0; i < depth; i++) {
        int written;

        if (kernel && should_skip_kernel_frame(frames[i]))
            continue;
        if (used >= (int)buf_len)
            return;
        written = snprintf(buf + used, buf_len - (size_t)used, "%s%s",
                           used > 0 ? ";" : "", frames[i]);
        if (written < 0)
            return;
        used += written;
        if (used >= (int)buf_len)
            return;
    }
}

/* 判断分号分隔的栈文本中是否包含指定符号片段。 */
static int stack_has_token(const char *stack, const char *token)
{
    size_t token_len = strlen(token);
    const char *cursor = stack;

    while (cursor && *cursor) {
        const char *end = strchr(cursor, ';');
        size_t len = end ? (size_t)(end - cursor) : strlen(cursor);

        if (len >= token_len && strstr(cursor, token) && strstr(cursor, token) < cursor + len)
            return 1;
        if (!end)
            break;
        cursor = end + 1;
    }
    return 0;
}

static int stacks_have_any_token(const char *user_text, const char *kernel_text,
                                 const char * const *tokens)
{
    int i;

    for (i = 0; tokens[i]; i++) {
        if (stack_has_token(user_text, tokens[i]) || stack_has_token(kernel_text, tokens[i]))
            return 1;
    }
    return 0;
}

/* 将阻塞栈分类到需求规定的四类 WAIT 类型。 */
static unsigned int classify_wait(const char *user_text, const char *kernel_text)
{
    static const char *lock_tokens[] = {
        "futex", "mutex", "rwsem", "rtmutex", "pthread_mutex",
        "pthread_rwlock", "lll_lock", NULL
    };
    static const char *io_tokens[] = {
        "io_schedule", "vfs_read", "vfs_write", "ksys_read", "ksys_write",
        "pipe_read", "pipe_write", "tcp_recvmsg", "tcp_sendmsg",
        "sock_recvmsg", "sock_sendmsg", "filemap_read", "submit_bio",
        "blk_mq_", NULL
    };
    static const char *sched_tokens[] = {
        "nanosleep", "clock_nanosleep", "hrtimer_nanosleep", "common_nsleep",
        "schedule_timeout", "schedule_hrtimeout", "do_nanosleep",
        "poll", "select", "epoll", "sleep", "yield", NULL
    };
    if (stacks_have_any_token(user_text, kernel_text, lock_tokens))
        return WAIT_LOCK;

    if (stacks_have_any_token(user_text, kernel_text, io_tokens))
        return WAIT_IO;

    if (stacks_have_any_token(user_text, kernel_text, sched_tokens))
        return WAIT_SCHED;

    return WAIT_UNKNOWN;
}

/* 输出一条 CPU 日志记录，并更新线程汇总状态。 */
static void handle_cpu_event(const struct oncpu_slice_event *event)
{
    struct thread_state *thread = find_thread_by_tid(event->header.tid);

    if (!thread)
        return;

    thread->task_start_time_ns = event->header.task_start_time_ns;
    thread->cpu_total = event->thread_cpu_after_ns;

    fprintf(cpu_log_file,
            "type=CPU tid=%d cpu=%u start=%llu end=%llu dur=%llu cpu_total=%llu complete=1\n",
            thread->tid, event->cpu, event->start_ns, event->end_ns,
            event->duration_ns, event->thread_cpu_after_ns);
}

/* 输出一条 WAIT 日志记录，并更新汇总计数。 */
static void handle_wait_event(const struct offcpu_complete_event *event)
{
    struct thread_state *thread = find_thread_by_tid(event->header.tid);
    static const char *wait_names[WAIT_CLASS_COUNT] = {"LOCK", "IO", "SCHED", "UNKNOWN"};
    char user_stack_text[MAX_STACK_TEXT_LEN];
    char kernel_stack_text[MAX_STACK_TEXT_LEN];
    unsigned int wait_type;

    if (!thread)
        return;

    thread->task_start_time_ns = event->header.task_start_time_ns;
    close_observed_stack_at_wait(thread, &event->user_stack,
                                 event->thread_cpu_at_switch_out_ns,
                                 event->header.timestamp_ns);
    thread->offcpu_total += event->offcpu_ns;
    thread->runq_total += event->runqueue_wait_ns;
    if (!event->wakeup_seen)
        thread->incomplete_offcpu += event->offcpu_ns;

    format_stack_text(&event->user_stack, 0, user_stack_text, sizeof(user_stack_text));
    format_stack_text(&event->kernel_stack, 1, kernel_stack_text, sizeof(kernel_stack_text));
    wait_type = event->runnable_wait ? WAIT_SCHED :
        classify_wait(user_stack_text, kernel_stack_text);
    thread->wait[wait_type] += event->blocked_ns;
    fprintf(wait_log_file,
            "type=WAIT tid=%d out=%llu in=%llu offcpu=%llu blocked=%llu runq=%llu wait=%s user_stack=%s kernel_stack=%s\n",
            thread->tid, event->switch_out_ns, event->switch_in_ns, event->offcpu_ns,
            event->blocked_ns, event->runqueue_wait_ns, wait_names[wait_type],
            user_stack_text, kernel_stack_text);
}

/* 根据共享事件头类型分发一条 ringbuf 事件。 */
static int handle_bpf_event(void *ctx, void *data, size_t data_sz)
{
    const struct monitor_event_header *header = data;

    (void)ctx;
    if (data_sz < sizeof(*header))
        return 0;

    switch (header->type) {
    case EVENT_ONCPU_SLICE:
        if (data_sz < sizeof(struct oncpu_slice_event))
            return 0;
        handle_cpu_event(data);
        break;
    case EVENT_ONCPU_SAMPLE:
        if (data_sz < sizeof(struct oncpu_sample_event))
            return 0;
        handle_sample_event(data);
        break;
    case EVENT_OFFCPU_COMPLETE:
        if (data_sz < sizeof(struct offcpu_complete_event))
            return 0;
        handle_wait_event(data);
        break;
    default:
        break;
    }

    return 0;
}

/* 检查配置后的采样负载是否落在固定 ring buffer 预算内。 */
static int check_event_budget(size_t target_count, unsigned int sample_hz)
{
    unsigned long long sample_bytes;
    unsigned long long switch_bytes;
    unsigned long long total;

    sample_bytes = (unsigned long long)target_count * sample_hz *
                   sizeof(struct oncpu_sample_event);
    switch_bytes = (unsigned long long)target_count * EXPECTED_SWITCH_PER_SEC *
                   (sizeof(struct oncpu_slice_event) + sizeof(struct offcpu_complete_event));
    total = sample_bytes + switch_bytes;

    if (total > MAX_EVENT_BYTES_PER_SEC) {
        fprintf(stderr, "event budget too high: %llu bytes/s, limit %u bytes/s\n",
                total, MAX_EVENT_BYTES_PER_SEC);
        return -1;
    }

    if (MONITOR_RINGBUF_BYTES < total) {
        fprintf(stderr, "ring buffer too small for one second backlog: need %llu bytes\n", total);
        return -1;
    }

    return 0;
}

/* 为每个目标 TID 附加一个 onCPU perf event。 */
static int attach_samplers(struct thread_cpu_monitor_bpf *skel,
                           struct perf_attachment **attachments_out)
{
    struct perf_attachment *attachments;
    size_t i;

    attachments = calloc(thread_state_count, sizeof(*attachments));
    if (!attachments)
        return -1;
    for (i = 0; i < thread_state_count; i++)
        attachments[i].fd = -1;

    for (i = 0; i < thread_state_count; i++) {
        struct perf_event_attr attr = {};

        attr.size = sizeof(attr);
        attr.type = PERF_TYPE_SOFTWARE;
        attr.config = PERF_COUNT_SW_TASK_CLOCK;
        attr.sample_period = NSEC_PER_SEC / DEFAULT_SAMPLE_HZ;
        attr.disabled = 1;
        attr.exclude_hv = 1;
        attachments[i].fd = syscall(__NR_perf_event_open, &attr, thread_states[i].tid,
                                    -1, -1, PERF_FLAG_FD_CLOEXEC);
        if (attachments[i].fd < 0) {
            attr.type = PERF_TYPE_HARDWARE;
            attr.config = PERF_COUNT_HW_CPU_CYCLES;
            attr.sample_period = 0;
            attr.sample_freq = DEFAULT_SAMPLE_HZ;
            attr.freq = 1;
            attachments[i].fd = syscall(__NR_perf_event_open, &attr, thread_states[i].tid,
                                        -1, -1, PERF_FLAG_FD_CLOEXEC);
        }
        if (attachments[i].fd < 0) {
            fprintf(stderr, "failed to open onCPU sampler for tid %d: %s\n",
                    thread_states[i].tid, strerror(errno));
            destroy_samplers(attachments);
            return -1;
        }

        attachments[i].link = bpf_program__attach_perf_event(
            skel->progs.sample_oncpu_stack, attachments[i].fd);
        if (libbpf_get_error(attachments[i].link)) {
            attachments[i].link = NULL;
            fprintf(stderr, "failed to attach onCPU sampler for tid %d\n",
                    thread_states[i].tid);
            destroy_samplers(attachments);
            return -1;
        }
    }

    for (i = 0; i < thread_state_count; i++) {
        if (ioctl(attachments[i].fd, PERF_EVENT_IOC_ENABLE, 0) < 0) {
            fprintf(stderr, "failed to enable sampler for tid %d: %s\n",
                    thread_states[i].tid, strerror(errno));
            destroy_samplers(attachments);
            return -1;
        }
    }

    *attachments_out = attachments;
    return 0;
}

/* 销毁所有 perf event 链接对象和 fd。 */
static void destroy_samplers(struct perf_attachment *attachments)
{
    size_t i;

    if (!attachments)
        return;

    for (i = 0; i < thread_state_count; i++) {
        if (attachments[i].link)
            bpf_link__destroy(attachments[i].link);
        if (attachments[i].fd >= 0)
            close(attachments[i].fd);
    }
    free(attachments);
}

/* 将目标线程配置写入 BPF map。 */
static int configure_targets(struct thread_cpu_monitor_bpf *skel)
{
    size_t i;

    for (i = 0; i < thread_state_count; i++) {
        struct target_value target = {};
        unsigned int key = (unsigned int)thread_states[i].tid;

        target.slot = thread_states[i].slot;
        if (read_start_time_window(thread_states[i].tid, &target.start_time_min_ns,
                                   &target.start_time_max_ns) != 0) {
            fprintf(stderr, "failed to read start time for tid %d: %s\n",
                    thread_states[i].tid, strerror(errno));
            return -1;
        }

        if (bpf_map_update_elem(bpf_map__fd(skel->maps.target_tids), &key,
                                &target, BPF_ANY) != 0) {
            fprintf(stderr, "failed to add target tid %d: %s\n",
                    thread_states[i].tid, strerror(errno));
            return -1;
        }
    }
    return 0;
}

/* 打印最终的每线程 SUMMARY 记录。 */
static void print_summary(struct thread_cpu_monitor_bpf *skel, struct thread_state *thread)
{
    struct loss_record record = {};
    unsigned long long loss_counts[LOSS_COUNTER_COUNT];
    unsigned long long loss = 0;
    unsigned int key = thread->slot;
    int have_record;
    int i;

    have_record = bpf_map_lookup_elem(bpf_map__fd(skel->maps.loss_counters), &key, &record) == 0;
    for (i = 0; i < LOSS_COUNTER_COUNT; i++) {
        loss_counts[i] = thread->local_loss[i];
        if (have_record)
            loss_counts[i] += record.counters[i];
        loss += loss_counts[i];
    }

    fprintf(summary_log_file,
            "type=SUMMARY tid=%d cpu_total=%llu offcpu_total=%llu runq_total=%llu lock_wait=%llu io_wait=%llu sched_wait=%llu unknown_wait=%llu incomplete_offcpu=%llu loss=%llu loss_oncpu_ringbuf=%llu loss_offcpu_ringbuf=%llu loss_oncpu_user_stack=%llu loss_oncpu_kernel_stack=%llu loss_offcpu_user_stack=%llu loss_offcpu_kernel_stack=%llu loss_sample_gap=%llu loss_oncpu_tail_incomplete=%llu loss_offcpu_tail_incomplete=%llu\n",
            thread->tid, thread->cpu_total, thread->offcpu_total, thread->runq_total,
            thread->wait[WAIT_LOCK], thread->wait[WAIT_IO],
            thread->wait[WAIT_SCHED], thread->wait[WAIT_UNKNOWN],
            thread->incomplete_offcpu, loss,
            loss_counts[LOSS_ONCPU_RINGBUF], loss_counts[LOSS_OFFCPU_RINGBUF],
            loss_counts[LOSS_ONCPU_USER_STACK], loss_counts[LOSS_ONCPU_KERNEL_STACK],
            loss_counts[LOSS_OFFCPU_USER_STACK], loss_counts[LOSS_OFFCPU_KERNEL_STACK],
            loss_counts[LOSS_SAMPLE_GAP], loss_counts[LOSS_ONCPU_TAIL_INCOMPLETE],
            loss_counts[LOSS_OFFCPU_TAIL_INCOMPLETE]);
    fflush(summary_log_file);
}

/* 统计监控停止前仍未关闭的活跃 onCPU 时间片。 */
static void account_open_oncpu_tail(struct thread_cpu_monitor_bpf *skel,
                                    struct thread_state *thread)
{
    struct thread_cpu_record record = {};
    unsigned long long stop_ns;
    unsigned long long duration;
    unsigned long long total;
    unsigned int key = thread->slot;

    if (!skel)
        return;

    if (bpf_map_lookup_elem(bpf_map__fd(skel->maps.thread_records), &key, &record) != 0)
        return;

    if (record.tid != (unsigned int)thread->tid ||
        (thread->task_start_time_ns != 0 &&
         record.task_start_time_ns != thread->task_start_time_ns) ||
        !record.oncpu_active ||
        record.on_start_ns == 0)
        return;

    stop_ns = monotonic_now_ns();
    if (stop_ns <= record.on_start_ns)
        return;

    duration = stop_ns - record.on_start_ns;
    total = record.oncpu_ns + duration;
    thread->cpu_total = total;
    fprintf(cpu_log_file,
            "type=CPU tid=%d cpu=%u start=%llu end=%llu dur=%llu cpu_total=%llu complete=0\n",
            thread->tid, record.last_cpu, record.on_start_ns, stop_ns,
            duration, total);
    fflush(cpu_log_file);
    count_local_loss(thread, LOSS_ONCPU_TAIL_INCOMPLETE, 1);
}

/* 统计监控停止前仍未关闭的活跃 offCPU 状态。 */
static void account_open_offcpu_tail(struct thread_cpu_monitor_bpf *skel,
                                     struct thread_state *thread)
{
    struct offcpu_state state = {};
    unsigned long long stop_ns;
    unsigned int key = thread->slot;

    if (!skel)
        return;

    if (bpf_map_lookup_elem(bpf_map__fd(skel->maps.offcpu_states), &key, &state) != 0)
        return;

    if (state.switch_out_ns == 0 ||
        state.tid != (unsigned int)thread->tid ||
        (thread->task_start_time_ns != 0 &&
         state.task_start_time_ns != thread->task_start_time_ns))
        return;

    stop_ns = monotonic_now_ns();
    if (stop_ns > state.switch_out_ns)
        thread->incomplete_offcpu += stop_ns - state.switch_out_ns;
    count_local_loss(thread, LOSS_OFFCPU_TAIL_INCOMPLETE, 1);
}

/* 程序入口：加载 BPF、附加 tracepoint/perf event、轮询事件并打印汇总。 */
int main(int argc, char **argv)
{
    struct thread_cpu_monitor_bpf *skel = NULL;
    struct ring_buffer *rb = NULL;
    struct perf_attachment *attachments = NULL;
    struct bpf_link *sched_switch_link = NULL;
    struct bpf_link *sched_wakeup_link = NULL;
    struct rlimit rlim = {
        .rlim_cur = RLIM_INFINITY,
        .rlim_max = RLIM_INFINITY,
    };
    int err = 0;
    int poll_ret;
    size_t i;

    if (argc < 2) {
        fprintf(stderr, "Usage: %s TID [TID ...]\n", argv[0]);
        return 1;
    }

    thread_state_count = (size_t)(argc - 1);
    if (thread_state_count > MAX_TARGET_TIDS) {
        fprintf(stderr, "too many TIDs, max %d\n", MAX_TARGET_TIDS);
        return 1;
    }

    if (check_event_budget(thread_state_count, DEFAULT_SAMPLE_HZ) != 0)
        return 1;

    thread_states = calloc(thread_state_count, sizeof(*thread_states));
    if (!thread_states)
        return 1;

    for (i = 0; i < thread_state_count; i++) {
        char *end = NULL;
        long tid;
        size_t j;

        errno = 0;
        tid = strtol(argv[i + 1], &end, 10);
        if (errno || !end || *end != '\0' || tid <= 0 || tid > INT_MAX) {
            fprintf(stderr, "invalid TID: %s\n", argv[i + 1]);
            err = 1;
            goto cleanup;
        }
        thread_states[i].tid = (int)tid;
        thread_states[i].tgid = read_tgid(thread_states[i].tid);
        if (thread_states[i].tgid <= 0) {
            fprintf(stderr, "failed to read target tid %d: %s\n",
                    thread_states[i].tid, strerror(errno));
            err = 1;
            goto cleanup;
        }
        for (j = 0; j < i; j++) {
            if (thread_states[j].tid == thread_states[i].tid) {
                fprintf(stderr, "duplicate TID: %d\n", thread_states[i].tid);
                err = 1;
                goto cleanup;
            }
        }
        thread_states[i].slot = (unsigned int)i;
    }

    signal(SIGINT, request_stop);
    signal(SIGTERM, request_stop);
    load_kernel_symbols();
    if (elf_version(EV_CURRENT) != EV_NONE)
        load_user_symbols_for_targets();

    if (setrlimit(RLIMIT_MEMLOCK, &rlim) != 0)
        fprintf(stderr, "warning: failed to increase memlock rlimit: %s\n", strerror(errno));

    cpu_log_file = fopen(CPU_LOG_FILE_NAME, "w");
    call_log_file = fopen(CALL_LOG_FILE_NAME, "w");
    wait_log_file = fopen(WAIT_LOG_FILE_NAME, "w");
    summary_log_file = fopen(SUMMARY_LOG_FILE_NAME, "w");
    if (!cpu_log_file || !call_log_file || !wait_log_file || !summary_log_file) {
        fprintf(stderr, "failed to open log files: %s\n", strerror(errno));
        err = 1;
        goto cleanup;
    }

    skel = thread_cpu_monitor_bpf__open_and_load();
    if (!skel) {
        fprintf(stderr, "failed to open/load BPF skeleton\n");
        err = 1;
        goto cleanup;
    }

    if (configure_targets(skel) != 0) {
        err = 1;
        goto cleanup;
    }

    rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_bpf_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "failed to create ring buffer\n");
        err = 1;
        goto cleanup;
    }

    sched_switch_link = bpf_program__attach(skel->progs.handle_sched_switch);
    if (libbpf_get_error(sched_switch_link)) {
        sched_switch_link = NULL;
        fprintf(stderr, "failed to attach sched_switch\n");
        err = 1;
        goto cleanup;
    }

    sched_wakeup_link = bpf_program__attach(skel->progs.handle_sched_wakeup);
    if (libbpf_get_error(sched_wakeup_link)) {
        sched_wakeup_link = NULL;
        fprintf(stderr, "failed to attach sched_wakeup\n");
        err = 1;
        goto cleanup;
    }

    if (attach_samplers(skel, &attachments) != 0) {
        err = 1;
        goto cleanup;
    }

    printf("writing thread_cpu_monitor_{cpu,call,wait,summary}.log\n");
    fflush(stdout);
    while (!stop) {
        poll_ret = ring_buffer__poll(rb, 100);
        if (poll_ret == -EINTR) {
            err = 0;
            break;
        }
        if (poll_ret < 0) {
            err = poll_ret;
            fprintf(stderr, "ring buffer poll failed: %d\n", poll_ret);
            break;
        }
    }

cleanup:
    destroy_samplers(attachments);
    if (sched_wakeup_link)
        bpf_link__destroy(sched_wakeup_link);
    if (sched_switch_link)
        bpf_link__destroy(sched_switch_link);
    if (rb) {
        int drain;

        do {
            drain = ring_buffer__poll(rb, 0);
        } while (drain > 0);
    }
    if (rb)
        ring_buffer__free(rb);

    if (cpu_log_file) {
        unsigned long long stop_ns = monotonic_now_ns();

        for (i = 0; i < thread_state_count; i++) {
            if (thread_states[i].observed.depth > 0)
                count_local_loss(&thread_states[i], LOSS_ONCPU_TAIL_INCOMPLETE, 1);
            close_observed_stack(&thread_states[i], 0, stop_ns);
            account_open_oncpu_tail(skel, &thread_states[i]);
            account_open_offcpu_tail(skel, &thread_states[i]);
        }
        for (i = 0; i < thread_state_count; i++) {
            if (skel)
                print_summary(skel, &thread_states[i]);
        }
    }
    if (cpu_log_file)
        fclose(cpu_log_file);
    if (call_log_file)
        fclose(call_log_file);
    if (wait_log_file)
        fclose(wait_log_file);
    if (summary_log_file)
        fclose(summary_log_file);

    free(kernel_symbols);
    free(user_symbols);
    thread_cpu_monitor_bpf__destroy(skel);
    free(thread_states);
    return err < 0 ? -err : err;
}
