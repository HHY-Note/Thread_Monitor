#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <gelf.h>
#include <limits.h>
#include <linux/perf_event.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "thread_cpu_monitor.h"
#include "thread_cpu_monitor.skel.h"

#define CPU_LOG_FILE_NAME "thread_cpu_monitor_cpu.log"
#define CALL_LOG_FILE_NAME "thread_cpu_monitor_call.log"
#define WAIT_LOG_FILE_NAME "thread_cpu_monitor_wait.log"
#define MAX_SYMBOL_LEN 96
#define MAX_STACK_TEXT_LEN 4096
#define MAX_KERNEL_SYMBOLS 65536
#define WAIT_LOCK 0
#define WAIT_IO 1
#define WAIT_SCHED 2
#define WAIT_UNKNOWN 3
#define WAIT_CLASS_COUNT 4

static FILE *cpu_log_file;
static FILE *call_log_file;
static FILE *wait_log_file;

struct kernel_symbol {
    unsigned long long addr;                  // 内核符号起始地址
    char name[MAX_SYMBOL_LEN];                // 来自 /proc/kallsyms 的符号名
};

struct user_symbol {
    unsigned long long addr;                  // 用户态符号运行时地址
    unsigned long long module_start;          // 所属可执行映射起始地址
    unsigned long long module_end;            // 所属可执行映射结束地址
    char name[MAX_SYMBOL_LEN];                // ELF 符号名
};

struct call_stack_state {
    int valid;                                // 是否已经保存上一份栈
    int depth;                                // 上一份栈的有效帧数
    unsigned long long enter_cpu_ns[MAX_STACK_DEPTH]; // 每一层函数进入时的线程累计 CPU 时间
    char frames[MAX_STACK_DEPTH][MAX_SYMBOL_LEN];     // 上一份栈，方向为 caller 到 callee
};

static int *target_tid_list;
static size_t target_tid_count;
static struct call_stack_state (*call_states)[2];
static struct kernel_symbol *kernel_symbols;
static size_t kernel_symbol_count;
static struct user_symbol *user_symbols;
static size_t user_symbol_count;
static size_t user_symbol_cap;

static void format_stack_text(const struct stack_snapshot *snapshot, int kernel, char *buf, size_t buf_len);
static int should_skip_kernel_frame(const char *symbol);

// qsort 需要
static int compare_symbol_addr(const void *a, const void *b)
{
    unsigned long long left;
    unsigned long long right;
    memcpy(&left, a, sizeof(left));
    memcpy(&right, b, sizeof(right));
    return (left > right) - (left < right);
}

// 加载 /proc/kallsyms 中的内核符号，并按地址排序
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
        snprintf(kernel_symbols[kernel_symbol_count].name, sizeof(kernel_symbols[kernel_symbol_count].name), "%s", name);
        kernel_symbol_count++;
    }
    fclose(file);
    qsort(kernel_symbols, kernel_symbol_count, sizeof(*kernel_symbols), compare_symbol_addr);
}

// 保存一个用户态 ELF 函数符号的运行时地址和所属映射范围
// 符号数组按需扩容，后续会统一排序并通过地址二分查找
static int add_user_symbol(unsigned long long addr, unsigned long long start, unsigned long long end, const char *name)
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
    snprintf(user_symbols[user_symbol_count].name, sizeof(user_symbols[user_symbol_count].name), "%s", name);
    user_symbol_count++;
    return 0;
}

// 从一个 ELF 符号表节中提取函数符号
// 只保留 STT_FUNC 且地址落在当前可执行映射范围内的符号，减少后续解析时的无效匹配
static void load_symbols_from_section(Elf *elf, GElf_Ehdr *ehdr, Elf_Scn *section, GElf_Shdr *shdr,
                                      unsigned long long load_bias, unsigned long long start, unsigned long long end)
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

// 打开一个可执行映射对应的 ELF 文件，并扫描静态符号表和动态符号表
// 对 PIE/共享库使用 load_bias 把 ELF 内部地址换算成进程运行时地址
static void load_elf_symbols(const char *path, unsigned long long start, unsigned long long end, unsigned long long offset)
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

// 读取目标线程 /proc/<tid>/maps，并为每个可执行文件映射加载用户态函数符号
// 只处理带执行权限且路径是普通文件的映射，跳过匿名映射和非代码映射
static void load_user_symbols_for_tid(int tid)
{
    char maps_path[64];
    char line[PATH_MAX + 128];
    FILE *file;

    snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", tid);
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
        if (sscanf(line, "%llx-%llx %7s %llx %31s %llu %1023[^\n]", &start, &end, perms, &offset, dev, &inode, path) < 7)
            continue;
        if (perms[2] != 'x' || path[0] != '/')
            continue;

        load_elf_symbols(path, start, end, offset);
    }
    fclose(file);
}

// 为所有目标线程所属进程加载用户态符号
// 这里直接按 TID 读取 maps，保持入口逻辑简单
static void load_user_symbols_for_targets(void)
{
    size_t i;
    for (i = 0; i < target_tid_count; i++)
        load_user_symbols_for_tid(target_tid_list[i]);
    qsort(user_symbols, user_symbol_count, sizeof(*user_symbols), compare_symbol_addr);
}

// 将用户态指令地址解析成同一可执行映射内最近的函数符号
// 先二分找到不大于 IP 的候选地址，再向前确认 IP 没有越出该符号所属映射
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

// 将内核指令地址解析成不大于该地址的最近内核符号
// /proc/kallsyms 只提供符号起始地址，因此这里使用“最近小于等于 IP”的符号作为栈帧名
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

// 把 BPF 传来的原始栈快照解析成一组栈帧名称
// 用户栈查用户态 ELF 符号，内核栈查 kallsyms；解析失败时保留十六进制地址，方便排查
static int resolve_stack(const struct stack_snapshot *snapshot, char frames[][MAX_SYMBOL_LEN], int kernel)
{
    int depth;
    int i;

    depth = snapshot->depth;
    if (depth > MAX_STACK_DEPTH)
        depth = MAX_STACK_DEPTH;

    for (i = 0; i < depth; i++) {
        if (kernel) {
            if (!resolve_kernel_symbol(snapshot->ips[i], frames[i], MAX_SYMBOL_LEN))
                snprintf(frames[i], MAX_SYMBOL_LEN, snapshot->ips[i] ? "0x%llx" : "-", snapshot->ips[i]);
        } else {
            if (!resolve_user_symbol(snapshot->ips[i], frames[i], MAX_SYMBOL_LEN))
                snprintf(frames[i], MAX_SYMBOL_LEN, snapshot->ips[i] ? "0x%llx" : "-", snapshot->ips[i]);
        }
    }
    return depth;
}

// 构造某一类栈的 CALL 调用链
// 调用链按 caller 到 callee 的方向输出；内核栈还会过滤掉采集框架和调度框架自身的帧
static int build_call_frames(const struct stack_snapshot *snapshot, int kernel, char frames[][MAX_SYMBOL_LEN])
{
    char raw_frames[MAX_STACK_DEPTH][MAX_SYMBOL_LEN];
    int depth;
    int out_depth = 0;
    int i;

    depth = resolve_stack(snapshot, raw_frames, kernel);
    if (depth <= 0)
        return 0;

    for (i = depth - 1; i >= 0 && out_depth < MAX_STACK_DEPTH; i--) {
        if (kernel && should_skip_kernel_frame(raw_frames[i]))
            continue;
        snprintf(frames[out_depth++], MAX_SYMBOL_LEN, "%s", raw_frames[i]);
    }
    return out_depth;
}

// 用当前栈和上一份栈比较；只有旧栈中的函数退出时才输出 CALL 日志，并给出该层函数的累计 CPU 持续时间
static void update_call_state(struct call_stack_state *state, const struct oncpu_sample_event *event,
                              const char *source, char frames[][MAX_SYMBOL_LEN], int depth)
{
    unsigned long long cpu_now = event->sample_thread_cpu_ns;
    int common = 0;
    int printed = 0;
    int i;

    if (!state->valid) {
        if (depth <= 0)
            return;
        state->valid = 1;
        state->depth = depth;
        for (i = 0; i < depth; i++) {
            state->enter_cpu_ns[i] = cpu_now;
            snprintf(state->frames[i], MAX_SYMBOL_LEN, "%s", frames[i]);
        }
        return;
    }

    while (common < state->depth && common < depth && strcmp(state->frames[common], frames[common]) == 0)
        common++;

    for (i = state->depth - 1; i >= common; i--) {
        unsigned long long duration = cpu_now > state->enter_cpu_ns[i] ? cpu_now - state->enter_cpu_ns[i] : 0;
        int j;

        fprintf(call_log_file, "type=CALL source=%s tid=%d ts=%llu depth=%d func=%s cpu_dur=%llu stack=",
                source, event->header.tid, event->header.timestamp_ns, i + 1, state->frames[i], duration);
        for (j = 0; j <= i; j++)
            fprintf(call_log_file, "%s%s", j ? ";" : "", state->frames[j]);
        fputc('\n', call_log_file);
        printed = 1;
    }

    if (depth <= 0) {
        state->valid = 0;
        state->depth = 0;
        if (printed)
            fflush(call_log_file);
        return;
    }

    for (i = 0; i < depth; i++) {
        if (i >= common)
            state->enter_cpu_ns[i] = cpu_now;
        snprintf(state->frames[i], MAX_SYMBOL_LEN, "%s", frames[i]);
    }
    state->depth = depth;
    if (printed)
        fflush(call_log_file);
}

// 处理一条 onCPU 调用栈采样事件
// 用户栈和内核栈分别维护状态，只有某一层函数从栈上消失时才打印该函数的持续 CPU 时间。
static void handle_sample_event(const struct oncpu_sample_event *event)
{
    char user_frames[MAX_STACK_DEPTH][MAX_SYMBOL_LEN];
    char kernel_frames[MAX_STACK_DEPTH][MAX_SYMBOL_LEN];
    struct call_stack_state *states = NULL;
    int user_depth;
    int kernel_depth;
    size_t i;

    for (i = 0; i < target_tid_count; i++) {
        if (target_tid_list[i] == (int)event->header.tid) {
            states = call_states[i];
            break;
        }
    }
    if (!states)
        return;

    user_depth = build_call_frames(&event->user_stack, 0, user_frames);
    kernel_depth = build_call_frames(&event->kernel_stack, 1, kernel_frames);
    update_call_state(&states[0], event, "USER", user_frames, user_depth);
    update_call_state(&states[1], event, "KERNEL", kernel_frames, kernel_depth);
}

// 判断一个内核符号是否属于采集框架或调度框架自身
// 这些帧不是目标线程真实业务栈的一部分，输出和分类前需要过滤掉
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

// 将栈快照格式化成日志中的分号分隔文本
// 该文本既用于直接记录 user_stack/kernel_stack，也用于 WAIT 原因分类的符号匹配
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
        written = snprintf(buf + used, buf_len - (size_t)used, "%s%s", used > 0 ? ";" : "", frames[i]);
        if (written < 0)
            return;
        used += written;
        if (used >= (int)buf_len)
            return;
    }
}

// 判断分号分隔的栈文本中是否有某一帧包含指定片段
// 匹配范围限制在单个栈帧内，避免跨分号把两帧内容误拼成命中结果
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

// 在用户栈和内核栈中查找任意一组 WAIT 分类关键字，任意 token 命中即可认为该栈属于对应等待类型
static int stacks_have_any_token(const char *user_text, const char *kernel_text, const char * const *tokens)
{
    for (int i = 0; tokens[i]; i++) {
        if (stack_has_token(user_text, tokens[i]) || stack_has_token(kernel_text, tokens[i]))
            return 1;
    }
    return 0;
}

// 根据阻塞点栈把 WAIT 事件分类为 LOCK、IO、SCHED 或 UNKNOWN
// 分类只依赖实时事件携带的栈符号，不做额外汇总统计，保持运行逻辑简单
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

// 处理一条已完成的 onCPU 区间事件，并写入 CPU 日志
static void handle_cpu_event(const struct oncpu_slice_event *event)
{
    unsigned long long end_ns = event->header.timestamp_ns;
    unsigned long long duration_ns;
    if (end_ns <= event->start_ns)
        return;

    duration_ns = end_ns - event->start_ns;

    fprintf(cpu_log_file, "type=CPU tid=%d cpu=%u start=%llu end=%llu dur=%llu cpu_total=%llu\n",
            event->header.tid, event->cpu, event->start_ns, end_ns, duration_ns, event->cpu_total_ns);
    fflush(cpu_log_file);
}

// 处理一条已完成的 offCPU 区间事件，并写入 WAIT 日志
// 根据切出、唤醒、切入三个时间点计算 blocked 和 runqueue wait，再用阻塞点栈判断等待原因
static void handle_wait_event(const struct offcpu_complete_event *event)
{
    static const char *wait_names[WAIT_CLASS_COUNT] = {"LOCK", "IO", "SCHED", "UNKNOWN"};
    char user_stack_text[MAX_STACK_TEXT_LEN];
    char kernel_stack_text[MAX_STACK_TEXT_LEN];
    unsigned long long switch_in_ns = event->header.timestamp_ns;
    unsigned long long offcpu_ns;
    unsigned long long blocked_ns;
    unsigned long long runqueue_wait_ns;
    unsigned int wait_type;

    if (switch_in_ns <= event->switch_out_ns)
        return;

    offcpu_ns = switch_in_ns - event->switch_out_ns;
    if (event->flags & THREAD_F_RUNNABLE_WAIT) {
        blocked_ns = 0;
        runqueue_wait_ns = offcpu_ns;
    } else if ((event->flags & THREAD_F_WAKEUP_SEEN) && event->wakeup_ns > event->switch_out_ns && switch_in_ns >= event->wakeup_ns) {
        blocked_ns = event->wakeup_ns - event->switch_out_ns;
        runqueue_wait_ns = switch_in_ns - event->wakeup_ns;
    } else {
        blocked_ns = offcpu_ns;
        runqueue_wait_ns = 0;
    }
    format_stack_text(&event->user_stack, 0, user_stack_text, sizeof(user_stack_text));
    format_stack_text(&event->kernel_stack, 1, kernel_stack_text, sizeof(kernel_stack_text));
    wait_type = (event->flags & THREAD_F_RUNNABLE_WAIT) ? WAIT_SCHED : classify_wait(user_stack_text, kernel_stack_text);
    fprintf(wait_log_file, "type=WAIT tid=%d out=%llu in=%llu offcpu=%llu blocked=%llu runq=%llu wait=%s user_stack=%s kernel_stack=%s\n",
            event->header.tid, event->switch_out_ns, switch_in_ns, offcpu_ns, blocked_ns, runqueue_wait_ns, wait_names[wait_type],
            user_stack_text, kernel_stack_text);
    fflush(wait_log_file);
}

// ringbuf 回调入口：根据公共事件头分发 BPF 事件
// 每种事件在处理前都会先检查 data_sz，避免用户态读取到不完整的数据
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

// 为每个目标线程创建并启用 per-thread task-clock perf event
static int attach_samplers(struct thread_cpu_monitor_bpf *skel)
{
    size_t i;
    for (i = 0; i < target_tid_count; i++) {
        struct perf_event_attr attr = {};
        struct bpf_link *link;
        int fd;

        attr.size = sizeof(attr);
        attr.type = PERF_TYPE_SOFTWARE;
        attr.config = PERF_COUNT_SW_TASK_CLOCK;
        attr.sample_period = NSEC_PER_SEC / DEFAULT_SAMPLE_HZ;
        attr.disabled = 1;
        attr.exclude_hv = 1;
        fd = syscall(__NR_perf_event_open, &attr, target_tid_list[i],
                     -1, -1, PERF_FLAG_FD_CLOEXEC);
        if (fd < 0) {
            fprintf(stderr, "failed to open per-thread task-clock sampler for tid %d: %s\n", target_tid_list[i], strerror(errno));
            return -1;
        }

        link = bpf_program__attach_perf_event(skel->progs.sample_oncpu_stack, fd);
        if (libbpf_get_error(link)) {
            fprintf(stderr, "failed to attach onCPU sampler for tid %d\n", target_tid_list[i]);
            return -1;
        }

        if (ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) < 0) {
            fprintf(stderr, "failed to enable sampler for tid %d: %s\n", target_tid_list[i], strerror(errno));
            return -1;
        }
    }

    return 0;
}

// 将所有目标线程写入 BPF map，并初始化每个线程的运行状态记录
static int configure_targets(struct thread_cpu_monitor_bpf *skel)
{
    size_t i;
    for (i = 0; i < target_tid_count; i++) {
        struct thread_record record = {};
        unsigned int key = (unsigned int)target_tid_list[i];
        unsigned char target = 1;

        if (bpf_map_update_elem(bpf_map__fd(skel->maps.target_tids), &key, &target, BPF_ANY) != 0) {
            fprintf(stderr, "failed to add target tid %d: %s\n", target_tid_list[i], strerror(errno));
            return -1;
        }
        if (bpf_map_update_elem(bpf_map__fd(skel->maps.thread_records), &key, &record, BPF_ANY) != 0) {
            fprintf(stderr, "failed to init target state for tid %d: %s\n", target_tid_list[i], strerror(errno));
            return -1;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    struct thread_cpu_monitor_bpf *skel;
    struct ring_buffer *rb;
    size_t i;

    if (argc < 2) {
        fprintf(stderr, "Usage: %s TID [TID ...]\n", argv[0]);
        return 1;
    }

    target_tid_count = (size_t)(argc - 1);
    if (target_tid_count > MAX_TARGET_TIDS) {
        fprintf(stderr, "too many TIDs, max %d\n", MAX_TARGET_TIDS);
        return 1;
    }

    target_tid_list = calloc(target_tid_count, sizeof(*target_tid_list));
    if (!target_tid_list)
        return 1;
    call_states = calloc(target_tid_count, sizeof(*call_states));
    if (!call_states)
        return 1;

    for (i = 0; i < target_tid_count; i++) {
        char path[64];
        char *end = NULL;
        long tid;

        errno = 0;
        tid = strtol(argv[i + 1], &end, 10);
        if (errno || !end || *end != '\0' || tid <= 0 || tid > INT_MAX) {
            fprintf(stderr, "invalid TID: %s\n", argv[i + 1]);
            return 1;
        }
        target_tid_list[i] = (int)tid;

        snprintf(path, sizeof(path), "/proc/%d", target_tid_list[i]);
        if (access(path, F_OK) != 0) {
            fprintf(stderr, "failed to read target tid %d: %s\n", target_tid_list[i], strerror(errno));
            return 1;
        }
    }

    load_kernel_symbols();
    elf_version(EV_CURRENT);
    load_user_symbols_for_targets();

    cpu_log_file = fopen(CPU_LOG_FILE_NAME, "w");
    call_log_file = fopen(CALL_LOG_FILE_NAME, "w");
    wait_log_file = fopen(WAIT_LOG_FILE_NAME, "w");
    if (!cpu_log_file || !call_log_file || !wait_log_file) {
        fprintf(stderr, "failed to open log files: %s\n", strerror(errno));
        return 1;
    }

    skel = thread_cpu_monitor_bpf__open_and_load();
    if (!skel) {
        fprintf(stderr, "failed to open/load BPF skeleton\n");
        return 1;
    }

    if (configure_targets(skel) != 0)
        return 1;

    rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_bpf_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "failed to create ring buffer\n");
        return 1;
    }

    if (libbpf_get_error(bpf_program__attach(skel->progs.handle_sched_switch))) {
        fprintf(stderr, "failed to attach sched_switch\n");
        return 1;
    }

    if (libbpf_get_error(bpf_program__attach(skel->progs.handle_sched_wakeup))) {
        fprintf(stderr, "failed to attach sched_wakeup\n");
        return 1;
    }

    if (attach_samplers(skel) != 0)
        return 1;

    for (;;) {
        int poll_ret = ring_buffer__poll(rb, 100);
        if (poll_ret < 0) {
            fprintf(stderr, "ring buffer poll failed: %d\n", poll_ret);
            return -poll_ret;
        }
    }
}
