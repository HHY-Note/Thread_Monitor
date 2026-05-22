# Thread CPU Monitor 设计文档

## 1. 设计目标

Thread CPU Monitor 的目标是持续监测指定 Linux 线程，并输出四类日志：

- `CPU`：线程什么时候运行在 CPU 上、运行在哪个 CPU、运行了多久。
- `CALL`：线程 onCPU 时采样到的调用栈，以及每个调用帧被持续观测到的 CPU 时间。
- `WAIT`：线程什么时候离开 CPU、什么时候再次运行、offCPU 时间如何拆成 blocked 和 runqueue、阻塞点栈是什么、等待类型是什么。
- `SUMMARY`：监测结束时，每个线程的 CPU、WAIT 和采集完整性汇总。

当前实现的重点不是做一个通用 profiler，而是把“线程 CPU 时间、onCPU 栈、offCPU 等待”这一组能力用尽量直接的数据结构和流程实现出来，便于后续合并到更大的项目中。

## 2. 整体链路

整个程序分成两层：

- BPF 层：运行在内核侧，负责在调度事件和 perf event 发生时采集原始数据。
- 用户态层：运行在 `src/thread_cpu_monitor.c`，负责解析符号、维护状态、生成日志和汇总。

整体数据流是：

```text
命令行 TID
  -> 用户态读取 TID/TGID/启动时间窗口
  -> 写入 BPF target_tids map
  -> BPF 在 sched_switch / sched_wakeup / perf_event 中匹配目标线程
  -> BPF 采集 CPU 时间、offCPU 时间、用户栈、内核栈
  -> BPF 通过 ringbuf 发送事件
  -> 用户态 ring_buffer__poll 读取事件
  -> 用户态解析符号、分类 WAIT、维护 CALL 栈生命周期
  -> 写入 cpu/call/wait/summary 四个日志
```

## 3. 目标线程配置

### 要解决的问题

用户启动程序时传入的是一个或多个 TID。BPF 采集时会在系统所有调度事件和 perf event 中运行，因此必须快速判断当前 task 是否是目标线程。同时还要避免 TID 被复用后误采集新线程。

### 用户态怎样准备目标

`main()` 对每个命令行参数做这些处理：

1. 用 `strtol()` 解析 TID。
2. 调用 `read_tgid()` 读取 `/proc/<tid>/status` 中的 `Tgid`。
3. 检查 TID 是否重复。
4. 为该 TID 分配一个连续的 `slot`。
5. 调用 `read_start_time_window()` 读取 `/proc/<tid>/stat` 的第 22 个字段 start tick，并换算成纳秒窗口。

用户态保存的结构是：

```c
struct thread_state {
    int tid;
    int tgid;
    unsigned int slot;
    unsigned long long task_start_time_ns;
    unsigned long long cpu_total;
    unsigned long long offcpu_total;
    unsigned long long runq_total;
    unsigned long long wait[WAIT_CLASS_COUNT];
    unsigned long long incomplete_offcpu;
    unsigned long long local_loss[LOSS_COUNTER_COUNT];
    struct observed_stack observed;
};
```

其中：

- `tid` 用来和 BPF 事件关联。
- `tgid` 用来读取目标进程的 maps 和 ELF 符号。
- `slot` 是 BPF array map 的下标。
- `task_start_time_ns` 是 BPF 事件返回后用户态学习到的精确任务身份。
- 后面的字段用于统计和汇总。

### 写入 BPF 的数据结构

用户态在 `configure_targets()` 中写入 `target_tids` map：

```c
struct target_value {
    unsigned int slot;
    unsigned long long start_time_min_ns;
    unsigned long long start_time_max_ns;
    unsigned long long exact_start_time_ns;
};
```

map 设计：

```text
target_tids:
  key   = tid
  value = target_value
```

BPF 侧使用 TID 做 hash 查找，查到后再用启动时间确认身份。`exact_start_time_ns` 初始为 0，BPF 第一次确认目标线程后会写入 `task->start_time`，后续必须精确匹配。

### BPF 怎样匹配目标线程

BPF 中的 `match_target_task()` 做匹配：

1. 从 `task_struct` 读取 `pid`，这个 pid 对线程来说就是 TID。
2. 用 TID 查 `target_tids`。
3. 读取 `task->start_time`。
4. 如果 `exact_start_time_ns` 已经存在，则要求完全相等。
5. 如果还没有精确值，则要求 start time 落在用户态传入的 tick 窗口内，然后把精确值写回 map。
6. 检查 slot 合法。
7. 填充 BPF 内部临时结构：

```c
struct target_info {
    unsigned int tid;
    unsigned int slot;
    unsigned long long task_start_time_ns;
};
```

这个 `target_info` 不跨事件保存，只是当前 BPF 程序执行过程中的临时身份信息。

## 4. CPU 时间片采集

### 采集在哪里发生

CPU 时间片采集发生在 BPF 的 `tp_btf/sched_switch`：

```c
SEC("tp_btf/sched_switch")
int BPF_PROG(handle_sched_switch, bool preempt,
             struct task_struct *prev,
             struct task_struct *next,
             unsigned int prev_state)
```

`sched_switch` 每次 CPU 从一个线程切换到另一个线程时触发：

- `prev` 是被切出 CPU 的线程。
- `next` 是被切入 CPU 的线程。

### BPF 存在哪里

BPF 为每个目标线程维护一个 onCPU 状态：

```c
struct thread_cpu_record {
    unsigned int tid;
    unsigned int last_cpu;
    unsigned int oncpu_active;
    unsigned long long task_start_time_ns;
    unsigned long long on_start_ns;
    unsigned long long oncpu_ns;
    unsigned long long sample_seq;
};
```

它保存在：

```text
thread_records:
  type  = BPF_MAP_TYPE_ARRAY
  key   = slot
  value = thread_cpu_record
```

字段含义：

- `on_start_ns`：当前这次上 CPU 的开始时间。
- `oncpu_active`：当前是否正在 CPU 上运行。
- `oncpu_ns`：已经完成的 CPU 时间累计值。
- `last_cpu`：最近运行的 CPU 编号。
- `sample_seq`：onCPU 栈采样序号，后面 CALL 会用。

### 切入 CPU 时怎样处理

当 `next` 是目标线程时，BPF 做：

1. 调用 `lookup_thread_record()` 取得该线程的 `thread_cpu_record`。
2. 先调用 `close_offcpu_interval()` 关闭它之前的 offCPU 等待区间。
3. 设置：

```c
record->on_start_ns = now;
record->oncpu_active = 1;
record->last_cpu = cpu;
```

这里的 `now` 来自 `bpf_ktime_get_ns()`，`cpu` 来自 `bpf_get_smp_processor_id()`。

### 切出 CPU 时怎样处理

当 `prev` 是目标线程时，BPF 调用 `close_oncpu_slice()`：

1. 检查 `record->oncpu_active` 和 `record->on_start_ns`。
2. 计算：

```text
duration = now - record->on_start_ns
```

3. 累加：

```c
record->oncpu_ns += duration;
record->oncpu_active = 0;
record->last_cpu = cpu;
```

4. 申请 ringbuf 事件：

```c
struct oncpu_slice_event {
    struct monitor_event_header header;
    unsigned int cpu;
    unsigned int reserved;
    unsigned long long start_ns;
    unsigned long long end_ns;
    unsigned long long duration_ns;
    unsigned long long thread_cpu_after_ns;
};
```

5. 填入：

- `start_ns = record->on_start_ns`
- `end_ns = now`
- `duration_ns = duration`
- `thread_cpu_after_ns = record->oncpu_ns`
- `cpu = 当前 CPU`

6. 用 `bpf_ringbuf_submit()` 发送给用户态。

如果 ringbuf 没有空间，则计入：

```text
LOSS_ONCPU_RINGBUF
```

### 用户态什么时候处理

用户态主循环一直调用：

```c
ring_buffer__poll(rb, 100)
```

当 ringbuf 中有 `EVENT_ONCPU_SLICE` 时，`handle_bpf_event()` 分发到 `handle_cpu_event()`。

### 用户态怎样处理

`handle_cpu_event()` 做：

1. 根据 `event->header.tid` 找到 `thread_state`。
2. 保存 `task_start_time_ns`。
3. 更新：

```c
thread->cpu_total = event->thread_cpu_after_ns;
```

4. 写入 `thread_cpu_monitor_cpu.log`：

```text
type=CPU tid=... cpu=... start=... end=... dur=... cpu_total=... complete=1
```

### 退出时未闭合 CPU 怎样处理

如果监控停止时线程还在 CPU 上，BPF 不一定有机会收到下一次 `sched_switch` 来关闭时间片。用户态 cleanup 阶段调用 `account_open_oncpu_tail()`：

1. 从 BPF `thread_records` 读取当前记录。
2. 如果 `oncpu_active=1`，用用户态 `CLOCK_MONOTONIC` 取 stop 时间。
3. 计算 `stop_ns - record.on_start_ns`。
4. 补写一条：

```text
type=CPU ... complete=0
```

5. 计入 `LOSS_ONCPU_TAIL_INCOMPLETE`。

## 5. onCPU 栈采样和 CALL 日志

### 采集在哪里发生

onCPU 栈采样发生在 BPF 的 perf event 程序：

```c
SEC("perf_event")
int sample_oncpu_stack(struct bpf_perf_event_data *ctx)
```

用户态在 `attach_samplers()` 中为每个目标 TID 打开 perf event：

1. 优先打开 `PERF_COUNT_SW_TASK_CLOCK`，按线程 CPU 时间采样。
2. 如果失败，回退到 `PERF_COUNT_HW_CPU_CYCLES`。
3. 把 BPF 程序 `sample_oncpu_stack` 附加到 perf event。
4. `ioctl(PERF_EVENT_IOC_ENABLE)` 启用采样器。

默认采样频率由：

```c
#define DEFAULT_SAMPLE_HZ 500
```

控制。

### BPF 采集什么

perf event 触发时，BPF 做：

1. 读取当前 task。
2. 用 `match_target_task()` 判断是否目标线程。
3. 读取 `thread_cpu_record`。
4. 只有在线程当前 onCPU 时才采样：

```c
if (!record || !record->oncpu_active || record->on_start_ns == 0)
    return 0;
```

5. 计算采样点线程 CPU 时间：

```text
sample_thread_cpu_ns = record->oncpu_ns + (now - record->on_start_ns)
```

6. 取出并递增采样序号：

```c
sample_seq = record->sample_seq++;
```

7. 通过 `bpf_get_stack()` 采集两份栈：

- 用户栈：`BPF_F_USER_STACK`
- 内核栈：flags 为 0

采集结果放在：

```c
struct stack_snapshot {
    unsigned int depth;
    unsigned long long ips[MAX_STACK_DEPTH];
};
```

其中 `ips` 是原始指令地址，`depth` 是有效地址数量。

### BPF 怎样发送到用户态

BPF 申请并发送：

```c
struct oncpu_sample_event {
    struct monitor_event_header header;
    unsigned long long sample_seq;
    unsigned long long sample_thread_cpu_ns;
    struct stack_snapshot user_stack;
    struct stack_snapshot kernel_stack;
};
```

发送前填入：

- `header.type = EVENT_ONCPU_SAMPLE`
- `header.tid`
- `header.task_start_time_ns`
- `header.timestamp_ns`
- `sample_seq`
- `sample_thread_cpu_ns`
- `user_stack`
- `kernel_stack`

ringbuf reserve 失败时计入 `LOSS_ONCPU_RINGBUF`。栈采集返回负错误时分别计入：

- `LOSS_ONCPU_USER_STACK`
- `LOSS_ONCPU_KERNEL_STACK`

### 用户态什么时候处理

用户态 poll 到 `EVENT_ONCPU_SAMPLE` 后，由 `handle_bpf_event()` 调用：

```c
handle_sample_event(data);
```

### 用户态先怎样解析栈地址

BPF 给用户态的是地址，不是函数名。用户态启动时会预加载符号表：

内核符号：

```c
struct kernel_symbol {
    unsigned long long addr;
    char name[MAX_SYMBOL_LEN];
};
```

来源：`/proc/kallsyms`。

用户态符号：

```c
struct user_symbol {
    unsigned long long addr;
    unsigned long long module_start;
    unsigned long long module_end;
    char name[MAX_SYMBOL_LEN];
};
```

来源：

```text
/proc/<tgid>/maps
  -> 找到可执行映射
  -> 打开映射对应 ELF 文件
  -> 读取 SHT_SYMTAB / SHT_DYNSYM
  -> 保存 STT_FUNC 函数符号
```

处理样本时，用户态调用 `resolve_stack()`：

1. 遍历 `stack_snapshot.ips[0, depth)`。
2. 用户栈地址用 `resolve_user_symbol()` 查 `user_symbols`。
3. 内核栈地址用 `resolve_kernel_symbol()` 查 `kernel_symbols`。
4. 查不到时输出 `0x...`。
5. IP 为 0 时输出 `-`。

然后 `format_stack_text()` 把栈变成分号分隔字符串：

```text
func_a;func_b;func_c
```

内核栈会过滤 BPF tracepoint 和调度框架帧，例如 `bpf_prog_`、`__traceiter_`、`schedule`、`finish_task_switch`。

### 用户态怎样生成 CALL 调用关系

用户态不是简单地把每个样本原样打印，而是维护“当前活跃调用栈”：

```c
struct observed_frame {
    unsigned long long enter_cpu;
    unsigned long long last_cpu;
    unsigned int samples;
    char caller[MAX_SYMBOL_LEN];
    char callee[MAX_SYMBOL_LEN];
    char stack[MAX_STACK_TEXT_LEN];
    char user_stack[MAX_STACK_TEXT_LEN];
    char kernel_stack[MAX_STACK_TEXT_LEN];
};

struct observed_stack {
    unsigned long long last_sample_seq;
    int depth;
    struct observed_frame frames[MAX_STACK_DEPTH];
};
```

它保存在每个线程的：

```c
thread_state.observed
```

### `handle_sample_event()` 的完整处理过程

处理一个 onCPU 样本时：

1. 根据 TID 找到 `thread_state`。
2. 如果 `thread_state.task_start_time_ns` 为空，就从事件中学习。
3. 如果事件里的任务身份与当前保存的不一致，说明目标身份变化，先 flush 当前 CALL 栈。
4. 检查 `sample_seq` 是否连续：
   - 连续：继续处理。
   - 不连续：说明中间样本丢了，flush 当前 CALL 栈，并计入 `LOSS_SAMPLE_GAP`。
5. 把本次用户栈和内核栈格式化成字符串，保存为完整栈文本。
6. 调用 `build_sample_call_frames()` 得到本次用于 CALL 生命周期比较的栈帧。

`build_sample_call_frames()` 的规则：

1. 优先使用用户栈。
2. 用户栈有效时，把 BPF 栈顺序反转成从栈底到栈顶。
3. 如果用户栈为空，则使用内核栈。
4. 内核栈会过滤非业务帧。
5. 如果两者都无有效帧，本次样本不能生成 CALL。

然后用户态把“本次栈”和“上一次活跃栈”比较：

1. 从栈底开始比较公共前缀。
2. 公共前缀里的帧表示仍然活跃：
   - 更新 `last_cpu`。
   - `samples++`。
   - 更新最近的 `user_stack/kernel_stack` 文本。
3. 上一次栈中公共前缀之后的帧表示已经离开：
   - 输出 `reason=exit complete=1`。
4. 本次栈中新出现的帧创建新的 `observed_frame`：
   - `enter_cpu = sample_thread_cpu_ns`
   - `last_cpu = sample_thread_cpu_ns`
   - `samples = 1`
   - 填充 `caller/callee/stack/user_stack/kernel_stack`
5. 更新 `observed.depth` 和 `observed.last_sample_seq`。
6. 对当前活跃帧输出实时 `CALL reason=sample complete=0`。

### CALL 日志输出什么

`record_call()` 输出：

```text
type=CALL tid=... ts=... reason=... caller=... callee=... depth=...
cpu_at=... cpu_dur=... samples=... complete=...
stack=... user_stack=... kernel_stack=...
```

其中：

- `cpu_at` 是当前样本或退出点的线程累计 CPU 时间。
- `cpu_dur = cpu_at - enter_cpu`。
- `samples` 是这个栈帧连续被观测到的样本数量。
- `reason=sample` 表示实时样本输出。
- `reason=exit` 表示后续样本中这个帧消失。
- `reason=flush` 表示因为停止监控、断档、身份变化等原因强制关闭。

根帧 `<root>` 不输出。未完成且只有单样本零耗时的帧也不输出，避免日志里出现没有信息量的记录。

### 线程进入等待时怎样辅助关闭 CALL

当线程切出 CPU 后，BPF 会发送 WAIT 事件。用户态处理 WAIT 时，会调用：

```c
close_observed_stack_at_wait()
```

它使用 WAIT 的切出点用户栈来判断线程是否已经进入明确等待 API，例如：

- `pthread_mutex_lock`
- `futex`
- `clock_nanosleep`
- `poll`
- `read`

如果切出点栈命中这些等待 API，用户态会把当前 CALL 栈中已经不在切出点栈上的帧输出为 `reason=exit complete=1`。这样 CALL 日志不会把已经进入等待的旧 CPU 调用帧继续错误地保持为活跃状态。

## 6. offCPU 等待采集和 WAIT 日志

### 采集在哪里发生

WAIT 由两个 BPF tracepoint 配合实现：

- `sched_switch`：记录线程什么时候离开 CPU、什么时候再次运行。
- `sched_wakeup`：记录线程什么时候从 blocked 变成 runnable。

完整 WAIT 日志不能在切出 CPU 时立即输出，因为那时还不知道线程什么时候再次运行，也不知道完整 offCPU 时间。BPF 先把切出状态保存起来，等线程下次切入 CPU 时再发送完整事件。

### BPF 切出 CPU 时采集什么

当 `sched_switch` 中的 `prev` 是目标线程时，BPF 调用：

```c
start_offcpu_interval(ctx, &prev_info, record, now, runnable_wait)
```

保存到：

```c
struct offcpu_state {
    unsigned int tid;
    unsigned int stack_ready;
    unsigned long long task_start_time_ns;
    unsigned long long switch_out_ns;
    unsigned long long wakeup_ns;
    unsigned long long thread_cpu_at_switch_out_ns;
    unsigned char wakeup_seen;
    unsigned char runnable_wait;
    unsigned char reserved[6];
    struct stack_snapshot user_stack;
    struct stack_snapshot kernel_stack;
};
```

它位于：

```text
offcpu_states:
  type  = BPF_MAP_TYPE_ARRAY
  key   = slot
  value = offcpu_state
```

切出时保存：

- `tid`
- `task_start_time_ns`
- `switch_out_ns = now`
- `thread_cpu_at_switch_out_ns = record->oncpu_ns`
- `runnable_wait`
- `wakeup_seen`
- 切出点用户栈
- 切出点内核栈

### 为什么切出时要采集阻塞点栈

阻塞点就是线程离开 CPU 的那个时刻。如果等线程再次运行时再采栈，采到的是恢复运行后的栈，不再是阻塞发生时的栈。因此 offCPU 的用户栈和内核栈必须在 `prev` 切出 CPU 时采集。

### BPF 怎样采集 offCPU 栈

offCPU 栈采集不能把两个大 `stack_snapshot` 直接放在 BPF 栈上，因此使用 per-CPU scratch map：

```text
stack_scratch:
  type  = BPF_MAP_TYPE_PERCPU_ARRAY
  key   = SCRATCH_USER / SCRATCH_KERNEL
  value = stack_snapshot
```

流程：

1. 从 `offcpu_states[slot]` 取出状态。
2. 先写入切出时间和基本状态。
3. 清空 `state->user_stack` 和 `state->kernel_stack`。
4. 从 `stack_scratch` 取出用户栈缓存和内核栈缓存。
5. 调用 `capture_stack()`：
   - 用户栈 flags 是 `BPF_F_USER_STACK`。
   - 内核栈 flags 是 0。
6. 重新 lookup `offcpu_states[slot]`。
7. 确认 `switch_out_ns/tid/task_start_time_ns` 仍然匹配本次切出。
8. 把 scratch 里的栈拷贝到 `offcpu_state`。
9. 设置 `stack_ready=1`。

如果栈采集失败，BPF 会计入：

- `LOSS_OFFCPU_USER_STACK`
- `LOSS_OFFCPU_KERNEL_STACK`

### BPF 怎样记录 wakeup

当目标线程被唤醒时，`sched_wakeup` 触发：

1. `match_target_task()` 判断被唤醒线程是否目标。
2. 读取 `offcpu_states[slot]`。
3. 如果当前存在未闭合 offCPU 区间，并且 TID 和任务身份匹配，且还没有 wakeup，则写入：

```c
state->wakeup_ns = now;
state->wakeup_seen = 1;
```

这个事件不发送日志，只保存 blocked 结束时间。

### BPF 切入 CPU 时怎样形成 WAIT 事件

当目标线程作为 `next` 再次切入 CPU 时，BPF 调用：

```c
close_offcpu_interval(&next_info, now)
```

它从 `offcpu_states[slot]` 取出之前保存的切出状态，然后构造：

```c
struct offcpu_complete_event {
    struct monitor_event_header header;
    unsigned long long switch_out_ns;
    unsigned long long switch_in_ns;
    unsigned long long offcpu_ns;
    unsigned long long blocked_ns;
    unsigned long long runqueue_wait_ns;
    unsigned long long thread_cpu_at_switch_out_ns;
    unsigned char wakeup_seen;
    unsigned char runnable_wait;
    unsigned char reserved[6];
    struct stack_snapshot user_stack;
    struct stack_snapshot kernel_stack;
};
```

计算规则：

```text
offcpu = switch_in - switch_out
```

如果是 runnable wait：

```text
blocked = 0
runq = offcpu
```

如果观察到 wakeup：

```text
blocked = wakeup - switch_out
runq = switch_in - wakeup
```

如果没有 wakeup：

```text
blocked = offcpu
runq = 0
```

然后 BPF 把切出点用户栈和内核栈一起放进 `offcpu_complete_event`，通过 ringbuf 发给用户态。发送后把 `state->switch_out_ns` 置 0，表示这个 offCPU 状态已关闭。

### 用户态什么时候处理 WAIT

用户态 poll 到 `EVENT_OFFCPU_COMPLETE` 后，`handle_bpf_event()` 调用：

```c
handle_wait_event(data);
```

### 用户态怎样处理 WAIT

`handle_wait_event()` 做：

1. 根据 TID 找到 `thread_state`。
2. 保存事件中的 `task_start_time_ns`。
3. 用切出点用户栈调用 `close_observed_stack_at_wait()`，辅助关闭 CALL 栈。
4. 累加：

```c
thread->offcpu_total += event->offcpu_ns;
thread->runq_total += event->runqueue_wait_ns;
```

5. 如果 `event->wakeup_seen` 为 0，说明 blocked/runq 拆分不完整，累加：

```c
thread->incomplete_offcpu += event->offcpu_ns;
```

6. 把 `event->user_stack` 和 `event->kernel_stack` 转成符号文本。
7. 判断等待类型。
8. 把 `blocked_ns` 累加到对应 WAIT 类型。
9. 输出 `thread_cpu_monitor_wait.log`。

### WAIT 怎样分类

如果 `event->runnable_wait` 为真，直接分类为：

```text
SCHED
```

否则调用 `classify_wait(user_stack_text, kernel_stack_text)` 根据阻塞点栈中的符号 token 分类。

分类优先级：

1. `LOCK`
2. `IO`
3. `SCHED`
4. `UNKNOWN`

`LOCK` token：

```text
futex mutex rwsem rtmutex pthread_mutex pthread_rwlock lll_lock
```

`IO` token：

```text
io_schedule vfs_read vfs_write ksys_read ksys_write
pipe_read pipe_write tcp_recvmsg tcp_sendmsg
sock_recvmsg sock_sendmsg filemap_read submit_bio blk_mq_
```

`SCHED` token：

```text
nanosleep clock_nanosleep hrtimer_nanosleep common_nsleep
schedule_timeout schedule_hrtimeout do_nanosleep
poll select epoll sleep yield
```

单靠调度状态位不能区分锁等待、IO 等待、sleep、poll 等原因，所以当前实现使用阻塞点函数名分类。

### WAIT 日志输出什么

输出格式：

```text
type=WAIT tid=... out=... in=... offcpu=... blocked=... runq=... wait=... user_stack=... kernel_stack=...
```

其中：

- `out` 来自 `switch_out_ns`。
- `in` 来自 `switch_in_ns`。
- `offcpu` 来自 BPF 计算的总 offCPU 时间。
- `blocked` 是唤醒前等待。
- `runq` 是唤醒后等待 CPU。
- `wait` 是用户态分类结果。
- `user_stack/kernel_stack` 是切出 CPU 时采集的阻塞点栈。

## 7. 符号解析功能

### 为什么需要符号解析

BPF 采集到的栈是 IP 地址。如果直接打印地址，日志难以理解，也无法根据 `futex/read/nanosleep` 等函数名做 WAIT 分类。因此用户态在处理栈前会先加载内核和用户态符号表。

### 内核符号怎样加载和使用

加载位置：用户态启动阶段 `load_kernel_symbols()`。

加载流程：

1. 分配 `kernel_symbols` 数组。
2. 打开 `/proc/kallsyms`。
3. 逐行读取：

```text
addr type name
```

4. 跳过解析失败或地址为 0 的符号。
5. 保存到：

```c
struct kernel_symbol {
    unsigned long long addr;
    char name[MAX_SYMBOL_LEN];
};
```

6. 按 `addr` 排序。

使用位置：`resolve_kernel_symbol()`。

解析时用二分查找找到不大于当前 IP 的最近符号，输出符号名。找不到时返回失败，由调用方打印 `0x...`。

### 用户态符号怎样加载和使用

加载位置：用户态启动阶段 `load_user_symbols_for_targets()`。

加载流程：

1. 遍历所有目标线程。
2. 使用 `thread_state.tgid` 按进程去重。
3. 对每个目标进程读取 `/proc/<tgid>/maps`。
4. 只选择可执行映射，即权限字符串中包含执行位。
5. 只处理真实文件路径。
6. 打开映射对应 ELF 文件。
7. 读取 `SHT_SYMTAB` 和 `SHT_DYNSYM`。
8. 只保存 `STT_FUNC` 函数符号。
9. 根据 ELF 类型和映射 offset 计算运行时地址。
10. 地址必须落在当前映射范围内。
11. 保存到：

```c
struct user_symbol {
    unsigned long long addr;
    unsigned long long module_start;
    unsigned long long module_end;
    char name[MAX_SYMBOL_LEN];
};
```

12. 所有目标进程处理完后，按 `addr` 排序。

使用位置：`resolve_user_symbol()`。

解析时先二分找到不大于 IP 的最近符号，再向前检查同一映射范围。这样可以避免不同模块地址范围带来的误匹配。

## 8. SUMMARY 汇总

### SUMMARY 什么时候生成

`SUMMARY` 不在运行过程中实时输出，而是在程序退出 cleanup 阶段生成。退出原因可以是：

- 收到 `SIGINT`。
- 收到 `SIGTERM`。
- ringbuf poll 出错。
- 测试脚本用 `timeout` 停止程序。

信号处理函数只做一件事：

```c
stop = 1;
```

主循环退出后进入 cleanup。

### cleanup 先处理什么

cleanup 的关键顺序：

1. 销毁 perf sampler，避免继续产生新采样。
2. detach `sched_wakeup` 和 `sched_switch`。
3. drain ringbuf，把已经提交的事件处理完。
4. 释放 ringbuf。
5. 处理未闭合尾段。
6. 输出 summary。
7. 关闭日志和释放内存。

### 未闭合 CALL 怎样处理

如果 `thread_state.observed.depth > 0`，说明还有 CALL 帧没有正常退出。用户态：

1. 计入 `LOSS_ONCPU_TAIL_INCOMPLETE`。
2. 调用 `close_observed_stack(thread, 0, stop_ns)`。
3. 输出 `reason=flush complete=0` 的 CALL。

### 未闭合 CPU 怎样处理

`account_open_oncpu_tail()` 从 BPF `thread_records` 读取目标槽位：

1. 确认记录属于当前 TID。
2. 确认任务身份匹配。
3. 确认 `oncpu_active=1`。
4. 用用户态 `monotonic_now_ns()` 取 stop 时间。
5. 计算 stop 到 `on_start_ns` 的时间。
6. 输出一条 `complete=0` 的 CPU 日志。
7. 计入 `LOSS_ONCPU_TAIL_INCOMPLETE`。

### 未闭合 offCPU 怎样处理

`account_open_offcpu_tail()` 从 BPF `offcpu_states` 读取目标槽位：

1. 确认 `switch_out_ns != 0`。
2. 确认 TID 和任务身份匹配。
3. 用用户态 stop 时间估算未闭合 offCPU。
4. 累加到 `thread_state.incomplete_offcpu`。
5. 计入 `LOSS_OFFCPU_TAIL_INCOMPLETE`。

### SUMMARY 怎样汇总

`print_summary()` 做：

1. 从 BPF `loss_counters` 读取该线程的 BPF loss。
2. 与 `thread_state.local_loss` 相加。
3. 累加所有 loss 分项得到 `loss`。
4. 输出：

```text
type=SUMMARY tid=...
cpu_total=...
offcpu_total=...
runq_total=...
lock_wait=...
io_wait=...
sched_wait=...
unknown_wait=...
incomplete_offcpu=...
loss=...
loss_oncpu_ringbuf=...
...
```

其中：

- `cpu_total` 来自 CPU 事件和退出尾段。
- `offcpu_total` 来自 WAIT 事件。
- `runq_total` 来自 WAIT 事件的 runqueue 部分。
- `lock/io/sched/unknown_wait` 来自 WAIT 分类后的 blocked 时间。
- `incomplete_offcpu` 来自缺少 wakeup 的 WAIT 和退出时未闭合 offCPU。

## 9. 日志文件

程序在当前目录生成四个日志文件。

### CPU 日志

文件：

```text
thread_cpu_monitor_cpu.log
```

示例：

```text
type=CPU tid=123 cpu=4 start=100000 end=120000 dur=20000 cpu_total=900000 complete=1
```

`complete=1` 表示来自 BPF `sched_switch` 的完整时间片。`complete=0` 表示退出时由用户态补的尾段。

### CALL 日志

文件：

```text
thread_cpu_monitor_call.log
```

示例：

```text
type=CALL tid=123 ts=150000 reason=sample caller=main callee=foo depth=3 cpu_at=950000 cpu_dur=50000 samples=5 complete=0 stack=__libc_start_main;main;foo user_stack=foo;main;__libc_start_main kernel_stack=
```

### WAIT 日志

文件：

```text
thread_cpu_monitor_wait.log
```

示例：

```text
type=WAIT tid=123 out=120000 in=180000 offcpu=60000 blocked=40000 runq=20000 wait=LOCK user_stack=pthread_mutex_lock;foo;main kernel_stack=futex_wait;do_futex;sys_futex
```

### SUMMARY 日志

文件：

```text
thread_cpu_monitor_summary.log
```

示例：

```text
type=SUMMARY tid=123 cpu_total=900000 offcpu_total=300000 runq_total=80000 lock_wait=120000 io_wait=50000 sched_wait=90000 unknown_wait=40000 incomplete_offcpu=10000 loss=0 loss_oncpu_ringbuf=0 loss_offcpu_ringbuf=0 loss_oncpu_user_stack=0 loss_oncpu_kernel_stack=0 loss_offcpu_user_stack=0 loss_offcpu_kernel_stack=0 loss_sample_gap=0 loss_oncpu_tail_incomplete=0 loss_offcpu_tail_incomplete=0
```

## 10. 完整性计数

完整性计数分两类。

BPF 侧通过 `loss_counters` 记录：

- ringbuf reserve 失败。
- `bpf_get_stack()` 返回负错误。
- offCPU 关闭时发现切出点栈没有准备好。

用户态通过 `thread_state.local_loss` 记录：

- onCPU 采样序号断档。
- 退出时 CALL/onCPU 未闭合。
- 退出时 offCPU 未闭合。

空栈不一定是错误。例如纯用户态 CPU 样本中 `kernel_stack=` 为空是正常情况。只有 BPF 栈采集函数明确返回负错误时才计入栈采集 loss。

## 11. 测试设计

### 基础测试

`make test` 会：

1. 编译 BPF 程序。
2. 生成 skeleton。
3. 编译用户态程序。
4. 编译测试负载。
5. 运行 `tools/test_check_log.sh`。
6. 运行 `tools/test_args.sh`。

### 真实采集 smoke

`tools/run_smoke.sh` 会：

1. 启动指定测试负载。
2. 从测试负载输出中读取目标 TID。
3. 在临时目录运行监控程序。
4. 用 `timeout 5s` 结束监控。
5. 用 `tools/check_log.awk` 校验四个日志。

场景：

- `waits`：覆盖 LOCK、IO、SCHED 等 WAIT 分类。
- `deep`：覆盖深层用户态调用栈和实时 CALL sample。
- `kernel`：覆盖 syscall 场景中的 onCPU 内核栈。

### 日志校验

`tools/check_log.awk` 检查：

- CPU：`end - start == dur`。
- CPU：`cpu_total` 不倒退。
- WAIT：`in - out == offcpu`。
- WAIT：`blocked + runq == offcpu`。
- WAIT：类型只能是 `LOCK/IO/SCHED/UNKNOWN`。
- WAIT：必须包含 `user_stack` 和 `kernel_stack`。
- CALL：必须包含 `reason`、`ts`、`cpu_at`、`user_stack`、`kernel_stack`。
- CALL：`reason` 和 `complete` 必须匹配。
- SUMMARY：CPU、offCPU、runqueue 和 WAIT 分类汇总必须与明细一致。

通过环境变量可以要求特定覆盖：

- `REQUIRE_WAIT_COVERAGE=1`
- `REQUIRE_DEEP_CALL_STABILITY=1`
- `REQUIRE_ONCPU_KERNEL_STACK=1`
- `REQUIRE_CALL_SAMPLES=1`

## 12. 当前实现边界

- 程序持续监测，不按固定次数自动结束；测试通过 `timeout` 停止。
- CALL 是采样估算，不是函数入口/返回 hook。
- CALL 的 `cpu_dur` 是 inclusive CPU 时间，父子帧不能直接相加。
- WAIT 分类依赖符号解析和 token 规则，未命中的等待会进入 `UNKNOWN`。
- 如果系统限制 `/proc/kallsyms`、perf 或栈采集，部分符号或栈可能为空。
- 退出时补尾段使用用户态 `CLOCK_MONOTONIC`，用于尽量补齐停止前未闭合的 CPU/offCPU 状态。
