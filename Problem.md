# Thread CPU Monitor 设计问题与修正建议

本文档只基于 `DESIGN.md` 和四项需求进行设计审查，不评价当前源码实现。

四项需求是：

1. 记录目标线程在 CPU 上运行的具体时间点和持续时间。
2. 按固定频率采样目标线程 onCPU 时的函数调用栈，统计调用关系及持续时间。
3. 记录目标线程下 CPU 的具体时间，以及等待再次上 CPU 前经过的时间。
4. 监测目标线程 offCPU 等待类型，例如锁、IO、调度等；记录等待时的阻塞点栈和等待时长。

整体判断：当前 `DESIGN.md` 的主方向是正确的。`sched_switch + sched_wakeup + per-thread PERF_COUNT_SW_TASK_CLOCK + 用户态 observed stack` 能覆盖四项需求，并且把“真实调度时间”和“采样估算调用栈时间”区分开，是合理的系统级设计。但文档中仍有一些实现级约束和边界语义没有收紧，如果直接按当前文本实现，容易出现 verifier 失败、竞态、内存/带宽不可控、等待分类误判或日志语义误导。

## 1. 事件直接携带双栈快照后，ring buffer 带宽预算没有定义

### 问题

当前设计把 user/kernel 两个 `stack_snapshot` 直接放进 `EVENT_ONCPU_SAMPLE`。每个栈快照约 512 字节，单个 onCPU 样本事件约 1 KiB 以上。

这解决了长期保存 stack trace map 的问题，但引入了新的运行时压力：

```text
event_rate ~= target_thread_count * sample_hz
event_bytes ~= event_rate * sizeof(oncpu_sample_event)
```

如果同时监控很多线程，ring buffer 很容易 reserve 失败，导致 `LOSS_ONCPU_SAMPLE_RINGBUF` 增加，observed stack 被频繁关闭，最终 `ONCPU_FRAME_EXIT` 和 `ONCPU_CALL_EDGE` 的可用性下降。

### 修正方法

设计中必须加入明确的资源预算：

```text
max_event_bytes_per_sec =
    target_thread_count * sample_hz * sizeof(oncpu_sample_event)
```

启动时用户态应计算预算并做限制：

```text
如果 target_thread_count * sample_hz * event_size 超过配置阈值：
    启动失败或要求降低 sample_hz/目标线程数
```

ring buffer 大小也应在设计中明确，例如：

```text
ringbuf_size >= max_event_bytes_per_sec * tolerated_buffer_seconds
```

这不是额外功能，而是保证四项需求在长期运行时仍然可信的必要约束。

## 2. 大栈快照不能放在 BPF 栈上临时构造

### 问题

`stack_snapshot` 包含 `ips[MAX_STACK_DEPTH]`，单个约 512 字节，两个栈快照约 1 KiB。BPF 程序栈通常只有 512 字节限制。

`DESIGN.md` 中出现了类似：

```text
capture offCPU user/kernel stack snapshots into local variables
copy stack snapshots into offcpu_state
```

如果实现者按字面在 BPF 栈上声明两个 `stack_snapshot` 临时变量，BPF verifier 很可能拒绝加载。

### 修正方法

设计必须明确禁止在 BPF 栈上放置完整 `stack_snapshot` 临时对象。

推荐规则：

```text
onCPU sample:
    先 bpf_ringbuf_reserve(sizeof(oncpu_sample_event))
    直接把 bpf_get_stack() 写入 ringbuf event 内的 stack_snapshot.ips

offCPU switch-out:
    不在 BPF 栈上创建完整 stack_snapshot
    直接写入 offcpu_state 中的 stack_snapshot
    或使用 BPF_MAP_TYPE_PERCPU_ARRAY 作为 scratch buffer
```

如果 verifier 不允许 `bpf_get_stack()` 直接写入 map value 或 ringbuf memory，则必须增加 per-CPU scratch map：

```text
stack_scratch:
    type = BPF_MAP_TYPE_PERCPU_ARRAY
    key = u32
    value = struct stack_snapshot
    size = 2
```

然后通过 scratch buffer 转存。

## 3. `offcpu_state` 的 CREATING 状态存在并发写入竞态

### 问题

当前设计为了避免快速 wakeup 丢失，先创建 `offcpu_state`，再采集栈，最后设置 `READY`。同时 `sched_wakeup` 和 `sched_switch(next)` 可能在其他 CPU 上访问同一个 state。

风险是：

- `sched_switch(next)` 可能在 `sched_switch(prev)` 采集栈期间把 state 标记 closed 并删除。
- `sched_switch(prev)` 后续继续写入 stack snapshot，可能写到已经 closed 或已删除的 state。
- `sched_wakeup` 可能在 CREATING 期间写 wakeup，而 switch-in 又同时复制 state。

### 修正方法

设计应明确安全状态机，而不是只写概念流程。

推荐流程：

```text
sched_switch(prev):
    创建 state，写入 off_start_ns/prev_state_raw/state=CREATING
    释放锁
    采集 user/kernel stack 到允许的目标内存
    重新 lookup offcpu_state
    加锁
    如果 state 仍是 CREATING:
        写入 stack snapshots
        state = READY
    如果 state 已 CLOSED 或不存在:
        放弃写入 stack
```

```text
sched_switch(next):
    lookup offcpu_state
    加锁
    复制除 lock 外的字段
    state = CLOSED
    解锁
    删除 offcpu_state
    提交 EVENT_OFFCPU_COMPLETE
```

关键要求：

```text
不得在另一个程序可能已经 delete state 后继续写旧指针。
不得在持锁时调用 bpf_get_stack 或 ringbuf submit。
```

## 4. `bpf_spin_lock` 所在结构不能整体复制

### 问题

`offcpu_state` 中包含 `struct bpf_spin_lock lock`。BPF verifier 对含 spin lock 的 map value 有严格限制。当前设计写到：

```text
copy state under lock
```

如果实现者用结构体整体赋值复制 `offcpu_state`，会把 `bpf_spin_lock` 一起复制，通常是不允许的，也会污染事件结构语义。

### 修正方法

设计中必须写清楚：

```text
不能整体复制 struct offcpu_state。
只能在锁内逐字段复制非 lock 字段到临时 event 或局部变量。
```

推荐拆分：

```c
struct offcpu_state {
    struct bpf_spin_lock lock;
    struct offcpu_payload payload;
};
```

事件使用：

```c
struct offcpu_complete_event {
    struct event_header hdr;
    struct offcpu_payload payload;
    ...
};
```

这样实现者不会误把 lock 当成普通数据复制。

## 5. `/proc/<tid>/stat` tick 范围仍无法完全解决 TID 快速复用

### 问题

设计使用：

```text
start_time_min_ns = start_ticks * clock_tick_ns
start_time_max_ns = (start_ticks + 1) * clock_tick_ns - 1
```

BPF 再判断 `task->start_time` 是否落在该范围内。这个方案比只用 TID 安全，但仍有极端风险：如果 TID 在同一个 clock tick 范围内快速复用，新线程可能仍落入旧范围。

`generation` 是用户态注册目标时的代际标识，但如果用户态没有发现 TID 已复用并更新 map，generation 本身不能阻止错误采集。

### 修正方法

建议把身份校验分两阶段：

```text
阶段 1:
    用户态写入 tgid/tid/start_time_range/generation。

阶段 2:
    BPF 首次匹配到目标 task 后，把真实 task->start_time_ns 通过事件返回用户态。
    用户态更新 target_value.exact_start_time_ns。

后续热路径:
    如果 exact_start_time_ns != 0:
        直接比较 task->start_time == exact_start_time_ns
    否则:
        使用 range 比较
```

或者至少要求用户态周期性重新读取 `/proc/<tid>/stat`，发现 starttime 变化后立即 disabled 对应 tid，并输出 `LOSS_TID_REUSED`。

## 6. `io_schedule` 被当作调度尾帧剥离会影响 IO 分类

### 问题

offCPU 分类章节写到分类前跳过：

```text
__schedule
schedule
schedule_timeout
io_schedule
```

但后续分类规则又写到：

```text
pipe_read / unix_stream_read / tcp_recvmsg / io_schedule -> WAIT_IO
```

这存在语义冲突。`io_schedule` 不只是普通调度框架帧，它经常是 IO 等待的重要信号。如果先剥离 `io_schedule`，某些缺少更高层符号的 IO 等待会被误分类为 `WAIT_KERNEL_BLOCK` 或 `WAIT_UNKNOWN`。

### 修正方法

不要无条件剥离 `io_schedule`。

推荐规则：

```text
始终剥离:
    __schedule
    schedule

谨慎处理:
    schedule_timeout
    schedule_hrtimeout_range
    io_schedule
```

分类优先级中保留：

```text
如果存在更具体 IO 函数:
    使用具体 IO 函数分类
否则如果存在 io_schedule:
    WAIT_IO, confidence=MEDIUM
```

这样不会丢掉 IO 等待线索。

## 7. `ONCPU_FRAME_EXIT` 容易被误当成真实函数返回日志

### 问题

设计已经说明 `ONCPU_FRAME_EXIT` 是采样观察结果，但字段名和输出行为仍可能让使用者误解为真实函数退出。

实际语义是：

```text
某帧在样本 A 中存在，在样本 B 中不存在。
用户态在样本 B 时刻认为它“观测出栈”。
```

该事件不是函数真实 return，也不知道真实 return 发生在两个样本之间的哪个时刻。

### 修正方法

字段和日志名称应持续强调 observed：

```text
ONCPU_OBSERVED_FRAME_EXIT
```

或者保留 `ONCPU_FRAME_EXIT`，但必须在每条日志中包含：

```text
source=sampled_stack
semantics=observed_exit
complete=true/false
confidence=...
```

同时验收条件应增加：

```text
不得把 ONCPU_FRAME_EXIT 文档或输出描述为真实函数返回事件。
```

## 8. 观测函数帧 CPU 时间不能跨层级直接求和

### 问题

`observed_cpu_duration_ns` 对父帧和子帧会重叠。例如：

```text
main -> A -> B
```

如果 A 和 B 同时在栈上，A 的观测 CPU 时间包含 B 的观测 CPU 时间。若用户把所有 `ONCPU_FRAME_EXIT observed_cpu_duration_ns` 直接求和，会严重超过线程实际 CPU 时间。

### 修正方法

设计中必须明确：

```text
ONCPU_FRAME_EXIT observed_cpu_duration_ns 是 inclusive 语义。
同一调用路径上的父子帧时间会重叠。
不得跨不同 depth 直接求和。
```

如果需要自耗时，应增加采样叶子帧统计：

```text
leaf_sample_count
self_cpu_est_ns = leaf_sample_count * NSEC_PER_SEC / sample_hz
```

如果不增加该输出，也必须在文档中禁止把 observed frame duration 当作可直接加总的总 CPU 消耗。

## 9. 长时间不出栈的函数在运行期间没有完整日志

### 问题

设计选择只在观测到出栈时打印 `ONCPU_FRAME_EXIT`。这适合长期运行释放内存，但有一个边界：如果某个函数帧长期不出栈，监控期间不会产生 `complete=true` 日志。

在以下场景中，使用者可能看不到正在消耗 CPU 的长生命周期帧：

```text
主循环函数一直在栈上
事件循环长期运行
阻塞函数跨越监控结束
```

### 修正方法

监控停止时必须输出 active frame 的不完整记录：

```text
exit_reason = MONITOR_STOP
complete = false
observed_exit_ns = last_seen_ns
observed_exit_thread_cpu_ns = last_seen_thread_cpu_ns
observed_cpu_duration_ns = last_seen_thread_cpu_ns - observed_enter_thread_cpu_ns
```

如果需要长期运行期间可见性，可以只输出周期性不完整快照：

```text
ONCPU_FRAME_ACTIVE
complete=false
```

但这属于可选输出；最低要求是停止时 flush active frames，不能静默丢弃。

## 10. 监控停止时 active onCPU/offCPU 片段语义不完整

### 问题

设计明确“不伪造缺失边界”，这是正确的。但监控停止时可能仍存在：

- active onCPU slice
- active offCPU state

当前文档只定义 observed frame 在停止时关闭，没有定义 onCPU/offCPU 时间线如何表示这些未闭合片段。

### 修正方法

设计应增加停止边界语义：

```text
完整 ONCPU/OFFCPU 事件仍只输出真实闭合片段。
监控停止时未闭合的 onCPU/offCPU 片段不得进入精确汇总。
但应输出完整性记录或 INCOMPLETE 记录，说明存在未闭合尾段。
```

示例：

```text
TIMELINE_INCOMPLETE type=ONCPU start_ns=... stop_ns=... reason=MONITOR_STOP
TIMELINE_INCOMPLETE type=OFFCPU off_start_ns=... stop_ns=... reason=MONITOR_STOP
```

如果不增加新日志，至少应增加 loss/incomplete counter：

```text
LOSS_ONCPU_TAIL_INCOMPLETE
LOSS_OFFCPU_TAIL_INCOMPLETE
```

否则使用者会误以为监控窗口内所有时间都已被闭合记录覆盖。

## 11. 符号和内存映射生命周期会影响 observed stack 稳定性

### 问题

设计说不默认追踪 `mmap/munmap/exec`，这是符合“只做四项需求”的收敛原则。但用户态只在启动时读取 `/proc/<tgid>/maps` 会导致长期运行时符号化和 frame identity 失真。

风险包括：

- `dlopen` 后新库地址无法解析。
- `munmap` 后旧 IP 被新映射复用。
- JIT 或插件加载导致 raw IP 变化。
- frame identity 从 `symbol_start` 退化到 raw IP，造成虚假出栈/入栈。

### 修正方法

不需要增加 eBPF tracepoint，但用户态应增加低成本 maps 刷新策略：

```text
符号化 IP 找不到映射时，重新读取 /proc/<tgid>/maps。
定期低频检查 maps 是否变化。
maps generation 变化时，关闭对应线程 observed stack，exit_reason=MAPS_CHANGED，complete=false。
```

这样仍然不引入额外内核追踪，但能避免跨映射变化继续推断调用关系。

## 12. `bpf_get_stack()` 错误状态设计过粗

### 问题

当前 `STACK_STATUS_*` 包含：

```text
OK
UNAVAILABLE
PERMISSION_DENIED
EMPTY
ERROR
```

但设计没有定义具体 errno 到状态的映射，也没有要求清理未使用的 `ips[]`。如果 `depth < MAX_STACK_DEPTH` 且剩余 IP 未清零，用户态可能误读脏数据。

### 修正方法

设计应明确：

```text
ret > 0:
    status = OK
    depth = ret / sizeof(u64)
    ips[depth..MAX_STACK_DEPTH-1] = 0

ret == 0:
    status = EMPTY
    depth = 0
    clear ips

ret < 0:
    status 根据 errno 映射
    depth = 0
    clear ips
```

错误映射建议：

```text
-EFAULT / -EPERM / -EACCES -> PERMISSION_DENIED 或 UNAVAILABLE
其他负值 -> ERROR
```

用户态只能读取 `depth` 范围内的 IP。

## 13. `LOSS_USER_STACK` 和 `LOSS_KERNEL_STACK` 同时服务 onCPU/offCPU，定位不够清晰

### 问题

设计中的栈失败计数器只有：

```text
LOSS_USER_STACK
LOSS_KERNEL_STACK
```

但栈采集发生在两个完全不同路径：

- onCPU perf sample
- offCPU sched_switch 阻塞点

如果计数增加，用户无法判断是 onCPU 栈统计受损，还是 offCPU 等待分类受损。

### 修正方法

拆分计数器：

```text
LOSS_ONCPU_USER_STACK
LOSS_ONCPU_KERNEL_STACK
LOSS_OFFCPU_USER_STACK
LOSS_OFFCPU_KERNEL_STACK
```

这样可以分别判断：

```text
onCPU observed stack 是否可信
offCPU wait classification 是否可信
```

这不增加采集能力，只是把完整性输出变得可诊断。

## 14. per-thread `PERF_COUNT_SW_TASK_CLOCK` 的 perf_event 参数需要更完整

### 问题

设计指定了：

```text
type = PERF_TYPE_SOFTWARE
config = PERF_COUNT_SW_TASK_CLOCK
sample_period = NSEC_PER_SEC / sample_hz
freq = 0
inherit = 0
```

但没有明确 perf_event_open 的 pid/cpu 绑定方式和 enable 顺序。如果实现错误，可能变成 CPU-wide 采样、继承子线程采样，或者 attach 后立即产生样本但 BPF map 尚未准备。

### 修正方法

设计应补充：

```text
perf_event_open:
    pid = target_tid
    cpu = -1
    group_fd = -1
    flags = PERF_FLAG_FD_CLOEXEC
    disabled = 1
    inherit = 0
    freq = 0
    sample_period = NSEC_PER_SEC / sample_hz

启动顺序:
    load BPF
    populate target_tids
    attach perf_event BPF program
    enable perf fd
```

这样才能保证“按固定频率采样目标线程 onCPU 栈”。

## 15. offCPU 等待类型分类缺少置信度降级规则

### 问题

设计定义了等待置信度：

```text
WAIT_CONF_HIGH
WAIT_CONF_MEDIUM
WAIT_CONF_LOW
```

但分类规则中没有明确哪些情况是 high、medium、low。只有“没有可靠 kernel symbols 时不得高置信度分类”的约束还不够。

### 修正方法

增加置信度规则：

```text
HIGH:
    kernel stack 成功
    kernel symbols 可靠
    命中明确等待函数，如 futex_wait、__mutex_lock、do_epoll_wait

MEDIUM:
    kernel stack 成功
    符号部分可靠
    只命中 io_schedule、schedule_timeout 等泛化等待线索

LOW:
    kernel stack 失败
    符号不可用
    只能输出 WAIT_UNKNOWN 或 WAIT_KERNEL_BLOCK
```

这样用户态等待汇总不会把低置信度分类当成精确结论。

## 16. `OFFCPU_STATUS_MISSING_WAKEUP` 不进入 runqueue 汇总可能低估调度等待

### 问题

当非 `TASK_RUNNING` 下 CPU 且缺失 wakeup 时，设计要求：

```text
blocked_ns/runqueue_ns 输出 NA
不进入 blocked wait 汇总和 runqueue 汇总
```

这是保守正确的，但会造成汇总时间与 total offCPU 时间不闭合。使用者可能不知道有多少 offCPU 时间因为 wakeup 缺失而没有进入任何等待汇总。

### 修正方法

增加异常汇总：

```text
OFFCPU_INCOMPLETE_SUMMARY
    status=MISSING_WAKEUP
    count
    total_offcpu_ns
```

它不分类为 blocked/runqueue，但可以说明有多少 offCPU 时间因数据不完整被排除。

## 17. 验收条件缺少资源和完整性断言

### 问题

当前验收条件主要检查时间公式，但缺少对资源压力和完整性路径的验收。例如：

- ring buffer reserve 失败时 loss counter 是否增加。
- 栈失败时 observed stack 是否关闭。
- maps 变化时是否停止跨映射推断。
- 大事件是否超过 ring buffer 预算。

### 修正方法

补充验收条件：

```text
ringbuf reserve failed:
    对应 LOSS_*_RINGBUF_TOTAL 增加

user/kernel stack failed:
    对应 observed stack complete=false 关闭
    另一侧地址空间不受影响

sample loss:
    所有 active observed stack complete=false 关闭
    ONCPU_CALL_EDGE complete=false

maps generation changed:
    对应线程 observed stack complete=false 关闭

event budget exceeded:
    程序拒绝启动或要求降低 sample_hz/target_thread_count
```

这些验收不扩展功能，只保证四项需求输出可信。
