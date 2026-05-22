# Thread CPU Monitor 设计文档

## 1. 项目目标

Thread CPU Monitor 用于持续监测一个或多个指定 Linux 线程的 CPU 运行、等待和调用栈采样情况。当前实现聚焦四类输出：

1. `CPU`：线程每次 onCPU 时间片，包括上 CPU 时间、下 CPU 时间、所在 CPU、持续时间和累计 CPU 时间。
2. `CALL`：线程 onCPU 期间按固定频率采样用户栈和内核栈，实时输出调用关系、采样次数和估算 CPU 持续时间。
3. `WAIT`：线程 offCPU 等待区间，包括切出时间、切入时间、offCPU 总时长、blocked/runqueue 拆分、等待类型和阻塞点栈。
4. `SUMMARY`：监控结束时输出每个线程的 CPU、WAIT 汇总和采集完整性计数。

当前实现不做函数入口/返回级 hook。`CALL` 是基于固定频率 onCPU 栈采样得到的观测生命周期，因此 `cpu_dur` 是采样估算的 inclusive CPU 时间。`WAIT` 来自调度事件，因此 offCPU 时间和 blocked/runqueue 拆分来自真实调度时间点。

## 2. 文件职责

主要文件：

- [include/thread_cpu_monitor.h](include/thread_cpu_monitor.h)：BPF 程序和用户态程序共享的常量、事件结构、map value 结构。
- [bpf/thread_cpu_monitor.bpf.c](bpf/thread_cpu_monitor.bpf.c)：内核态 eBPF 采集逻辑，负责调度事件、perf 栈采样、ringbuf 事件发送和 loss 计数。
- [src/thread_cpu_monitor.c](src/thread_cpu_monitor.c)：用户态主程序，负责参数解析、目标配置、BPF 加载附加、ringbuf 消费、符号解析、日志输出和 summary 汇总。
- [tools/check_log.awk](tools/check_log.awk)：日志一致性校验脚本。
- [tools/run_smoke.sh](tools/run_smoke.sh)：真实采集 smoke 测试入口。
- `test*.c`：用于触发锁等待、IO 等待、调度等待、深调用栈和内核 onCPU 栈的测试负载。

## 3. 总体架构

程序分为 eBPF 采集层和用户态分析层。

eBPF 采集层：

- `tp_btf/sched_switch`：
  - 对被切出的目标线程关闭当前 onCPU 时间片。
  - 为被切出的目标线程开启 offCPU 状态，并在切出点采集用户栈和内核栈。
  - 对被切入的目标线程关闭上一段 offCPU 状态。
  - 对被切入的目标线程开启新的 onCPU 时间片。
- `tp_btf/sched_wakeup`：
  - 记录目标线程从 blocked 变为 runnable 的时间。
  - 这个时间用于把 offCPU 拆成 blocked 和 runqueue 两段。
- `perf_event`：
  - 按 `DEFAULT_SAMPLE_HZ` 对目标线程 onCPU 状态采样。
  - 每次采样发送当前用户栈、内核栈和线程累计 CPU 时间。

用户态分析层：

- 解析命令行中的目标 TID，读取 TGID，用于后续加载目标进程用户态符号。
- 读取 `/proc/<tid>/stat` 得到线程启动时间 tick 窗口，用于降低 TID 复用误匹配风险。
- 配置 BPF map 中的目标 TID 和目标槽位。
- 加载 `/proc/kallsyms`，用于内核地址解析。
- 读取目标进程 `/proc/<tgid>/maps` 和 ELF 符号表，用于用户态地址解析。
- 消费 ringbuf 事件并拆分输出到四个日志文件。
- 维护 onCPU 采样栈生命周期，生成 `CALL reason=sample/exit/flush`。
- 根据 WAIT 阻塞点栈里的符号 token 分类 `LOCK/IO/SCHED/UNKNOWN`。
- 退出时补齐未闭合 CPU/offCPU/CALL 尾段，并输出 `SUMMARY`。

## 4. 共享常量设计

共享常量定义在 [include/thread_cpu_monitor.h](include/thread_cpu_monitor.h)。

容量和频率：

- `MAX_TARGET_TIDS = 1024`：最多同时监控 1024 个目标 TID。
- `MAX_STACK_DEPTH = 64`：每次用户栈或内核栈最多保存 64 个 IP。
- `DEFAULT_SAMPLE_HZ = 500`：onCPU 栈采样默认频率。
- `NSEC_PER_SEC = 1000000000ULL`：纳秒换算常量，当前日志直接输出 ns，不封装 ms 转换。
- `MONITOR_RINGBUF_BYTES = 16 * 1024 * 1024`：BPF ringbuf 容量。
- `MAX_EVENT_BYTES_PER_SEC = 32 * 1024 * 1024`：用户态启动前用于估算采样事件压力的上限。
- `EXPECTED_SWITCH_PER_SEC = 1000`：估算每线程每秒调度切换事件量。

栈 scratch 槽位：

- `SCRATCH_USER = 0`：per-CPU scratch map 中暂存用户栈。
- `SCRATCH_KERNEL = 1`：per-CPU scratch map 中暂存内核栈。
- `SCRATCH_SLOTS = 2`：scratch map 总槽位数。

事件类型：

- `EVENT_ONCPU_SLICE`：onCPU 时间片事件。
- `EVENT_ONCPU_SAMPLE`：onCPU 栈采样事件。
- `EVENT_OFFCPU_COMPLETE`：offCPU 等待完成事件。

完整性计数：

- `LOSS_ONCPU_RINGBUF`：onCPU 时间片或采样事件 ringbuf reserve 失败。
- `LOSS_OFFCPU_RINGBUF`：offCPU 完成事件 ringbuf reserve 失败。
- `LOSS_ONCPU_USER_STACK`：onCPU 用户栈采集失败。
- `LOSS_ONCPU_KERNEL_STACK`：onCPU 内核栈采集失败。
- `LOSS_OFFCPU_USER_STACK`：offCPU 用户栈采集失败。
- `LOSS_OFFCPU_KERNEL_STACK`：offCPU 内核栈采集失败。
- `LOSS_SAMPLE_GAP`：用户态发现 onCPU 采样序号不连续。
- `LOSS_ONCPU_TAIL_INCOMPLETE`：退出时仍有未闭合 onCPU/CALL 尾段。
- `LOSS_OFFCPU_TAIL_INCOMPLETE`：退出时仍有未闭合 offCPU 区间。

## 5. 共享数据结构

### `struct loss_record`

保存在 BPF `loss_counters` map 中。每个目标槽位一份，内部是：

```c
unsigned long long counters[LOSS_COUNTER_COUNT];
```

BPF 侧通过 `count_loss(slot, id)` 递增。用户态退出时在 `print_summary()` 中读取并与用户态本地 loss 合并，输出到 `SUMMARY`。

### `struct target_value`

保存在 BPF `target_tids` hash map 中，key 是 TID。

字段：

- `slot`：用户态为目标 TID 分配的固定数组槽位。
- `start_time_min_ns`：从 `/proc/<tid>/stat` 的 start tick 推出的启动时间下界。
- `start_time_max_ns`：从同一个 tick 推出的启动时间上界。
- `exact_start_time_ns`：BPF 第一次匹配到目标 task 后写入的精确 `task->start_time`。

设计目的：

- map 用 TID 查找目标线程。
- `slot` 让 BPF array map 可以用固定下标保存每线程状态。
- `start_time_min_ns/max_ns/exact_start_time_ns` 用于避免 TID 复用导致新线程被误认为旧线程。

### `struct monitor_event_header`

所有 ringbuf 事件的公共头。

字段：

- `type`：事件类型。
- `tid`：目标线程 TID。
- `task_start_time_ns`：BPF 读取的 `task_struct->start_time`。
- `timestamp_ns`：事件发生时的 `bpf_ktime_get_ns()`。

用户态用 `type` 分发事件，用 `tid` 查找 `thread_state`，用 `task_start_time_ns` 检测目标身份变化。

### `struct thread_cpu_record`

保存在 BPF `thread_records` array map 中，每个目标槽位一份。

字段：

- `tid`：当前绑定在该槽位上的 TID。
- `last_cpu`：最近一次记录的 CPU 编号。
- `oncpu_active`：非零表示线程当前正在 CPU 上运行。
- `task_start_time_ns`：该记录对应的精确任务身份。
- `on_start_ns`：当前 onCPU 时间片开始时间。
- `oncpu_ns`：已完成的 onCPU 时间累计值。
- `sample_seq`：onCPU 采样序号，用户态用它发现采样断档。

使用方式：

- 切入 CPU 时设置 `on_start_ns` 和 `oncpu_active`。
- 切出 CPU 时计算 `duration = now - on_start_ns`，累加到 `oncpu_ns`，发送 `oncpu_slice_event`。
- perf 采样时用 `oncpu_ns + (now - on_start_ns)` 计算采样点的线程 CPU 时间。

### `struct stack_snapshot`

保存一次有界栈快照。

字段：

- `depth`：有效 IP 数量。
- `ips[MAX_STACK_DEPTH]`：`bpf_get_stack()` 返回的原始指令地址。

设计上不保存状态枚举。空栈、采集失败、确实没有内核栈都表现为 `depth=0`；只有 `bpf_get_stack()` 返回负错误时才通过 loss 计数体现失败。

### `struct oncpu_slice_event`

线程切出 CPU 时发送。

字段：

- `header`：公共事件头。
- `cpu`：这段时间片运行的 CPU。
- `reserved`：对齐字段。
- `start_ns`：onCPU 开始时间。
- `end_ns`：onCPU 结束时间。
- `duration_ns`：`end_ns - start_ns`。
- `thread_cpu_after_ns`：该时间片结束后线程累计 CPU 时间。

用户态输出为 `thread_cpu_monitor_cpu.log` 中的 `type=CPU`。

### `struct oncpu_sample_event`

perf event 采样时发送。

字段：

- `header`：公共事件头。
- `sample_seq`：每线程递增采样序号。
- `sample_thread_cpu_ns`：采样点对应的线程累计 CPU 时间。
- `user_stack`：采样点用户栈。
- `kernel_stack`：采样点内核栈。

用户态用它维护 `CALL` 生命周期。

### `struct offcpu_state`

保存在 BPF `offcpu_states` array map 中，每个目标槽位一份。`switch_out_ns == 0` 表示当前没有未闭合 offCPU 区间。

字段：

- `tid`：该状态绑定的 TID。
- `stack_ready`：切出点栈是否已经成功从 scratch map 拷贝到状态中。
- `task_start_time_ns`：任务身份。
- `switch_out_ns`：线程离开 CPU 的时间。
- `wakeup_ns`：线程被唤醒的时间。
- `thread_cpu_at_switch_out_ns`：线程切出 CPU 时的累计 CPU 时间。
- `wakeup_seen`：是否观测到 wakeup；如果切出时本来就是 runnable wait，也会置为 1。
- `runnable_wait`：线程以 runnable 状态被切出 CPU，表示这段 offCPU 是等待 CPU，而不是阻塞等待。
- `reserved[6]`：对齐字段。
- `user_stack/kernel_stack`：切出 CPU 时捕获的阻塞点栈。

### `struct offcpu_complete_event`

线程再次切入 CPU 时发送。

字段：

- `header`：公共事件头。
- `switch_out_ns`：离开 CPU 时间。
- `switch_in_ns`：再次运行时间。
- `offcpu_ns`：`switch_in_ns - switch_out_ns`。
- `blocked_ns`：阻塞等待时间。
- `runqueue_wait_ns`：已唤醒但等待 CPU 时间。
- `thread_cpu_at_switch_out_ns`：切出 CPU 时的累计 CPU 时间。
- `wakeup_seen`：是否有 wakeup 时间。
- `runnable_wait`：是否 runnable wait。
- `reserved[6]`：对齐字段，BPF 发送前显式清零。
- `user_stack/kernel_stack`：阻塞点栈。

用户态输出为 `thread_cpu_monitor_wait.log` 中的 `type=WAIT`。

## 6. BPF Map 设计

### `target_tids`

类型：`BPF_MAP_TYPE_HASH`

- key：目标 TID。
- value：`struct target_value`。

用于 `match_target_task()` 快速判断当前 task 是否为目标线程。用户态启动时通过 `configure_targets()` 写入。

### `thread_records`

类型：`BPF_MAP_TYPE_ARRAY`

- key：目标槽位。
- value：`struct thread_cpu_record`。

保存 onCPU 状态和累计 CPU 时间。array map 避免在高频调度路径中动态创建 value。

### `offcpu_states`

类型：`BPF_MAP_TYPE_ARRAY`

- key：目标槽位。
- value：`struct offcpu_state`。

保存从切出 CPU 到再次切入 CPU 之间的临时 offCPU 状态。

### `stack_scratch`

类型：`BPF_MAP_TYPE_PERCPU_ARRAY`

- key：`SCRATCH_USER` 或 `SCRATCH_KERNEL`。
- value：`struct stack_snapshot`。

offCPU 切出点需要同时采集大用户栈和大内核栈，直接放 BPF 栈容易超过 verifier 限制。因此先采集到 per-CPU scratch map，再拷贝到 `offcpu_state`。

### `events`

类型：`BPF_MAP_TYPE_RINGBUF`

用于从 BPF 向用户态发送三类事件：

- `oncpu_slice_event`
- `oncpu_sample_event`
- `offcpu_complete_event`

### `loss_counters`

类型：`BPF_MAP_TYPE_ARRAY`

- key：目标槽位。
- value：`struct loss_record`。

记录 BPF 侧 ringbuf reserve 失败、栈采集失败等完整性信息。

## 7. BPF 内部辅助逻辑

### `count_loss(slot, id)`

检查槽位和 loss id 合法后，从 `loss_counters` map 取出计数器并原子递增。

使用场景：

- ringbuf reserve 失败。
- `bpf_get_stack()` 返回负错误。
- offCPU 切出栈没有准备好。

### `clear_stack_snapshot(stack)`

把 `depth` 置 0，并通过 `#pragma unroll` 清空所有 IP。这样即使采集失败，用户态也不会读到旧地址。

### `copy_stack_snapshot(dst, src)`

拷贝 `depth` 和固定长度 IP 数组。BPF 侧不用 `memcpy`，用展开循环更容易通过 verifier。

### `capture_stack(ctx, stack, flags, slot, loss_id)`

核心栈采集函数：

1. 先清空目标 `stack_snapshot`。
2. 调用 `bpf_get_stack()`。
3. 返回值小于 0 时计入指定 loss。
4. 返回值大于 0 时把字节数换算成 IP 深度。
5. 超过 `MAX_STACK_DEPTH` 时截断。

### `fill_header(header, type, info, timestamp_ns)`

统一填充 ringbuf 事件公共头，保证用户态分发逻辑简单。

### `match_target_task(task, info)`

目标匹配逻辑：

1. 读取 `task->pid` 作为 TID。
2. 用 TID 查 `target_tids`。
3. 读取 `task->start_time`。
4. 如果 `exact_start_time_ns` 已经存在，要求精确匹配。
5. 如果还没有精确值，要求 start time 落在用户态配置的 tick 窗口内，并写入精确 start time。
6. 检查槽位小于 `MAX_TARGET_TIDS`。
7. 填充临时 `target_info`。

这样既保持 BPF 快速路径简单，又避免 TID 复用造成误采集。

### `lookup_thread_record(info)`

按目标槽位取出 `thread_cpu_record`。如果 map 里的 `tid` 或 `task_start_time_ns` 与当前任务不一致，说明槽位身份变化，需要重置该记录的 onCPU 状态、累计 CPU 时间和采样序号。

## 8. BPF 调度采集流程

### `handle_sched_switch`

该 tracepoint 是 CPU 时间片和 offCPU 区间的核心入口。

处理 `prev`：

1. `match_target_task(prev, &prev_info)` 判断切出线程是否目标。
2. 如果是目标，取出 `thread_cpu_record`。
3. 调用 `close_oncpu_slice()` 关闭当前 CPU 时间片。
4. 调用 `start_offcpu_interval()` 开启 offCPU 区间。
5. `preempt || prev_state == 0` 表示 runnable wait，后续 WAIT 分类直接记为 `SCHED`。

处理 `next`：

1. `match_target_task(next, &next_info)` 判断切入线程是否目标。
2. 如果是目标，先调用 `close_offcpu_interval()` 关闭上一段 offCPU 区间。
3. 设置 `record->on_start_ns = now`。
4. 设置 `record->oncpu_active = 1`。
5. 保存当前 CPU 到 `record->last_cpu`。

### `close_oncpu_slice`

关闭目标线程当前 onCPU 时间片：

1. 如果记录为空、线程不在 onCPU、开始时间为空或时间倒退，则直接返回。
2. 计算 `duration = now - on_start_ns`。
3. 累加 `record->oncpu_ns`。
4. 清除 `oncpu_active`。
5. ringbuf reserve `oncpu_slice_event`。
6. 填入时间片信息和累计 CPU 时间。
7. 提交事件。

如果 ringbuf reserve 失败，计入 `LOSS_ONCPU_RINGBUF`。

### `start_offcpu_interval`

开启 offCPU 状态并捕获阻塞点栈：

1. 按目标槽位取出 `offcpu_state`。
2. 写入 TID、任务身份、切出时间、切出时 CPU 累计值。
3. 根据 runnable wait 设置 `wakeup_seen` 和 `runnable_wait`。
4. 清空状态里的用户栈和内核栈。
5. 从 per-CPU `stack_scratch` 取出两个栈缓存。
6. 调用 `capture_stack()` 分别采集用户栈和内核栈。
7. 再次取出 `offcpu_state`，确认状态仍然对应本次切出。
8. 把 scratch 栈拷贝进 `offcpu_state`，并设置 `stack_ready=1`。

这里重新 lookup 一次 `offcpu_state` 是为了在栈采集期间保持 verifier 友好，也避免长逻辑中持有 map value 指针带来问题。

### `close_offcpu_interval`

线程再次切入 CPU 时关闭 offCPU 区间：

1. 按槽位查 `offcpu_state`。
2. 如果没有未闭合区间、TID 不匹配或任务身份不匹配，则返回。
3. reserve `offcpu_complete_event`。
4. 如果 reserve 失败，清空 `switch_out_ns`，计入 `LOSS_OFFCPU_RINGBUF`。
5. 拷贝切出时间、切出 CPU 时间、wakeup 标志、runnable 标志和阻塞点栈。
6. 立刻把 `state->switch_out_ns` 置 0，表示该 offCPU 状态已关闭。
7. 计算 `offcpu_ns`。
8. 如果是 runnable wait：`blocked=0`，`runq=offcpu`。
9. 如果有 wakeup 且 wakeup 时间合理：`blocked=wakeup-out`，`runq=in-wakeup`。
10. 如果没有 wakeup：`blocked=offcpu`，`runq=0`。
11. 如果 `stack_ready` 为 0，计入 offCPU 用户栈和内核栈 loss。
12. 提交事件。

### `handle_sched_wakeup`

当目标线程被唤醒时：

1. 匹配目标 task。
2. 按槽位读取 `offcpu_state`。
3. 如果存在未闭合 offCPU 区间，且 TID 和任务身份匹配，并且还没有记录 wakeup，则写入当前时间到 `wakeup_ns`。
4. 设置 `wakeup_seen=1`。

这个事件只负责记录 blocked 结束点，不发送日志。

## 9. BPF onCPU 采样流程

### `sample_oncpu_stack`

perf event 只在目标线程 onCPU 时触发。流程：

1. 读取当前 task。
2. 用 `match_target_task()` 判断是否目标。
3. 取出 `thread_cpu_record`。
4. 如果目标不在 onCPU 或没有开始时间，返回。
5. 用 `now - on_start_ns` 加上 `record->oncpu_ns` 计算采样点线程 CPU 时间。
6. 取出并递增 `record->sample_seq`。
7. reserve `oncpu_sample_event`。
8. 填入公共头、采样序号和采样点 CPU 时间。
9. 捕获用户栈和内核栈。
10. 提交事件。

如果 ringbuf reserve 失败，计入 `LOSS_ONCPU_RINGBUF`。

## 10. 用户态数据结构

### `struct observed_frame`

表示一个正在被用户态观测的 CALL 栈帧。

字段：

- `enter_cpu`：该帧首次出现在采样栈时的线程 CPU 时间。
- `last_cpu`：最后一次观测到该帧时的线程 CPU 时间。
- `samples`：该帧连续出现的样本数量。
- `caller`：父级符号。
- `callee`：当前帧符号。
- `stack`：从栈底到当前 callee 的路径。
- `user_stack`：最近一次样本的完整用户栈文本。
- `kernel_stack`：最近一次样本的完整内核栈文本。

### `struct observed_stack`

表示一个线程当前活跃的 onCPU 采样栈。

字段：

- `last_sample_seq`：最后处理过的 BPF 采样序号。
- `depth`：当前活跃观测帧数量。
- `frames[MAX_STACK_DEPTH]`：每层活跃帧状态。

如果后续样本与当前栈有公共前缀，则公共帧继续累计；消失的帧输出 `reason=exit`；监控停止或断档时输出 `reason=flush`。

### `struct kernel_symbol`

内核符号表项。

字段：

- `addr`：符号起始地址。
- `name`：符号名。

来源是 `/proc/kallsyms`。加载后按地址排序，用二分查找把内核 IP 转成函数名。

### `struct user_symbol`

用户态符号表项。

字段：

- `addr`：函数符号运行时地址。
- `module_start`：该符号所属可执行映射起始地址。
- `module_end`：该符号所属可执行映射结束地址。
- `name`：函数名。

用户态没有单独维护 module 表，而是把模块范围直接存进每个符号，减少中间数据结构。解析 IP 时先二分找到不大于 IP 的最近符号，再向前检查符号所属映射范围。

### `struct thread_state`

用户态每个目标线程一份。

字段：

- `tid`：目标线程 TID。
- `tgid`：所属进程 ID，用于读取 `/proc/<tgid>/maps` 并加载用户态符号。
- `slot`：对应 BPF array map 槽位。
- `task_start_time_ns`：从 BPF 事件中学习到的精确任务身份。
- `cpu_total`：最后已知 CPU 总时间。
- `offcpu_total`：WAIT 明细 offCPU 总和。
- `runq_total`：runqueue 等待总和。
- `wait[WAIT_CLASS_COUNT]`：LOCK、IO、SCHED、UNKNOWN 的 blocked 时间总和。
- `incomplete_offcpu`：缺失 wakeup 或退出时未闭合的 offCPU 时间。
- `local_loss[LOSS_COUNTER_COUNT]`：用户态产生的 loss，如采样断档和退出尾段。
- `observed`：当前活跃 CALL 栈状态。

### `struct perf_attachment`

用户态保存每个目标 TID 的 perf event 附加状态。

字段：

- `fd`：perf event fd。
- `link`：BPF perf event link。

`destroy_samplers()` 负责销毁 link 并关闭 fd。

## 11. 用户态启动流程

`main()` 的主要步骤：

1. 检查至少传入一个 TID。
2. 检查目标数量不超过 `MAX_TARGET_TIDS`。
3. 调用 `check_event_budget()` 估算事件量是否超过 ringbuf 预算。
4. 分配 `thread_states`。
5. 逐个解析 TID：
   - `strtol()` 解析正整数。
   - `read_tgid()` 从 `/proc/<tid>/status` 读取 TGID。
   - 检查重复 TID。
   - 分配固定 `slot`。
6. 注册 `SIGINT/SIGTERM`，把信号转换为 `stop=1`。
7. 调用 `load_kernel_symbols()` 加载内核符号。
8. 如果 libelf 初始化成功，调用 `load_user_symbols_for_targets()` 加载目标进程用户态符号。
9. 尝试提高 `RLIMIT_MEMLOCK`。
10. 打开四个日志文件。
11. 打开并加载 BPF skeleton。
12. 调用 `configure_targets()` 写入 `target_tids`。
13. 创建 ringbuf。
14. 附加 `sched_switch` 和 `sched_wakeup`。
15. 调用 `attach_samplers()` 给每个目标 TID 附加 onCPU perf event。
16. 进入持续轮询循环，直到收到停止信号或 ringbuf 出错。
17. cleanup 阶段释放 BPF/perf/ringbuf 资源，补尾段，输出 summary，关闭日志，释放内存。

## 12. 用户态符号解析设计

### 内核符号

`load_kernel_symbols()`：

1. 分配最多 `MAX_KERNEL_SYMBOLS` 个 `kernel_symbol`。
2. 打开 `/proc/kallsyms`。
3. 逐行读取 `addr type name`。
4. 跳过解析失败或地址为 0 的条目。
5. 保存地址和符号名。
6. 按地址排序。

`resolve_kernel_symbol()`：

1. 对排序后的 `kernel_symbols` 做二分。
2. 找到不大于 IP 的最近符号。
3. 输出符号名。
4. 找不到时返回 0，调用方会输出十六进制地址。

### 用户态符号

`load_user_symbols_for_targets()`：

1. 遍历所有目标线程。
2. 按 TGID 去重，避免同一进程重复加载。
3. 对每个 TGID 调用 `load_user_symbols_for_tgid()`。
4. 最后按地址排序 `user_symbols`。

`load_user_symbols_for_tgid()`：

1. 读取 `/proc/<tgid>/maps`。
2. 只处理可执行映射，即权限字符串第三位为 `x`。
3. 只处理有真实文件路径的映射。
4. 对每个映射调用 `load_elf_symbols(path, start, end, offset)`。

`load_elf_symbols()`：

1. 打开 ELF 文件。
2. 用 libelf 读取 ELF header。
3. 根据映射起点和 offset 计算 `load_bias`。
4. 遍历 section。
5. 只处理 `SHT_SYMTAB` 和 `SHT_DYNSYM`。
6. 调用 `load_symbols_from_section()`。

`load_symbols_from_section()`：

1. 读取符号表数据。
2. 遍历每个符号。
3. 只保留 `STT_FUNC` 且 `st_value != 0` 的函数符号。
4. ET_EXEC 使用原始 `sym.st_value`。
5. PIE/共享库使用 `load_bias + sym.st_value`。
6. 确保计算出的地址落在当前 executable mapping 范围内。
7. 调用 `add_user_symbol()` 保存地址、模块范围和符号名。

`resolve_user_symbol()`：

1. 对排序后的 `user_symbols` 做二分，找到不大于 IP 的最近符号。
2. 从该位置向前查找，直到符号地址离开该模块范围。
3. 如果 IP 落在符号的 `module_start/module_end` 内，则输出该符号名。
4. 找不到时返回 0，调用方输出十六进制地址。

## 13. 栈文本生成

### `resolve_stack()`

输入 `stack_snapshot`，输出二维字符串数组。

流程：

1. 读取 `snapshot->depth`，最多处理 `MAX_STACK_DEPTH`。
2. 如果是内核栈，优先调用 `resolve_kernel_symbol()`。
3. 如果是用户栈，优先调用 `resolve_user_symbol()`。
4. 无法解析时输出 `0x...`。
5. IP 为 0 时输出 `-`。

### `should_skip_kernel_frame()`

过滤 BPF tracepoint 和调度框架产生的非业务内核帧。

前缀过滤：

- `__pfx_`
- `__bpf_trace_`
- `bpf_trace_run`
- `bpf_prog_`
- `__traceiter_`
- `trace_event_raw_event_`
- `perf_trace_`

精确过滤：

- `schedule`
- `__schedule`
- `context_switch`
- `finish_task_switch`

### `format_stack_text()`

把 `stack_snapshot` 转为日志中的分号分隔文本：

1. 调用 `resolve_stack()`。
2. 内核栈跳过 `should_skip_kernel_frame()` 命中的帧。
3. 用 `;` 拼接剩余符号。
4. 文本过长时安全截断。

## 14. CALL 日志生成设计

### 调用栈来源

`build_sample_call_frames()` 生成 CALL 生命周期使用的栈帧：

1. 优先解析用户栈。
2. 用户栈有效时，把 BPF 返回的栈顺序反转成从栈底到栈顶。
3. 如果用户栈为空，解析内核栈。
4. 内核栈路径会过滤 tracepoint 和调度框架帧。
5. 若两者都无有效帧，本次样本不能生成 CALL。

### `handle_sample_event()`

处理一条 onCPU 样本：

1. 根据 TID 找到 `thread_state`。
2. 学习或校验 `task_start_time_ns`。
3. 如果任务身份变化，flush 当前观测栈。
4. 检查 `sample_seq` 是否连续；若断档，flush 并计入 `LOSS_SAMPLE_GAP`。
5. 生成完整用户栈文本和内核栈文本。
6. 调用 `build_sample_call_frames()` 得到本次调用栈。
7. 如果本次没有有效栈，flush 当前观测栈。
8. 与上一份活跃栈比较公共前缀：
   - 公共前缀帧继续活跃，更新 `last_cpu`、`samples` 和最近完整栈文本。
   - 旧栈中公共前缀之后的帧输出 `reason=exit complete=1`。
9. 对新出现的帧创建 `observed_frame`。
10. 更新 `observed.depth` 和 `last_sample_seq`。
11. 从栈顶到栈底输出当前活跃帧的 `reason=sample complete=0`。

### `record_call()`

实际输出一条 CALL 日志。

计算：

```text
cpu_dur = exit_cpu - frame->enter_cpu
```

跳过规则：

- `caller=<root>` 的根帧不输出。
- 对未完成帧，如果 `cpu_dur=0` 且 `samples<=1`，认为信息量太低，不输出。

输出字段：

- `tid`
- `ts`
- `reason`
- `caller`
- `callee`
- `depth`
- `cpu_at`
- `cpu_dur`
- `samples`
- `complete`
- `stack`
- `user_stack`
- `kernel_stack`

### `close_observed_stack()`

关闭当前线程全部活跃 CALL 帧。

使用场景：

- 样本断档。
- 当前样本没有有效栈。
- 目标身份变化。
- 监控退出。

`complete=1` 时输出 `reason=exit`；`complete=0` 时输出 `reason=flush`。

### `close_observed_stack_at_wait()`

线程切出 CPU 后，如果 WAIT 阻塞点用户栈显示已经进入明确等待 API，则用切出点栈关闭已经离开的 onCPU 栈帧。

逻辑：

1. 如果当前没有活跃 CALL 栈，返回。
2. 解析 offCPU 切出点用户栈，并反转为从栈底到栈顶。
3. 如果栈里没有 wait API token，返回。
4. 与当前活跃 CALL 栈比较公共前缀。
5. 公共帧更新 `last_cpu` 到切出时 CPU 时间。
6. 公共前缀之后的旧帧输出 `reason=exit complete=1`。
7. 保留公共前缀作为仍活跃帧。

这样可以减少线程进入等待 API 后，旧 CPU 调用帧迟迟不退出的问题。

## 15. WAIT 日志生成设计

### `handle_wait_event()`

处理一条 `offcpu_complete_event`：

1. 根据 TID 找到 `thread_state`。
2. 学习 `task_start_time_ns`。
3. 调用 `close_observed_stack_at_wait()`，用阻塞点栈辅助关闭 CALL 栈。
4. 累加 `offcpu_total`。
5. 累加 `runq_total`。
6. 如果没有 wakeup，累加 `incomplete_offcpu`。
7. 把用户栈和内核栈格式化成文本。
8. 如果 `runnable_wait` 为真，等待类型直接为 `SCHED`。
9. 否则调用 `classify_wait()` 根据阻塞点栈分类。
10. 把 `blocked_ns` 累加到对应 wait 类型。
11. 输出 `WAIT` 日志。

### 等待分类

WAIT 分类依赖阻塞点用户栈和内核栈中的函数名。原因是调度状态位只能说明线程是否 runnable 或 blocked，不能区分 futex 锁等待、IO 等待、sleep、poll 等具体原因。

`classify_wait()` 的优先级：

1. `LOCK`
2. `IO`
3. `SCHED`
4. `UNKNOWN`

`LOCK` token：

- `futex`
- `mutex`
- `rwsem`
- `rtmutex`
- `pthread_mutex`
- `pthread_rwlock`
- `lll_lock`

`IO` token：

- `io_schedule`
- `vfs_read`
- `vfs_write`
- `ksys_read`
- `ksys_write`
- `pipe_read`
- `pipe_write`
- `tcp_recvmsg`
- `tcp_sendmsg`
- `sock_recvmsg`
- `sock_sendmsg`
- `filemap_read`
- `submit_bio`
- `blk_mq_`

`SCHED` token：

- `nanosleep`
- `clock_nanosleep`
- `hrtimer_nanosleep`
- `common_nsleep`
- `schedule_timeout`
- `schedule_hrtimeout`
- `do_nanosleep`
- `poll`
- `select`
- `epoll`
- `sleep`
- `yield`

如果没有命中任何 token，分类为 `UNKNOWN`。

## 16. CPU 日志生成设计

### `handle_cpu_event()`

处理 `oncpu_slice_event`：

1. 根据 TID 找到 `thread_state`。
2. 更新 `task_start_time_ns`。
3. 更新 `cpu_total = event->thread_cpu_after_ns`。
4. 输出 `CPU` 日志。

日志字段：

- `tid`
- `cpu`
- `start`
- `end`
- `dur`
- `cpu_total`
- `complete=1`

退出时如果线程仍在 CPU 上，`account_open_oncpu_tail()` 会补一条 `complete=0` 的 CPU 尾段。

## 17. SUMMARY 和尾段处理

### 退出触发

程序持续运行，直到：

- 收到 `SIGINT`。
- 收到 `SIGTERM`。
- ringbuf poll 出错。

信号处理只设置全局 `stop=1`，主循环看到后进入 cleanup。

### cleanup 资源释放顺序

1. 销毁 perf event link 并关闭 perf fd。
2. 销毁 `sched_wakeup` link。
3. 销毁 `sched_switch` link。
4. drain ringbuf 中已经提交但未处理的事件。
5. 释放 ringbuf。
6. 补 CALL、CPU、offCPU 尾段。
7. 输出 `SUMMARY`。
8. 关闭日志。
9. 释放符号表和线程状态。
10. 销毁 BPF skeleton。

### `account_open_oncpu_tail()`

退出时读取 BPF `thread_records`：

1. 确认记录属于当前线程和任务身份。
2. 确认 `oncpu_active` 且 `on_start_ns` 有效。
3. 用用户态 `CLOCK_MONOTONIC` 估算 stop 时间。
4. 计算未闭合 CPU 尾段。
5. 输出 `type=CPU complete=0`。
6. 计入 `LOSS_ONCPU_TAIL_INCOMPLETE`。

### `account_open_offcpu_tail()`

退出时读取 BPF `offcpu_states`：

1. 确认有未闭合 offCPU 区间。
2. 确认 TID 和任务身份匹配。
3. 用用户态 `CLOCK_MONOTONIC` 估算 stop 时间。
4. 把 `stop - switch_out` 累加到 `incomplete_offcpu`。
5. 计入 `LOSS_OFFCPU_TAIL_INCOMPLETE`。

### `print_summary()`

输出每个目标线程的最终汇总：

1. 读取 BPF `loss_counters`。
2. 与用户态 `local_loss` 合并。
3. 汇总所有 loss 分项得到 `loss`。
4. 输出 CPU、offCPU、runqueue、各 WAIT 分类、incomplete_offcpu 和 loss 分项。

## 18. 日志文件和字段

程序在当前工作目录生成四个日志。

### `thread_cpu_monitor_cpu.log`

示例：

```text
type=CPU tid=123 cpu=4 start=100000 end=120000 dur=20000 cpu_total=900000 complete=1
```

`complete=0` 表示监控停止时补出来的未闭合 CPU 尾段。

### `thread_cpu_monitor_call.log`

示例：

```text
type=CALL tid=123 ts=150000 reason=sample caller=main callee=foo depth=3 cpu_at=950000 cpu_dur=50000 samples=5 complete=0 stack=__libc_start_main;main;foo user_stack=foo;main;__libc_start_main kernel_stack=
```

`reason`：

- `sample`：实时采样输出。
- `exit`：后续样本中该帧消失。
- `flush`：监控停止、采样断档、身份变化或无有效栈时强制关闭。

### `thread_cpu_monitor_wait.log`

示例：

```text
type=WAIT tid=123 out=120000 in=180000 offcpu=60000 blocked=40000 runq=20000 wait=LOCK user_stack=pthread_mutex_lock;foo;main kernel_stack=futex_wait;do_futex;sys_futex
```

字段：

- `out`：切出 CPU 时间。
- `in`：再次切入 CPU 时间。
- `offcpu`：总 offCPU 时间。
- `blocked`：唤醒前阻塞时间。
- `runq`：唤醒后等待 CPU 时间。
- `wait`：WAIT 分类。
- `user_stack/kernel_stack`：阻塞点栈。

### `thread_cpu_monitor_summary.log`

示例：

```text
type=SUMMARY tid=123 cpu_total=900000 offcpu_total=300000 runq_total=80000 lock_wait=120000 io_wait=50000 sched_wait=90000 unknown_wait=40000 incomplete_offcpu=10000 loss=0 loss_oncpu_ringbuf=0 loss_offcpu_ringbuf=0 loss_oncpu_user_stack=0 loss_oncpu_kernel_stack=0 loss_offcpu_user_stack=0 loss_offcpu_kernel_stack=0 loss_sample_gap=0 loss_oncpu_tail_incomplete=0 loss_offcpu_tail_incomplete=0
```

`SUMMARY` 用于快速判断这次采集是否完整，并让测试脚本校验明细求和是否一致。

## 19. 完整性设计

完整性信息分为 BPF 侧和用户态侧。

BPF 侧 loss：

- ringbuf 空间不足导致事件没有提交。
- `bpf_get_stack()` 返回负错误。
- offCPU 状态关闭时发现切出点栈没有完成拷贝。

用户态侧 loss：

- `sample_seq` 不连续。
- 退出时仍有未闭合 CALL/onCPU 状态。
- 退出时仍有未闭合 offCPU 状态。

不计为 loss 的情况：

- 内核栈为空但 `bpf_get_stack()` 没有返回负错误。
- 用户栈为空但可以用内核栈生成 CALL。
- 某些 WAIT 没有命中分类 token，被归为 `UNKNOWN`。

## 20. 测试设计

### `make test`

执行内容：

- 编译 BPF 对象。
- 生成 BPF skeleton。
- 编译用户态监控程序。
- 编译测试负载。
- 运行 `tools/test_check_log.sh`。
- 运行 `tools/test_args.sh`。

### `tools/check_log.awk`

基础一致性检查：

- `CPU`：`end - start == dur`。
- `CPU`：`complete` 只能是 `0` 或 `1`。
- `CPU`：`cpu_total` 不能倒退。
- `WAIT`：`in - out == offcpu`。
- `WAIT`：`blocked + runq == offcpu`。
- `WAIT`：必须包含 `user_stack` 和 `kernel_stack` 字段。
- `WAIT`：`wait` 只能是 `LOCK/IO/SCHED/UNKNOWN`。
- `CALL`：必须包含 `user_stack` 和 `kernel_stack` 字段。
- `CALL`：必须包含 `ts` 和 `cpu_at`。
- `CALL`：`reason` 只能是 `sample/exit/flush`。
- `CALL`：`reason` 和 `complete` 必须匹配。
- `CALL`：不能输出无信息量的未完成单样本零耗时记录。
- `SUMMARY`：必须存在。
- `SUMMARY`：CPU、offCPU、runqueue 和 WAIT 分类汇总必须与明细一致。

按环境变量增强检查：

- `REQUIRE_WAIT_COVERAGE=1`：要求 LOCK、IO、SCHED 都出现。
- `REQUIRE_DEEP_CALL_STABILITY=1`：要求深调用测试中观察到 `busy_leaf` 样本。
- `REQUIRE_ONCPU_KERNEL_STACK=1`：要求 CALL 中出现非空内核栈。
- `REQUIRE_CALL_SAMPLES=1`：要求存在实时 `reason=sample`。

### `tools/run_smoke.sh`

运行流程：

1. 编译项目。
2. 创建临时目录。
3. 启动指定测试负载。
4. 从测试负载输出中提取目标 TID。
5. 在临时目录中运行监控程序。
6. 用 `timeout 5s` 停止监控。
7. 允许监控退出码为 `0` 或 timeout 的 `124`。
8. 调用 `check_log.awk` 校验四个日志。

场景：

- `waits`：覆盖 LOCK、IO、SCHED WAIT 分类。
- `deep`：覆盖深用户态调用栈和实时 CALL 样本。
- `kernel`：覆盖 syscall/onCPU 内核栈采样。

## 21. 已知边界

- `CALL` 是采样估算，不是精确函数入口/返回追踪。
- `CALL cpu_dur` 是 inclusive CPU 时间，父子帧不能直接相加。
- WAIT 分类依赖符号解析和 token 规则，无法命中的等待会进入 `UNKNOWN`。
- 如果系统限制 `/proc/kallsyms` 或栈采集，部分内核符号或内核栈可能为空。
- 退出时补的 CPU/offCPU 尾段使用用户态 `CLOCK_MONOTONIC` 估算，与 BPF `bpf_ktime_get_ns()` 同源但仍属于退出时近似补偿。
- 当前实现持续监测，不按固定轮数自动停止；测试脚本通过 `timeout` 控制测试时长。
