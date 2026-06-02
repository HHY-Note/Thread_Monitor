# Thread CPU Monitor 设计文档

## 1. 设计目标

Thread CPU Monitor 用来长期实时监测指定 Linux 线程的运行情况。当前项目只保留最核心的实时能力：

- `CPU`：记录目标线程每一段已经完成的 onCPU 时间片。
- `CALL`：在线程 onCPU 时周期性采样用户栈和内核栈，只在栈帧退出时输出该函数的 CPU 持续时间。
- `WAIT`：记录目标线程每一段已经完成的 offCPU 等待，拆分 blocked/runqueue 时间，并按阻塞点栈分类等待原因。

当前实现不生成退出汇总，不维护采集完整性统计，不处理 TID 复用保护。设计假设是：用户传入的目标线程在监测期间持续存在，监测程序像后台观察器一样长期运行，只输出实时事件。

## 2. 总体框架

项目由三部分组成：

- `include/thread_cpu_monitor.h`：BPF 和用户态共享的数据协议，包括事件类型、状态位、栈快照、线程状态和 ring buffer 事件结构。
- `bpf/thread_cpu_monitor.bpf.c`：运行在内核中的 eBPF 程序，负责过滤目标线程、维护 onCPU/offCPU 状态、采集栈、向用户态发送事件。
- `src/thread_cpu_monitor.c`：用户态加载器和事件处理器，负责解析参数、加载符号、配置 BPF map、附加 tracepoint/perf event、消费 ring buffer 并写日志。

构建相关目录：

```text
lib/               # 可选的项目内本地依赖库和头文件
output/generated/  # vmlinux.h 和 thread_cpu_monitor.skel.h
output/obj/        # 用户态对象文件和 BPF 对象文件
output/bin/        # 最终可执行程序和测试程序
```

`vmlinux.h` 是从目标机器 `/sys/kernel/btf/vmlinux` 生成的内核类型头文件；`thread_cpu_monitor.skel.h` 是由 BPF 对象生成的 libbpf skeleton，供用户态加载 BPF 程序、访问 map 和 attach 程序使用。

整体数据流如下：

```text
命令行 TID
  -> 用户态检查 /proc/<tid> 是否存在
  -> 用户态加载内核符号和目标线程用户态符号
  -> 用户态加载 BPF skeleton
  -> 用户态写入 target_tids 和 thread_records
  -> 用户态附加 sched_switch、sched_wakeup、per-thread task-clock perf_event
  -> BPF 在调度事件和采样事件中按 TID 过滤目标线程
  -> BPF 维护 thread_record，并通过 ring buffer 发送 CPU/CALL/WAIT 事件
  -> 用户态解析事件中的地址栈，写入三个实时日志文件
```

日志文件固定为：

```text
thread_cpu_monitor_cpu.log
thread_cpu_monitor_call.log
thread_cpu_monitor_wait.log
```

## 3. 共享协议设计


### 常量

- `MAX_TARGET_TIDS`：一次最多监控的目标线程数量。
- `MAX_STACK_DEPTH`：一次用户栈或内核栈最多保存的调用帧数量。
- `DEFAULT_SAMPLE_HZ`：CALL 采样频率，当前为 500Hz。
- `MONITOR_RINGBUF_BYTES`：BPF 到用户态 ring buffer 大小。
- `SCRATCH_USER` / `SCRATCH_KERNEL`：per-CPU 临时栈 map 中用户栈和内核栈的槽位。

### 事件类型

- `EVENT_ONCPU_SLICE`：目标线程完成一段 onCPU 运行后发送。
- `EVENT_ONCPU_SAMPLE`：目标线程 onCPU 采样时发送。
- `EVENT_OFFCPU_COMPLETE`：目标线程完成一段 offCPU 等待后发送。

### 状态位

- `THREAD_F_ONCPU`：目标线程当前处于 onCPU 状态。
- `THREAD_F_WAKEUP_SEEN`：当前 offCPU 区间已经观察到 `sched_wakeup`。
- `THREAD_F_RUNNABLE_WAIT`：线程切出 CPU 时仍然 runnable，这段 offCPU 视为 runqueue wait。

### 核心结构

`monitor_event_header` 是所有 ring buffer 事件的公共头。用户态先读取 `type`，再按具体事件结构解释后续字段。
`stack_snapshot` 保存 BPF 采集到的原始指令地址：

```text
depth = 有效 IP 数量
ips   = 原始 IP 数组
```

`thread_record` 是 BPF 为每个目标线程保存的实时状态：

- `flags`：当前状态位。
- `on_start_ns`：当前 onCPU 区间开始时间。
- `oncpu_ns`：已经完成的 onCPU 累计时间。
- `switch_out_ns`：当前 offCPU 区间开始时间。
- `wakeup_ns`：当前 offCPU 区间中的唤醒时间。
- `offcpu_user_stack`：线程切出 CPU 时采集的用户态阻塞点栈。
- `offcpu_kernel_stack`：线程切出 CPU 时采集的内核态阻塞点栈。

事件结构分三类：

- `oncpu_slice_event`：携带 CPU 时间片的开始时间、结束时间由事件头时间戳表示、运行 CPU、累计 CPU 时间。
- `oncpu_sample_event`：携带采样点累计 CPU 时间、用户栈、内核栈。
- `offcpu_complete_event`：携带切出时间、唤醒时间、WAIT 状态位、阻塞点用户栈和内核栈。

## 4. BPF Map 设计

BPF 程序只保留四个 map。

### target_tids

```text
type  = BPF_MAP_TYPE_HASH
key   = unsigned int TID
value = unsigned char，固定写入 1
```

作用是目标线程白名单。BPF 在 `sched_switch`、`sched_wakeup`、`perf_event` 中先通过当前 task 的 TID 查询这个 map，查到才继续处理。

### thread_records

```text
type  = BPF_MAP_TYPE_HASH
key   = unsigned int TID
value = struct thread_record
```

保存每个目标线程的实时状态。CPU、WAIT 和 CALL 都依赖这里的状态。

### stack_scratch

```text
type  = BPF_MAP_TYPE_PERCPU_ARRAY
key   = SCRATCH_USER 或 SCRATCH_KERNEL
value = struct stack_snapshot
```

采集 offCPU 阻塞点栈时使用的临时缓冲。`stack_snapshot` 内部包含较大的 IP 数组，直接放在 BPF 栈上不合适，所以先写到 per-CPU map，再复制到 `thread_record`。

### events

```text
type = BPF_MAP_TYPE_RINGBUF
size = MONITOR_RINGBUF_BYTES
```

BPF 向用户态发送实时事件。CPU、CALL、WAIT 都通过这个 ring buffer 输出。

## 5. BPF 实现方案

### 目标线程匹配

`match_target_task()` 从 `task_struct` 读取 `pid` 字段作为 TID，然后查询 `target_tids`：

```text
task->pid -> tid
target_tids[tid] exists ? target : ignore
```


### 栈采集

`capture_stack()` 负责采集用户栈或内核栈：

- flags 为 `BPF_F_USER_STACK` 时采集用户栈。
- flags 为 `0` 时采集内核栈。
- `bpf_get_stack()` 返回字节数，BPF 再换算成 IP 数量写入 `depth`。
- 每次采集前先清空 `stack_snapshot`，避免失败后保留旧地址。

### sched_switch

`sched_switch` 是 CPU 和 WAIT 状态机的主入口。

当 `prev` 是目标线程：

1. 查找 `thread_records[prev_tid]`。
2. 调用 `close_oncpu_slice()` 关闭当前 onCPU 区间。
3. 调用 `start_offcpu_interval()` 打开新的 offCPU 区间。
4. 如果 `preempt` 为真或 `prev_state == 0`，说明线程切出时仍 runnable，这段 offCPU 被标记为 runqueue wait。

当 `next` 是目标线程：

1. 查找 `thread_records[next_tid]`。
2. 调用 `close_offcpu_interval()` 关闭上一次 offCPU 区间，并发送 WAIT 事件。
3. 设置 `on_start_ns = now`，并置位 `THREAD_F_ONCPU`，打开新的 onCPU 区间。

### CPU 事件生成

`close_oncpu_slice()` 在目标线程切出 CPU 时执行：

```text
duration = now - record->on_start_ns
record->oncpu_ns += duration
record->flags &= ~THREAD_F_ONCPU
发送 oncpu_slice_event
```

事件发送后，用户态写入 `thread_cpu_monitor_cpu.log`。

### offCPU 区间开始

`start_offcpu_interval()` 在线程切出 CPU 时执行：

1. 清理上一段 WAIT 状态位。
2. 记录 `switch_out_ns = now`。
3. 如果是 runnable wait，则设置 `THREAD_F_WAKEUP_SEEN | THREAD_F_RUNNABLE_WAIT`。
4. 清空旧的 offCPU 栈。
5. 用 `stack_scratch` 分别采集用户栈和内核栈。
6. 把采集结果复制到 `thread_record`。

这一步不立即发送 WAIT 事件，因为完整 WAIT 区间必须等线程再次切入 CPU 后才能知道结束时间。

### sched_wakeup

`sched_wakeup` 用来记录 blocked 阶段结束的时间：

```text
如果目标线程当前有打开的 offCPU 区间
并且还没记录过 wakeup
则 record->wakeup_ns = now
```

后续用户态会用 `wakeup_ns` 把 offCPU 拆成 blocked 和 runqueue 两段。

### offCPU 区间结束

`close_offcpu_interval()` 在线程再次切入 CPU 时执行：

1. 检查 `switch_out_ns` 是否存在。
2. 从 `thread_record` 取出 flags、switch_out、wakeup、阻塞点栈。
3. 发送 `offcpu_complete_event`。
4. 清空 `switch_out_ns`，表示当前没有打开的 WAIT 区间。

### CALL 采样

用户态为每个目标 TID 创建 per-thread `PERF_COUNT_SW_TASK_CLOCK` perf event，采样周期为：

```text
NSEC_PER_SEC / DEFAULT_SAMPLE_HZ
```

perf event 触发 BPF 程序 `sample_oncpu_stack()`：

1. 获取当前 task。
2. 判断当前 task 是否是目标 TID。
3. 检查 `THREAD_F_ONCPU` 和 `on_start_ns`，只在线程真实 onCPU 时采样。
4. 计算采样点累计 CPU 时间：

```text
sample_thread_cpu_ns = record->oncpu_ns + (now - record->on_start_ns)
```

5. 同时采集用户栈和内核栈。
6. 发送 `oncpu_sample_event`。

## 6. 用户态实现方案

### 启动流程

`main()` 保持最小流程：

1. 解析命令行 TID。
2. 检查 `/proc/<tid>` 是否存在。
3. 加载内核符号。
4. 初始化 libelf，并加载目标线程用户态符号。
5. 打开三个日志文件。
6. 加载 BPF skeleton。
7. 写入目标 TID 和初始 `thread_record`。
8. 创建 ring buffer。
9. 附加 `sched_switch` 和 `sched_wakeup`。
10. 为每个目标 TID 附加 task-clock perf event。
11. 无限轮询 ring buffer。

### 目标 TID 管理

用户态只保存一个简单数组：

```text
target_tid_list = int[]
target_tid_count = 数量
```


### 符号加载

用户态负责把 BPF 事件中的原始 IP 地址解析成可读符号。

内核符号：

- 从 `/proc/kallsyms` 读取。
- 保存为 `kernel_symbol { addr, name }`。
- 按地址排序。
- 解析时找不大于目标 IP 的最近符号。

用户态符号：

- 读取 `/proc/<tid>/maps`。
- 只处理有执行权限且路径是普通文件的映射。
- 打开 ELF 文件。
- 扫描 `SHT_SYMTAB` 和 `SHT_DYNSYM`。
- 只保留 `STT_FUNC` 函数符号。
- 对 PIE/共享库用 `load_bias = mapping_start - mapping_offset` 换算运行时地址。
- 保存为 `user_symbol { addr, module_start, module_end, name }`。
- 按地址排序。
- 解析时先二分找候选符号，再确认 IP 位于同一个映射范围内。

如果符号解析失败，日志里保留十六进制地址。

### ring buffer 分发

用户态 ring buffer 回调 `handle_bpf_event()` 先读取公共事件头：

```text
header->type
```

然后按事件类型分发：

- `EVENT_ONCPU_SLICE` -> `handle_cpu_event()`
- `EVENT_ONCPU_SAMPLE` -> `handle_sample_event()`
- `EVENT_OFFCPU_COMPLETE` -> `handle_wait_event()`

每个事件处理前都会检查 `data_sz`，避免按错误结构读取不完整事件。

## 7. CPU 日志实现

用户态收到 `oncpu_slice_event` 后计算：

```text
end = header.timestamp_ns
dur = end - start_ns
```

然后输出：

```text
type=CPU tid=<tid> cpu=<cpu> start=<start_ns> end=<end_ns> dur=<duration> cpu_total=<total>
```

这里的 `cpu_total` 来自 BPF 中的 `record->oncpu_ns`，表示已经完成的 onCPU 累计时间。

## 8. CALL 日志实现

用户态收到 `oncpu_sample_event` 后会同时处理用户栈和内核栈。BPF 不比较历史栈，历史状态只放在用户态。

每个目标线程在用户态保存两份 `call_stack_state`：

```text
USER   = 用户栈状态
KERNEL = 内核栈状态
```

每份状态只保存必要信息：

```text
valid          = 是否已经有上一份栈
depth          = 上一份栈深度
frames[]       = 上一份栈，方向为 caller -> callee
enter_cpu_ns[] = 每一层函数第一次出现在栈上时的线程累计 CPU 时间
```

处理步骤：

1. `build_call_frames()` 把单个栈转换成 caller 到 callee 的方向。
2. 用户栈调用 `update_call_state(..., "USER", ...)`。
3. 内核栈调用 `update_call_state(..., "KERNEL", ...)`。
4. `update_call_state()` 比较上一份栈和当前栈的相同前缀。
5. 上一份栈中不再出现在当前栈里的帧视为退出。
6. 对每个退出帧输出一条 CALL 日志。
7. 当前栈中新出现的帧记录当前 `sample_thread_cpu_ns` 作为进入时间。

CALL 日志格式：

```text
type=CALL source=<USER|KERNEL> tid=<tid> ts=<timestamp> depth=<depth> func=<function> cpu_dur=<duration> stack=<caller;...;function>
```

- `source`：区分用户栈和内核栈。
- `depth`：退出函数在调用栈中的层级，1 表示最外层 caller。
- `func`：本次从栈上消失的函数。
- `cpu_dur`：该函数从进入到退出期间消耗的线程累计 CPU 时间。
- `stack`：该函数退出前所属的调用链。

这个实现只在栈帧退出时输出，因此相同栈连续采样不会重复刷日志。持续时间来自线程累计 CPU 时间，不包含 offCPU 等待时间。用户栈和内核栈独立比较，因此用户栈不变但内核栈变化时，仍然会产生 `source=KERNEL` 的 CALL 记录。

内核栈会过滤掉采集框架和调度框架自身的噪声帧，例如 BPF trace、tracepoint、`schedule`、`context_switch` 等。

## 9. WAIT 日志实现

WAIT 的时间拆分在用户态完成。

收到 `offcpu_complete_event` 后：

```text
switch_in = header.timestamp_ns
offcpu = switch_in - switch_out
```

如果事件带有 `THREAD_F_RUNNABLE_WAIT`：

```text
blocked = 0
runq = offcpu
wait = SCHED
```

如果观察到 wakeup：

```text
blocked = wakeup_ns - switch_out_ns
runq = switch_in - wakeup_ns
```

如果没有 wakeup：

```text
blocked = offcpu
runq = 0
```

WAIT 日志格式：

```text
type=WAIT tid=<tid> out=<switch_out> in=<switch_in> offcpu=<offcpu> blocked=<blocked> runq=<runq> wait=<type> user_stack=<stack> kernel_stack=<stack>
```

等待类型由阻塞点用户栈和内核栈共同分类：

- `LOCK`：命中 `futex`、`mutex`、`rwsem`、`pthread_mutex` 等。
- `IO`：命中 `read/write`、pipe、socket、block IO 等。
- `SCHED`：命中 `nanosleep`、`poll`、`select`、`epoll`、`yield` 等。
- `UNKNOWN`：没有命中以上规则。

## 10. 测试方案

当前保留一个综合测试程序 `test.c`。它启动后打印 PID 和 TID，然后主线程循环制造以下场景：

- 普通 onCPU 计算：验证 CPU 时间片日志。
- 深用户态调用链：`deep_level_1 -> deep_level_2 -> deep_level_3 -> deep_level_4 -> deep_busy_leaf`，验证 `source=USER` 的 CALL。
- 内核态 CPU 路径：通过 `/dev/urandom` 大块 `read` 让线程在内核态消耗 CPU，验证 `source=KERNEL` 的 CALL。
- `nanosleep`：验证 `SCHED` WAIT。
- `pthread_mutex_lock`：后台线程周期性持有互斥锁，验证 `LOCK` WAIT。
- 管道 `read`：后台线程周期性写管道，验证 `IO` WAIT。
