# Thread CPU Monitor 设计

## 目标

当前实现只保留长期实时监测需要的三类输出：

- `CPU`：完成的 onCPU 时间片。
- `CALL`：onCPU 栈采样产生的调用关系。
- `WAIT`：完成的 offCPU 等待区间。

程序按长期运行模型只输出实时完成或实时观测到的事件。

## 数据流

```text
TID 参数
  -> 用户态读取 /proc/<tid>/stat 的启动时间窗口
  -> 写入 BPF target_tids
  -> 用户态为每个 TID 初始化 thread_records[tid]
  -> BPF 在 sched_switch / sched_wakeup / task-clock perf_event 中匹配目标线程
  -> BPF 通过 ringbuf 发送 CPU / CALL / WAIT 事件
  -> 用户态解析符号并写入三个实时日志
```

## 共享结构

`include/thread_cpu_monitor.h` 只保留 BPF 和用户态都需要的协议结构。

- `target_value`：目标 TID 的启动时间窗口和 BPF 学到的精确启动时间，用于避免 TID 复用误采。
- `monitor_event_header`：三类 ringbuf 事件的公共头，包含类型、TID 和事件时间戳。
- `stack_snapshot`：BPF 采集到的一份栈地址数组。
- `thread_record`：BPF 每目标线程运行状态，key 直接使用 TID。
- `oncpu_slice_event`：完成的 CPU 时间片事件。
- `oncpu_sample_event`：onCPU 栈采样事件。
- `offcpu_complete_event`：完成的 WAIT 区间事件。

`monitor_event_header` 不能删除，因为用户态需要先读公共头才能判断 ringbuf 事件类型。`stack_snapshot` 也不能删除，因为用户栈和内核栈都需要同一种有界地址数组。

## BPF 状态

`target_tids`：

```text
key   = TID
value = target_value
```

`thread_records`：

```text
key   = TID
value = thread_record
```

用户态先初始化这两个 map。BPF 匹配目标线程后，用 TID 直接读取 `thread_record`，不再维护额外 slot。

## CPU

`sched_switch` 中：

- 目标线程作为 `next` 切入 CPU 时，记录 `on_start_ns`，设置 `THREAD_F_ONCPU`。
- 目标线程作为 `prev` 切出 CPU 时，计算本次 onCPU 时间，累加到 `record->oncpu_ns`，发送 `oncpu_slice_event`。

用户态根据事件头时间戳和 `start_ns` 计算 `dur`，写入 `thread_cpu_monitor_cpu.log`。

## CALL

用户态为每个 TID 打开 per-thread `PERF_COUNT_SW_TASK_CLOCK`，默认 500Hz。

BPF perf event 程序只在线程处于 `THREAD_F_ONCPU` 时采样：

- 当前线程 CPU 时间。
- 用户栈。
- 内核栈。

用户态优先用用户栈构造调用链；用户栈为空时退化为内核栈。每个样本直接输出相邻 caller/callee。

## WAIT

WAIT 由 `sched_switch` 和 `sched_wakeup` 配合：

- 目标线程切出 CPU 时，记录 `switch_out_ns` 和阻塞点栈。
- 如果切出时线程仍 runnable，则标记为 runqueue 等待。
- `sched_wakeup` 记录 `wakeup_ns`。
- 目标线程下次切入 CPU 时，发送 `offcpu_complete_event`。

用户态计算：

```text
offcpu = switch_in - switch_out
blocked = wakeup - switch_out
runq = switch_in - wakeup
```

如果没有 wakeup，`blocked=offcpu, runq=0`。如果是 runnable wait，`blocked=0, runq=offcpu`。

等待类型由阻塞点栈中的符号分类：

- `LOCK`：futex、mutex、rwsem、pthread_mutex 等。
- `IO`：read/write、pipe、socket、block IO 等。
- `SCHED`：nanosleep、poll、select、epoll、yield 等。
- `UNKNOWN`：未命中以上规则。

## 用户态结构

`src/thread_cpu_monitor.c` 里的结构只服务实时处理：

- `thread_state`：目标 TID、TGID 和实时 CPU 总量。
- `kernel_symbol` / `user_symbol`：地址到符号名解析。

没有汇总结构，也没有采集完整性统计结构。
