# Thread CPU Monitor 设计文档

## 1. 目标

本项目用于监测一个或多个指定 Linux 线程的 onCPU/offCPU 行为，并把四类信息拆分到独立日志中：

1. 线程在 CPU 上运行的具体时间点、CPU 编号和持续时间。
2. 线程 onCPU 时的用户栈和内核栈采样，实时输出调用关系和累计 CPU 持续时间。
3. 线程离开 CPU 的时间点、再次运行时间点、offCPU 总时长，以及 blocked/runqueue 拆分。
4. 线程等待类型、等待时阻塞点用户栈、等待时阻塞点内核栈和等待时长。

这里的 onCPU 调用关系来自固定频率采样，不是函数入口/返回指令级 hook。因此 `CALL` 的持续时间是采样估算的 inclusive CPU 时间；`WAIT` 的时长来自调度事件，表示 offCPU 等待时间。

## 2. 总体架构

系统分为 eBPF 采集层和用户态处理层。

eBPF 采集层位于 [bpf/thread_cpu_monitor.bpf.c](bpf/thread_cpu_monitor.bpf.c)：

- `tp_btf/sched_switch`：关闭切出线程的 onCPU 时间片，开启切入线程的 onCPU 时间片；同时为切出线程记录 offCPU 起点和阻塞点栈。
- `tp_btf/sched_wakeup`：记录阻塞线程被唤醒的时间，用于拆分 blocked 和 runqueue 等待。
- `perf_event`：按 `DEFAULT_SAMPLE_HZ` 对目标线程 onCPU 栈采样，同时捕获用户栈和内核栈。

用户态处理层位于 [src/thread_cpu_monitor.c](src/thread_cpu_monitor.c)：

- 配置目标 TID 和固定状态槽位。
- 加载 BPF skeleton，附加 tracepoint 和 perf event。
- 读取 ringbuf 事件。
- 解析 `/proc/kallsyms`、目标进程 maps 和 ELF 符号。
- 维护 onCPU 采样栈生命周期，并实时输出 `CALL`。
- 对 offCPU 阻塞栈分类为 `LOCK`、`IO`、`SCHED`、`UNKNOWN`。
- 输出拆分日志和最终完整性汇总。

## 3. BPF Map 和事件协议

共享协议定义在 [include/thread_cpu_monitor.h](include/thread_cpu_monitor.h)。

主要 map：

- `target_tids`：hash，key 为 TID，value 为 `target_value`，保存 TGID、槽位和线程启动时间范围。
- `thread_records`：array，key 为目标槽位，value 为 `thread_cpu_record`，保存 onCPU 状态、累计 CPU 时间和采样序号。
- `offcpu_states`：array，key 为目标槽位，value 为 `offcpu_state`，保存未闭合的 offCPU 区间和切出点栈。
- `stack_scratch`：per-CPU array，用于 offCPU 切出时暂存用户栈和内核栈，避免大栈快照放到 BPF 栈上。
- `events`：ringbuf，传输 CPU、CALL 采样源事件和 WAIT 源事件。
- `loss_counters`：array，按目标槽位保存各类完整性计数。

ringbuf 事件：

- `oncpu_slice_event`：线程切出 CPU 时发送，字段包含 `start_ns`、`end_ns`、`duration_ns`、`cpu`、`thread_cpu_after_ns`。监控停止时若目标线程仍在 CPU 上，用户态会补一条 `complete=0` 的 CPU 尾段。
- `oncpu_sample_event`：perf 采样时发送，字段包含 `sample_thread_cpu_ns`、`user_stack`、`kernel_stack`。
- `offcpu_complete_event`：线程再次切入 CPU 时发送，字段包含 `switch_out_ns`、`switch_in_ns`、`offcpu_ns`、`blocked_ns`、`runqueue_wait_ns`、阻塞点用户栈和内核栈。

## 4. 时间语义

所有内核时间点使用 `bpf_ktime_get_ns()` 单调时钟。

onCPU 时间片：

- `start`：线程被调度上 CPU 的时间。
- `end`：线程被调度下 CPU 的时间。
- `dur = end - start`。
- `cpu_total`：该线程已完成 onCPU 时间片的累计 CPU 时间。

onCPU 栈采样：

- perf event 只在目标线程 onCPU 时触发。
- 采样点线程 CPU 时间为：

```text
sample_thread_cpu_ns = record.oncpu_ns + (sample_ts - record.on_start_ns)
```

`CALL cpu_dur` 表示某个观测栈帧从首次采样出现到当前样本或退出样本之间的线程 CPU 时间差。

offCPU 等待：

- `out`：线程切出 CPU 的时间。
- `in`：线程再次切入 CPU 的时间。
- `offcpu = in - out`。
- 若观测到 `sched_wakeup`，`blocked = wakeup - out`，`runq = in - wakeup`。
- 若切出时线程仍为 runnable，记为纯 runqueue 等待：`blocked=0`，`runq=offcpu`。
- 若缺少 wakeup，保守记为 `blocked=offcpu`，`runq=0`，并在 summary 中增加 incomplete 相关计数。

## 5. onCPU CALL 设计

`CALL` 日志不是最后聚合结果，而是实时观测流。每个有效 onCPU 样本都会输出当前活跃栈帧：

```text
type=CALL tid=... ts=... reason=sample caller=... callee=... depth=...
cpu_at=... cpu_dur=... samples=... complete=0
stack=... user_stack=... kernel_stack=...
```

字段含义：

- `ts`：本次样本的单调时间点。
- `reason=sample`：采样点实时输出，函数未必退出。
- `reason=exit`：某个栈帧在后续样本中消失，认为该采样观测生命周期结束。
- `reason=flush`：监控停止、样本断档或目标身份变化时强制输出未闭合栈帧。
- `cpu_at`：本次样本或退出点对应的线程累计 CPU 时间。
- `cpu_dur`：当前栈帧从首次观测到 `cpu_at` 的 CPU 持续时间。
- `samples`：该栈帧连续被观测到的样本数量。
- `complete=1`：栈帧正常退出。
- `complete=0`：实时样本或强制 flush。
- `stack`：从栈底到当前 `callee` 的调用路径。
- `user_stack`：本次样本完整用户栈。
- `kernel_stack`：本次样本完整内核栈；纯用户态采样点可能为空。

调用关系优先由用户栈生成。若用户栈为空但内核栈有效，则退化为内核栈生成调用关系。这样 syscall 内长期消耗 CPU 的场景也会实时输出内核调用栈。

## 6. offCPU WAIT 设计

offCPU 栈在目标线程切出 CPU 时立即捕获，因为切出点就是阻塞点。完整等待时长只能在线程再次切入 CPU 后计算，因此 `WAIT` 行在切入时输出。

`WAIT` 是自包含日志，每条等待事件都直接打印阻塞点栈：

```text
type=WAIT tid=... out=... in=... offcpu=...
blocked=... runq=...
wait=LOCK user_stack=... kernel_stack=...
```

等待分类规则在用户态根据阻塞点用户栈和内核栈符号完成：

- `LOCK`：包含 futex、mutex、rwsem、rtmutex、pthread lock 等符号。
- `IO`：包含 vfs read/write、pipe、socket、filemap、block IO 等符号。
- `SCHED`：runnable 切出、nanosleep、poll/select/epoll/sleep/yield 等调度等待。
- `UNKNOWN`：没有命中上述规则。

## 7. 日志文件

程序在当前目录生成四个业务日志：

- `thread_cpu_monitor_cpu.log`：onCPU 时间片。
- `thread_cpu_monitor_call.log`：onCPU 调用栈实时采样记录。
- `thread_cpu_monitor_wait.log`：offCPU 等待事件，直接包含阻塞点用户栈和内核栈。
- `thread_cpu_monitor_summary.log`：最终汇总和完整性计数。

示例：

```text
type=CPU tid=123 cpu=4 start=100000 end=120000 dur=20000 cpu_total=900000 complete=1
type=CALL tid=123 ts=150000 reason=sample caller=main callee=foo depth=3 cpu_at=950000 cpu_dur=50000 samples=5 complete=0 stack=__libc_start_main;main;foo user_stack=foo;main;__libc_start_main kernel_stack=
type=WAIT tid=123 out=120000 in=180000 offcpu=60000 blocked=40000 runq=20000 wait=LOCK user_stack=pthread_mutex_lock;foo;main kernel_stack=futex_wait;do_futex;sys_futex
type=SUMMARY tid=123 cpu_total=900000 offcpu_total=300000 runq_total=80000 lock_wait=120000 io_wait=50000 sched_wait=90000 unknown_wait=40000 incomplete_offcpu=10000 loss=0 loss_oncpu_ringbuf=0 loss_offcpu_ringbuf=0 loss_oncpu_user_stack=0 loss_oncpu_kernel_stack=0 loss_offcpu_user_stack=0 loss_offcpu_kernel_stack=0 loss_sample_gap=0 loss_oncpu_tail_incomplete=0 loss_offcpu_tail_incomplete=0
```

## 8. 完整性和 loss

`SUMMARY loss` 是所有完整性计数总和，后续字段给出分项：

- `loss_oncpu_ringbuf`：onCPU 事件提交 ringbuf 失败。
- `loss_offcpu_ringbuf`：offCPU 事件提交 ringbuf 失败。
- `loss_oncpu_user_stack`：onCPU 用户栈采集错误。
- `loss_oncpu_kernel_stack`：onCPU 内核栈采集错误。
- `loss_offcpu_user_stack`：offCPU 用户栈采集错误。
- `loss_offcpu_kernel_stack`：offCPU 内核栈采集错误。
- `loss_sample_gap`：用户态发现 onCPU 采样序号断档。
- `loss_oncpu_tail_incomplete`：监控停止时仍有未闭合 onCPU 栈帧。
- `loss_offcpu_tail_incomplete`：监控停止时仍有未闭合 offCPU 区间。
空栈不算 loss。比如纯用户态 CPU 样本的 `kernel_stack=` 为空是正常结果；只有 `bpf_get_stack()` 返回负错误时才计入栈采集 loss。

## 9. 测试设计

测试入口：

- `make test`：编译程序和测试负载，运行日志检查脚本和参数检查脚本。
- `sudo tools/run_smoke.sh waits`：覆盖 CPU、WAIT、LOCK、IO、SCHED、WAIT 阻塞栈。
- `sudo tools/run_smoke.sh deep`：覆盖长时间用户态深调用栈实时 `CALL reason=sample`。
- `sudo tools/run_smoke.sh kernel`：覆盖 syscall/onCPU 内核栈，要求 `CALL kernel_stack` 非空。

`tools/check_log.awk` 会检查：

- CPU 时间片 `end - start == dur`。
- WAIT `in - out == offcpu`，`blocked + runq == offcpu`。
- WAIT 行必须包含 `user_stack` 和 `kernel_stack`。
- CALL 行必须包含 `reason`、`cpu_dur`、`user_stack`、`kernel_stack`。
- smoke 场景按需要求 WAIT 覆盖、实时 CALL sample、onCPU 内核栈。
- SUMMARY 与 CPU/WAIT 明细求和一致。

最近一次验证结果：

```text
make test                         passed
sudo tools/run_smoke.sh waits     errors 0, LOCK/IO/SCHED covered
sudo tools/run_smoke.sh kernel    errors 0, CALL kernel_stack covered
sudo tools/run_smoke.sh deep      errors 0, realtime CALL samples covered
```

## 10. 已知边界

- `CALL` 是固定频率采样估算，不是精确函数 return probe。
- `cpu_dur` 是 inclusive CPU 时间，父子帧时间不能直接相加。
- 线程一直运行到监控停止时，最后一批 CALL 会以 `reason=flush complete=0` 输出，并计入 `loss_oncpu_tail_incomplete`。
- `WAIT` 的阻塞栈在切出 CPU 时捕获，但日志在再次切入 CPU 时输出，因为只有切入时才能知道完整等待时长。
- 内核栈是否为空取决于采样点是否位于内核路径，以及内核是否允许栈采集和符号解析。
