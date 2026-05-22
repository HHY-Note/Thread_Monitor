# Thread CPU Monitor

Thread CPU Monitor 当前实现指定线程的 CPU 运行、固定频率 onCPU 栈采样、runqueue 等待和 offCPU 等待分类：

1. `CPU`：记录线程上 CPU、下 CPU、所在 CPU、本次运行时长和累计 CPU 时间。
2. `CALL`：按固定频率采集 onCPU 用户栈和内核栈，实时记录调用关系和累计 CPU 持续时间。
3. `WAIT`：记录线程 offCPU 等待、blocked 时间、runqueue 等待、等待类型和本次阻塞栈。
4. `SUMMARY`：结束时输出每个线程的 CPU、等待和采集完整性汇总。

## 目录结构

```text
thread_cpu_monitor/
├── README.md
├── Makefile
├── include/
│   └── thread_cpu_monitor.h
├── bpf/
│   └── thread_cpu_monitor.bpf.c
└── src/
    └── thread_cpu_monitor.c
```

## 依赖

需要 Linux 5.8+，并且目标机器需要提供 `/sys/kernel/btf/vmlinux`。程序使用 `tp_btf/sched_switch`。

构建依赖：

```bash
sudo apt install clang llvm bpftool libbpf-dev libelf-dev zlib1g-dev build-essential
```

运行需要 root 或等价能力，通常直接使用 `sudo`。

## 构建

```bash
cd thread_cpu_monitor
make
make test
```

换到另一台机器时，重新构建即可生成该机器对应的 `vmlinux.h`：

```bash
make clean-generated
make
```

`Makefile` 会执行：

```bash
bpftool btf dump file /sys/kernel/btf/vmlinux format c > .output/vmlinux.h
```

## 运行

启动测试程序：

```bash
./.output/test
```

测试程序启动后会打印 `TID`，监控这个 TID：

```bash
sudo ./.output/thread_cpu_monitor <TID>
```

只采集一个或多个指定线程：

```bash
sudo ./.output/thread_cpu_monitor <TID> [TID ...]
```

## 输出说明

详细实现设计见 [DESIGN.md](DESIGN.md)。

程序在当前目录生成四个业务日志：

```text
thread_cpu_monitor_cpu.log
thread_cpu_monitor_call.log
thread_cpu_monitor_wait.log
thread_cpu_monitor_summary.log
```

每个文件仍保留 `type` 字段，时间字段使用纳秒原始值：

```text
type=CPU tid=123 cpu=4 start=100000 end=120000 dur=20000 cpu_total=900000 complete=1
type=CALL tid=123 ts=150000 reason=sample caller=main callee=foo depth=3 cpu_at=950000 cpu_dur=50000 samples=5 complete=0 stack=__libc_start_main;main;foo user_stack=foo;main;__libc_start_main kernel_stack=
type=WAIT tid=123 out=120000 in=180000 offcpu=60000 blocked=40000 runq=20000 wait=LOCK user_stack=pthread_mutex_lock;foo;main kernel_stack=futex_wait;do_futex;sys_futex
type=SUMMARY tid=123 cpu_total=900000 offcpu_total=300000 runq_total=80000 lock_wait=120000 io_wait=50000 sched_wait=90000 unknown_wait=40000 incomplete_offcpu=10000 loss=0 loss_oncpu_ringbuf=0 loss_offcpu_ringbuf=0 loss_oncpu_user_stack=0 loss_oncpu_kernel_stack=0 loss_offcpu_user_stack=0 loss_offcpu_kernel_stack=0 loss_sample_gap=0 loss_oncpu_tail_incomplete=0 loss_offcpu_tail_incomplete=0
```

`WAIT` 行中的 `user_stack` 和 `kernel_stack` 是线程切出 CPU、进入等待时捕获到的阻塞点栈，日志本身即可看懂一次等待。

`CALL` 是基于 onCPU 栈采样的估算结果：调用关系优先用用户栈判断，用户栈为空但内核栈有效时会退化为内核栈判断；`user_stack` 和 `kernel_stack` 保留最近一次样本的完整用户栈和内核栈。每个有效 onCPU 样本都会对当前活跃调用帧写出 `reason=sample` 的实时记录，`cpu_dur` 表示该帧从首次观测到当前样本之间的线程 CPU 时间；当栈帧消失时再写出 `reason=exit complete=1`，监控停止或采样中断时写出 `reason=flush complete=0`。`CALL` 记录 onCPU 执行时间，`WAIT` 记录 offCPU 等待时间；同一个 syscall 符号可能同时出现在二者中，但时间语义不同。

`SUMMARY` 中的 `loss` 是所有完整性计数的总和，后续 `loss_*` 字段给出分项原因。空内核栈用空字符串表示，不算丢失；只有 ringbuf 提交失败、栈采集错误、采样序号断档、退出时仍未闭合的尾段等情况会计入 `loss`。
