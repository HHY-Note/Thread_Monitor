# Thread CPU Monitor

Thread CPU Monitor 监测指定 Linux 线程，并实时输出三类日志：

1. `CPU`：线程何时运行在 CPU 上、运行在哪个 CPU、本次运行多久。
2. `CALL`：线程 onCPU 时按固定频率采样用户栈和内核栈，记录调用关系和累计 CPU 时间。
3. `WAIT`：线程 offCPU 等待、blocked/runqueue 拆分、等待类型和阻塞点栈。

项目不再生成结束汇总日志，适合长期运行的实时监测场景。

## 依赖

需要 Linux 5.8+，目标机器需要提供 `/sys/kernel/btf/vmlinux`。程序使用 `tp_btf/sched_switch`。

构建依赖：

```bash
sudo apt install clang llvm bpftool libbpf-dev libelf-dev zlib1g-dev build-essential
```

运行需要 root 或等价能力。

## 构建

```bash
make
make test
```

换机器后重新生成本机 BTF 头：

```bash
make clean-generated
make
```

## 运行

```bash
./.output/test
sudo ./.output/thread_cpu_monitor <TID> [TID ...]
```

## 输出

程序在当前目录生成三个实时日志：

```text
thread_cpu_monitor_cpu.log
thread_cpu_monitor_call.log
thread_cpu_monitor_wait.log
```

示例：

```text
type=CPU tid=123 cpu=4 start=100000 end=120000 dur=20000 cpu_total=900000
type=CALL tid=123 ts=150000 caller=main callee=foo depth=2 cpu_at=950000 user_stack=foo;main;__libc_start_main kernel_stack=
type=WAIT tid=123 out=120000 in=180000 offcpu=60000 blocked=40000 runq=20000 wait=LOCK user_stack=pthread_mutex_lock;foo;main kernel_stack=futex_wait;do_futex;sys_futex
```

`WAIT` 的栈是在线程切出 CPU 时采集的阻塞点栈。`CALL` 会分别输出用户栈和内核栈中的相邻 caller/callee。
