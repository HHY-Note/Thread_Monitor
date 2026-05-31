# Thread CPU Monitor

Thread CPU Monitor 监测指定 Linux 线程，并实时输出三类日志：

1. `CPU`：线程何时运行在 CPU 上、运行在哪个 CPU、本次运行多久。
2. `CALL`：线程 onCPU 时采样用户栈和内核栈，只在栈帧退出时记录该函数的 CPU 持续时间。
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
./output/test
sudo ./output/thread_cpu_monitor <TID> [TID ...]
```

## 输出

程序在当前目录生成三个实时日志：

```text
thread_cpu_monitor_cpu.log
thread_cpu_monitor_call.log
thread_cpu_monitor_wait.log
```

`WAIT` 的栈是在线程切出 CPU 时采集的阻塞点栈。`CALL` 会分别跟踪用户栈和内核栈，输出从上一份栈中消失的函数及其 CPU 持续时间。
