# Thread CPU Monitor

Thread CPU Monitor 当前只实现线程 onCPU/offCPU 时间监测：

1. 线程 onCPU 时间：记录线程上 CPU 的时间点、下 CPU 的时间点、所在 CPU、本次运行时长和累计运行时长。
2. 线程 offCPU 时间：记录线程下 CPU 的时间点、再次上 CPU 的时间点、本次等待时长和累计等待时长。

本阶段不包含调用栈采样、等待类型识别或其他扩展功能。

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

采集系统中所有线程：

```bash
sudo ./.output/thread_cpu_monitor
```

只采集一个或多个指定线程：

```bash
sudo ./.output/thread_cpu_monitor <TID> [TID ...]
```

## 输出说明

程序周期性输出 `THREAD CPU TIME`：

- `TGID`：线程所属进程 ID。
- `TID`：具体线程 ID。
- `ON_TOTAL`：线程累计 onCPU 时间，单位 ms。
- `OFF_TOTAL`：线程累计 offCPU 时间，单位 ms。
- `ON_START_NS` / `ON_END_NS` / `ON_DUR`：最近一次 onCPU 片段的开始时间、结束时间和持续时间。
- `OFF_START_NS` / `OFF_END_NS` / `OFF_DUR`：最近一次 offCPU 片段的开始时间、结束时间和持续时间。
- `ON#` / `OFF#`：已记录的 onCPU/offCPU 片段次数。

程序同时会在当前目录生成：

```text
thread_cpu_events.log
```

该文件保存目标线程每一次调度片段：

```text
ONCPU tgid=1000 tid=1001 cpu=1 start_ns=... end_ns=... duration_ns=...
OFFCPU tgid=1000 tid=1001 cpu=1 start_ns=... end_ns=... duration_ns=...
```
