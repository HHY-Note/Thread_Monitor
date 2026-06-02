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
sudo apt install clang llvm bpftool build-essential
```

项目已经在 `lib/` 内置新版本地依赖，Makefile 会优先使用：

```text
lib/include/       # 本地依赖头文件
lib/libbpf.a       # 可选，本地静态 libbpf
lib/libelf.a       # 可选，本地静态 libelf
lib/libz.a         # 可选，本地静态 zlib
lib/lib*.so*       # 可选，本地动态库，运行时由 rpath 优先查找
```

当前内置版本为 `libbpf 1.7.0`、`libelf 0.195`、`zlib 1.3.2`。静态本地链接要求 `libbpf.a`、`libelf.a`、`libz.a` 三个文件同时存在；默认构建不会静默退回系统旧库。如果确实要使用系统库，需要显式执行：

```bash
make USE_SYSTEM_DEPS=1
```

运行需要 root 或等价能力。

## 构建

```bash
make
make test
```

构建产物分布：

```text
output/generated/  # vmlinux.h 和 thread_cpu_monitor.skel.h
output/obj/        # .o 和 .bpf.o 中间文件
output/bin/        # thread_cpu_monitor 和 test
```

`vmlinux.h` 是从目标机器内核 BTF 生成的内核类型头文件，供 BPF C 程序编译使用。`thread_cpu_monitor.skel.h` 是由 BPF 对象生成的 libbpf skeleton，供用户态加载器访问 BPF 程序和 map。

换机器后重新生成本机 BTF 头：

```bash
make clean-generated
make
```

## 运行

```bash
./output/bin/test
sudo ./output/bin/thread_cpu_monitor <TID> [TID ...]
```

## 输出

程序在当前目录生成三个实时日志：

```text
thread_cpu_monitor_cpu.log
thread_cpu_monitor_call.log
thread_cpu_monitor_wait.log
```

`WAIT` 的栈是在线程切出 CPU 时采集的阻塞点栈。`CALL` 会分别跟踪用户栈和内核栈，输出从上一份栈中消失的函数及其 CPU 持续时间。
