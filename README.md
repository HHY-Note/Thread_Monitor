# Thread Monitor

本项目包含两个 eBPF 监测模块：

1. `thread_cpu_monitor`：监测指定 Linux 线程的 CPU 运行、调用栈和等待情况。
2. `memory_monitor`：监测指定 Linux 线程所属进程的内存使用情况、目标线程上下文中的页分配事件，以及系统级页面回收和写回状态。

## Thread CPU Monitor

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

## CPU 模块构建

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

## CPU 模块运行

```bash
./output/bin/test
sudo ./output/bin/thread_cpu_monitor <TID> [TID ...]
```

## CPU 模块输出

程序在当前目录生成三个实时日志：

```text
thread_cpu_monitor_cpu.log
thread_cpu_monitor_call.log
thread_cpu_monitor_wait.log
```

`WAIT` 的栈是在线程切出 CPU 时采集的阻塞点栈。`CALL` 会分别跟踪用户栈和内核栈，输出从上一份栈中消失的函数及其 CPU 持续时间。

## Memory Monitor

Memory Monitor 面向一个或多个目标 TID：

```bash
sudo ./output/bin/memory_monitor <TID> [TID ...]
```

它包含四类内存监测能力：

1. `MEM_RT_STAT`：每秒输出目标线程所属进程的内存使用情况。
2. `MEM_ALLOC_EVENT`：目标线程每完成一次 `__alloc_pages` 页分配，就立即写入一条分配事件日志。
3. `MEM_RT_FAULT`：每秒输出目标线程上下文中的缺页次数、频率、类型和处理总耗时。
4. `MEM_RT_RECLAIM`：每秒输出系统级页面回收、脏页和写回状态。

### 内存模块构建

内存模块使用独立 Makefile：

```bash
make -f Makefile.memory memory memory-test
```

构建产物：

```text
output/bin/memory_monitor  # 内存监测程序
output/bin/test_memory     # 双线程内存负载
```

### 内存模块运行

先启动测试负载：

```bash
./output/bin/test_memory
```

测试程序会打印可监测的线程 ID：

```text
TID: 4704
TID: 4705
```

再启动内存监测：

```bash
sudo ./output/bin/memory_monitor 4704 4705
```

程序需要 root 或等价 BPF 能力，否则加载 BPF 时可能出现 `EPERM` 或 `RLIMIT_MEMLOCK` 相关错误。

### 内存模块输出

`MEM_RT_STAT` 输出到终端，表示目标 TID 所属进程的内存快照：

```text
type=MEM_RT_STAT tid=<tid> tgid=<tgid> \
vmsize_kb=<n> rss_kb=<n> rss_delta_kb=<n> mem_pct_x100=<n> \
rss_anon_kb=<n> rss_file_kb=<n> rss_shmem_kb=<n> \
vmdata_kb=<n> vmstk_kb=<n> vmpte_kb=<n> vmswap_kb=<n> \
private_clean_kb=<n> private_dirty_kb=<n> shared_clean_kb=<n> shared_dirty_kb=<n>
```

`MEM_ALLOC_EVENT` 写入当前目录的 `memory_monitor_alloc.log`，表示目标线程上下文中的单次页分配完成事件：

```text
type=MEM_ALLOC_EVENT tid=<tid> tgid=<tgid> ts_ns=<n> cpu=<n> \
gfp_flags=0x<n> preferred_nid=<n> order=<n> pages=<n> \
success=<0|1> alloc_fail=<0|1> duration_ns=<n> \
huge=<0|1> huge_pages=<n> \
zone_free_pages=<n> zone_low_pages=<n> zone_high_pages=<n>
```

BPF 使用 `target_tids` map 过滤目标线程，只有命令行传入的 TID 进入并完成 `__alloc_pages` 时才会写入该日志。

`MEM_RT_FAULT` 输出到终端，表示目标线程在本采样周期内进入 `handle_mm_fault` 的缺页处理统计：

```text
type=MEM_RT_FAULT tid=<tid> tgid=<tgid> faults=<n> fault_rate_x100=<n> \
minor=<n> major=<n> read=<n> write=<n> instruction=<n> \
anon=<n> file=<n> cow=<n> oom=<n> sigbus=<n> sigsegv=<n> \
duration_total_ns=<n>
```

缺页统计完全来自 eBPF，复用 `target_tids` 过滤目标线程。`fault_rate_x100` 表示每秒缺页次数乘以 100，例如 `1234` 表示 `12.34 faults/s`。`duration_total_ns` 是本采样周期内所有被统计缺页在 `handle_mm_fault` 中的处理总耗时。

`MEM_RT_RECLAIM` 输出到终端，表示系统级页面回收、脏页和写回进度：

```text
type=MEM_RT_RECLAIM \
pgscan_kswapd=<delta> pgscan_direct=<delta> \
pgsteal_kswapd=<delta> pgsteal_direct=<delta> \
dirty_pages=<n> writeback_pages=<n> dirtied=<delta> written=<delta>
```

该部分来自 `/proc/vmstat`，是系统级指标，不归因到单个线程。

### 内存模块验证

```bash
tools/run_memory_smoke.sh
```

该脚本会构建内存模块，启动 `test_memory`，运行 `memory_monitor`，并检查：

- 终端输出包含 `MEM_RT_STAT`、`MEM_RT_FAULT` 和 `MEM_RT_RECLAIM`。
- 终端不再输出旧的 `MEM_RT_ALLOC`。
- `memory_monitor_alloc.log` 中存在目标 TID 触发的 `MEM_ALLOC_EVENT`。
