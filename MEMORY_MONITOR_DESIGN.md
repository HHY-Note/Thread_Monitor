# Thread Memory Monitor 详细设计文档

## 1. 设计目标

`memory_monitor` 面向一个或多个 Linux 线程 ID 进行内存监测：

```text
memory_monitor TID [TID ...]
```

程序实现四部分功能：

1. 进程内存统计：终端每秒输出目标线程所属进程的虚拟内存、物理内存 RSS、内存占比、RSS 页面类型、私有/共享页面、私有数据段、页表、用户栈和 Swap。
2. 内存分配监测：任一目标 TID 在线程上下文中完成一次 `__alloc_pages` 页分配，立即向 `memory_monitor_alloc.log` 写入一条分配事件日志；该部分不输出到终端。
3. 缺页处理监测：任一目标 TID 进入 `handle_mm_fault` 时，由 eBPF 累计缺页次数、频率、类型和处理总耗时；终端每秒输出 `MEM_RT_FAULT`。
4. 内存回收和写回监测：终端每秒输出系统页面扫描、页面回收、脏页数量、正在写回页数量、累计变脏和累计写回进度。

## 2. 总体方案

内存监测分成用户态周期采样和 eBPF 分配事件两条路径。

用户态负责稳定、低成本、进程级或系统级的数据：

```text
/proc/<tid>/status        # 读取 TID 所属 Tgid
/proc/<tgid>/status       # 读取进程 VmSize、VmRSS、VmData、VmPTE、VmStk 等字段
/proc/<tgid>/smaps_rollup # 读取 Private_* 和 Shared_* 汇总
/proc/meminfo             # 读取 MemTotal，计算内存利用率
/proc/zoneinfo            # 汇总 zone free/low/high 水位
/proc/vmstat              # 读取页面扫描、回收、脏页和写回字段
```

eBPF 负责目标线程上下文中的页分配完成事件和缺页处理统计：

```text
fentry/__alloc_pages
fexit/__alloc_pages
fentry/handle_mm_fault
fexit/handle_mm_fault
```

`fentry` 先用 `target_tids` 哈希表判断当前 TID 是否是目标线程；匹配后只记录进入页分配函数的时间。`fexit` 再次确认当前 TID 是目标线程，直接使用 `fexit` 参数中的 order、gfp 标志和 preferred_nid，读取返回值，判断成功或失败，并计算耗时、页数和大块页分配情况，然后通过 ring buffer 立即发送给用户态写日志。

缺页路径同样复用 `target_tids` 过滤目标线程。`handle_mm_fault` 入口只保存开始时间、fault flags 和 `vma->vm_file` 是否存在；返回时根据 `vm_fault_t` 结果累计 minor/major、COW 和错误类型，根据 fault flags 累计读/写/取指类型，并累计处理总耗时。用户态每秒读取 BPF 累计值，和上一轮快照求差后输出本采样周期的 `MEM_RT_FAULT`。

## 3. 线程与进程关系

命令行参数是 TID。程序会读取 `/proc/<tid>/status` 的 `Tgid` 字段，得到该线程所属进程，用于第一类进程内存统计。

```text
TID -> /proc/<tid>/status:Tgid -> TGID
TGID -> /proc/<tgid>/status + /proc/<tgid>/smaps_rollup -> 进程内存统计
TID -> eBPF target_tids -> __alloc_pages -> ring buffer -> memory_monitor_alloc.log
TID -> eBPF target_tids -> handle_mm_fault -> fault_stats map -> MEM_RT_FAULT
```

因此：

- `MEM_RT_STAT` 是进程级内存统计，但按用户传入的 TID 输出，并带上 `tgid`。
- `MEM_ALLOC_EVENT` 是目标 TID 的内存分配完成事件，记录实际触发该次分配的 `tid/tgid`，写入日志文件。
- `MEM_RT_FAULT` 是目标 TID 的缺页处理统计，统计口径是进入 `handle_mm_fault` 的次数和结果。
- `MEM_RT_RECLAIM` 是系统级回收/写回统计，每个采样周期只在终端输出一行。

同一个进程内的多个 TID 会看到相同的 `MEM_RT_STAT` 内存字段，这是 Linux 进程地址空间共享决定的；但 `MEM_ALLOC_EVENT` 和 `MEM_RT_FAULT` 只记录实际命中 `target_tids` 的目标 TID。

## 4. 共享数据结构

共享头文件：`include/memory_monitor.h`。

### 常量

```c
#define DEFAULT_MEM_INTERVAL_MS 1000
#define NSEC_PER_SEC            1000000000ULL
#define BIG_ALLOC_ORDER         9
#define MAX_TARGET_TIDS         1024
#define MEMORY_ALLOC_RINGBUF_BYTES (16 * 1024 * 1024)
#define MEMORY_MAX_INFLIGHT_ALLOCS 65536
#define MEMORY_MAX_INFLIGHT_FAULTS 65536
```

- `DEFAULT_MEM_INTERVAL_MS`：用户态采样周期，当前为 1 秒。
- `BIG_ALLOC_ORDER`：大块页阈值，`order >= 9` 约等于一次分配 2MB 或更多基础页。
- `MEMORY_ALLOC_RINGBUF_BYTES`：BPF 到用户态的分配事件队列大小。
- `MEMORY_MAX_INFLIGHT_ALLOCS`：正在进行中的分配入口状态上限。
- `MEMORY_MAX_INFLIGHT_FAULTS`：正在进行中的缺页处理入口状态上限。

### memory_alloc_event

```c
struct memory_alloc_event {
    unsigned int tid;
    unsigned int tgid;
    unsigned int cpu;
    unsigned int order;
    int preferred_nid;
    unsigned int gfp_flags;
    unsigned int flags;
    unsigned long long timestamp_ns;
    unsigned long long duration_ns;
    unsigned long long pages;
};
```

该结构是一条单次分配完成事件：

- `tid/tgid`：实际触发本次页分配的线程和进程。
- `cpu`：事件发生所在 CPU。
- `order/pages`：本次分配的阶数和基础页数量。
- `preferred_nid/gfp_flags`：`__alloc_pages` 参数。
- `flags`：成功和大块页标志。
- `timestamp_ns/duration_ns`：完成时间和本次分配耗时。

### memory_fault_stats

```c
struct memory_fault_stats {
    unsigned long long total;
    unsigned long long minor;
    unsigned long long major;
    unsigned long long read;
    unsigned long long write;
    unsigned long long instruction;
    unsigned long long anon;
    unsigned long long file;
    unsigned long long cow;
    unsigned long long oom;
    unsigned long long sigbus;
    unsigned long long sigsegv;
    unsigned long long duration_total_ns;
};
```

该结构是 BPF 按目标 TID 保存的累计缺页统计。用户态每秒读取当前累计值，并和上一轮快照求差，得到本采样周期内的 `MEM_RT_FAULT` 输出。

## 5. eBPF 设计

eBPF 文件：`bpf/memory_monitor.bpf.c`。

### inflight_allocs map

### target_tids map

```text
type  = BPF_MAP_TYPE_HASH
key   = unsigned int TID
value = unsigned char
```

用户态把每个命令行 TID 写入该 map。BPF 在 `__alloc_pages` 和 `handle_mm_fault` 的入口/返回程序中都通过该 map 过滤非目标线程。

### inflight_allocs map

```text
type  = BPF_MAP_TYPE_HASH
key   = unsigned int TID
value = struct alloc_start
```

用于在 `fentry/__alloc_pages` 和 `fexit/__alloc_pages` 之间保存中间状态。

### alloc_events map

```text
type = BPF_MAP_TYPE_RINGBUF
```

用于把每一次分配完成事件立即发送到用户态。

### inflight_faults map

```text
type  = BPF_MAP_TYPE_HASH
key   = unsigned long long pid_tgid
value = struct fault_start
```

用于在 `fentry/handle_mm_fault` 和 `fexit/handle_mm_fault` 之间保存缺页处理开始时间、fault flags 和映射类型上下文。

### fault_stats map

```text
type  = BPF_MAP_TYPE_HASH
key   = unsigned int TID
value = struct memory_fault_stats
```

用于保存目标 TID 的累计缺页统计。BPF 懒创建记录，用户态周期读取并求增量。

### BPF 事件流程

`alloc_pages_enter`：

1. 读取当前 TID。
2. 查询 `target_tids`，过滤非目标线程。
3. 记录当前时间 `start_ns`。
4. 写入 `inflight_allocs[tid]`。

`alloc_pages_exit`：

1. 读取当前 TID/TGID。
2. 查询 `target_tids`，过滤非目标线程。
3. 查询 `inflight_allocs[tid]`，没有入口状态则退出。
4. 直接使用 `fexit` 参数里的 `order`、`preferred_nid` 和 `gfp`。
5. 计算 `duration = now - start_ns`。
6. 计算 `pages = 1 << order`。
7. 根据返回的 `struct page *page` 判断成功或失败。
8. 如果 `order >= BIG_ALLOC_ORDER`，标记大块页分配。
9. 向 `alloc_events` ring buffer 提交一条 `memory_alloc_event`。
10. 删除 `inflight_allocs[tid]`。

### BPF 缺页流程

`mm_fault_enter`：

1. 读取当前 TID。
2. 查询 `target_tids`，过滤非目标线程。
3. 记录当前时间 `start_ns`。
4. 记录 `handle_mm_fault` 的 fault flags。
5. 读取 `vma->vm_file`，判断本次缺页位于匿名映射还是文件映射。
6. 写入 `inflight_faults[pid_tgid]`。

`mm_fault_exit`：

1. 读取当前 TID。
2. 查询 `target_tids`，过滤非目标线程。
3. 查询 `inflight_faults[pid_tgid]`，没有入口状态则退出。
4. 计算 `duration = now - start_ns`。
5. 查找或创建 `fault_stats[tid]`。
6. 根据 `ret & VM_FAULT_MAJOR` 累计 major；非 major 且非 OOM/SIGBUS/SIGSEGV 累计 minor。
7. 根据 fault flags 累计 read/write/instruction。
8. 根据入口保存的 `vma->vm_file` 状态累计 anon/file。
9. 根据返回值累计 cow、oom、sigbus、sigsegv。
10. 累加 `duration_total_ns`。
11. 删除 `inflight_faults[pid_tgid]`。

## 6. 用户态设计

用户态文件：`src/memory_monitor.c`。

启动流程：

1. 检查参数数量，要求至少一个 TID，最多 `MAX_TARGET_TIDS` 个。
2. 逐个解析 TID，读取每个 TID 的 TGID 和初始进程内存快照。
3. 打开 `memory_monitor_alloc.log`。
4. 打开并加载 BPF skeleton。
5. 将所有目标 TID 写入 BPF `target_tids` 过滤 map。
6. 创建 `alloc_events` ring buffer。
7. 附加 `fentry/__alloc_pages`、`fexit/__alloc_pages`、`fentry/handle_mm_fault` 和 `fexit/handle_mm_fault`。
8. 读取初始系统内存快照。
9. 进入主循环。

主循环同时做两件事：

- 未到 1 秒采样时间时，调用 `ring_buffer__poll()` 等待分配事件；每收到一条事件就立刻写入 `memory_monitor_alloc.log`。
- 到达采样时间时，读取 `/proc` 快照，终端输出所有目标 TID 的 `MEM_RT_STAT`，读取 BPF `fault_stats` 并输出 `MEM_RT_FAULT`，再输出一行 `MEM_RT_RECLAIM`。

## 7. 输出字段

### 终端：MEM_RT_STAT

```text
type=MEM_RT_STAT tid=<tid> tgid=<tgid> \
vmsize_kb=<n> rss_kb=<n> rss_delta_kb=<n> mem_pct_x100=<n> \
rss_anon_kb=<n> rss_file_kb=<n> rss_shmem_kb=<n> \
vmdata_kb=<n> vmstk_kb=<n> vmpte_kb=<n> vmswap_kb=<n> \
private_clean_kb=<n> private_dirty_kb=<n> shared_clean_kb=<n> shared_dirty_kb=<n>
```

`mem_pct_x100 = rss_kb * 10000 / MemTotal`。例如 `123` 表示 `1.23%`。

### 日志：MEM_ALLOC_EVENT

写入当前工作目录下的 `memory_monitor_alloc.log`：

```text
type=MEM_ALLOC_EVENT tid=<tid> tgid=<tgid> ts_ns=<n> cpu=<n> \
gfp_flags=0x<n> preferred_nid=<n> order=<n> pages=<n> \
success=<0|1> alloc_fail=<0|1> duration_ns=<n> \
huge=<0|1> huge_pages=<n> \
zone_free_pages=<n> zone_low_pages=<n> zone_high_pages=<n>
```

`zone_free_pages/zone_low_pages/zone_high_pages` 是用户态最近一次 `/proc/zoneinfo` 周期采样值，用于给分配事件附带系统水位背景。

### 终端：MEM_RT_FAULT

```text
type=MEM_RT_FAULT tid=<tid> tgid=<tgid> faults=<n> fault_rate_x100=<n> \
minor=<n> major=<n> read=<n> write=<n> instruction=<n> \
anon=<n> file=<n> cow=<n> oom=<n> sigbus=<n> sigsegv=<n> \
duration_total_ns=<n>
```

- `faults`：本采样周期内目标 TID 进入 `handle_mm_fault` 的次数。
- `fault_rate_x100`：每秒缺页次数乘以 100，例如 `1234` 表示 `12.34 faults/s`。
- `minor/major`：缺页处理结果类型。major 由 `VM_FAULT_MAJOR` 标志判断；minor 为非 major 且非 OOM/SIGBUS/SIGSEGV。
- `read/write/instruction`：由 fault flags 判断的访问类型。
- `anon/file`：由 `vma->vm_file` 是否存在判断的映射类型。
- `cow`：返回值包含 `VM_FAULT_DONE_COW` 的次数。
- `oom/sigbus/sigsegv`：缺页处理返回对应错误结果的次数。
- `duration_total_ns`：本采样周期内所有被统计缺页在 `handle_mm_fault` 中的处理总耗时。

### 终端：MEM_RT_RECLAIM

```text
type=MEM_RT_RECLAIM \
pgscan_kswapd=<delta> pgscan_direct=<delta> \
pgsteal_kswapd=<delta> pgsteal_direct=<delta> \
dirty_pages=<n> writeback_pages=<n> dirtied=<delta> written=<delta>
```

回收和写回字段是系统级指标，因此每个采样周期只输出一次。

## 8. 构建与验证

构建：

```bash
make -f Makefile.memory memory memory-test
```

验证：

```bash
tools/run_memory_smoke.sh
```

验证脚本会启动两个线程的内存测试负载，并将两个 TID 传给 `memory_monitor`。期望终端输出包含 `MEM_RT_STAT`、`MEM_RT_FAULT` 和 `MEM_RT_RECLAIM`，且不包含 `MEM_RT_ALLOC`；同时 `memory_monitor_alloc.log` 中应包含这两个目标 TID 触发的 `MEM_ALLOC_EVENT`。

## 9. 限制

- 进程内存统计是进程级数据，同一进程的多个线程会输出相同的进程内存字段。
- 分配事件只记录目标 TID 上下文中的 `__alloc_pages`，日志中的 `tid/tgid` 表示实际触发该次分配的线程和进程。
- 缺页统计只记录目标 TID 上下文中的 `handle_mm_fault`，不统计同进程内未传入的其他线程。
- 分配事件日志中的 zone 水位是最近一次用户态周期采样值，不是内核分配完成瞬间逐字段读取的精确快照。
- 回收和写回统计来自 `/proc/vmstat`，是系统级指标，不归因到单个线程。
- 当前不额外输出单次缺页事件日志，也不区分 `do_user_addr_fault` 的 VMA lock 快路径和 mmap_lock 慢路径。
