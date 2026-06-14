# Thread Memory Monitor 详细设计文档

## 1. 设计目标

`memory_monitor` 面向一个或多个 Linux 线程 ID 进行内存监测：

```text
memory_monitor TID [TID ...]
```

程序只实现三部分功能：

1. 进程内存统计：输出目标线程所属进程的虚拟内存、物理内存 RSS、内存占比、RSS 页面类型、私有/共享页面、私有数据段、页表、用户栈和 Swap。
2. 内存分配监测：输出目标线程上下文中触发的页分配次数、页数、失败次数、平均/最大分配延迟、大块页分配情况，并附带系统内存管理区 free/low/high 水位。
3. 内存回收和写回监测：输出系统页面扫描、页面回收、脏页数量、正在写回页数量、累计变脏和累计写回进度。

不实现缺页中断监测，不写详情日志，不采集调用栈，不使用 ring buffer，不输出额外事件。

## 2. 总体方案

内存监测分成用户态周期采样和 eBPF 分配事件统计两条路径。

用户态负责稳定、低成本、进程级或系统级的数据：

```text
/proc/<tid>/status       # 读取 TID 所属 Tgid
/proc/<tgid>/status      # 读取进程 VmSize、VmRSS、VmData、VmPTE、VmStk 等字段
/proc/<tgid>/smaps_rollup # 读取 Private_* 和 Shared_* 汇总
/proc/meminfo            # 读取 MemTotal，计算内存利用率
/proc/zoneinfo           # 汇总 zone free/low/high 水位
/proc/vmstat             # 读取页面扫描、回收、脏页和写回字段
```

eBPF 只负责 `/proc` 无法按目标线程提供的页分配事件：

```text
fentry/__alloc_pages
fexit/__alloc_pages
```

`fentry` 记录目标线程进入页分配函数的时间和 order；`fexit` 读取返回值，判断成功或失败，并计算耗时、页数和大块页分配情况。

## 3. 线程与进程关系

命令行参数是 TID。程序会先读取 `/proc/<tid>/status` 的 `Tgid` 字段，得到该线程所属进程。

```text
TID -> /proc/<tid>/status:Tgid -> TGID
TGID -> /proc/<tgid>/status + /proc/<tgid>/smaps_rollup -> 进程内存统计
TID -> eBPF target_tids/counters -> 线程上下文内存分配统计
```

因此：

- `MEM_RT_STAT` 是进程级内存统计，但按 TID 输出，并带上 `tgid`。
- `MEM_RT_ALLOC` 是目标 TID 当前线程上下文中的页分配统计。
- `MEM_RT_RECLAIM` 是系统级回收/写回统计，每个采样周期只输出一行。

同一个进程内的多个 TID 会看到相同的 `MEM_RT_STAT` 内存字段，这是 Linux 进程地址空间共享决定的；但它们的 `MEM_RT_ALLOC` 计数相互独立。

## 4. 共享数据结构

共享头文件：`include/memory_monitor.h`。

### 常量

```c
#define DEFAULT_MEM_INTERVAL_MS 1000
#define NSEC_PER_SEC            1000000000ULL
#define BIG_ALLOC_ORDER         9
#define MAX_TARGET_TIDS         1024
```

- `DEFAULT_MEM_INTERVAL_MS`：用户态采样周期，当前为 1 秒。
- `NSEC_PER_SEC`：纳秒换算常量。
- `BIG_ALLOC_ORDER`：大块页阈值，`order >= 9` 约等于一次分配 2MB 或更多基础页。
- `MAX_TARGET_TIDS`：一次最多监测的目标线程数。

### memory_counters

```c
struct memory_counters {
    unsigned long long alloc_events;
    unsigned long long alloc_pages;
    unsigned long long alloc_fail_events;
    unsigned long long alloc_total_ns;
    unsigned long long alloc_max_ns;
    unsigned long long huge_alloc_events;
    unsigned long long huge_alloc_pages;
};
```

字段含义：

- `alloc_events`：成功页分配次数。
- `alloc_pages`：成功分配的基础页数量。
- `alloc_fail_events`：页分配失败次数。
- `alloc_total_ns`：页分配累计耗时。
- `alloc_max_ns`：监测启动以来最大单次分配耗时。
- `huge_alloc_events`：大块页分配次数。
- `huge_alloc_pages`：大块页分配的基础页数量。

该结构只保存累计值。用户态每轮采样读取累计值，并用当前值减上一轮值，得到当前周期的增量。

## 5. eBPF 设计

eBPF 文件：`bpf/memory_monitor.bpf.c`。

### alloc_start

```c
struct alloc_start {
    unsigned long long start_ns;
    unsigned int order;
};
```

该结构只存在于 BPF 程序内部，用于保存 `__alloc_pages` 入口状态：

- `start_ns`：进入分配函数时的内核单调时间。
- `order`：页分配阶数，用于计算基础页数量。

### target_tids map

```text
type  = BPF_MAP_TYPE_HASH
key   = unsigned int TID
value = unsigned char
```

用户态把每个目标 TID 写入该 map，BPF 通过它判断当前线程是否需要统计。

### counters map

```text
type  = BPF_MAP_TYPE_PERCPU_HASH
key   = unsigned int TID
value = struct memory_counters
```

每个目标 TID 对应一份 per-CPU 计数。使用 per-CPU map 可以避免多个 CPU 同时更新同一个计数值造成竞争。用户态读取时把所有 CPU 的 value 求和。

### inflight_allocs map

```text
type  = BPF_MAP_TYPE_HASH
key   = unsigned int TID
value = struct alloc_start
```

用于在 `fentry/__alloc_pages` 和 `fexit/__alloc_pages` 之间保存中间状态。

### BPF 事件流程

`alloc_pages_enter`：

1. 读取当前 TID。
2. 查询 `target_tids`，过滤非目标线程。
3. 记录当前时间 `start_ns` 和分配 `order`。
4. 写入 `inflight_allocs[tid]`。

`alloc_pages_exit`：

1. 读取当前 TID。
2. 查询 `target_tids`，过滤非目标线程。
3. 查询 `inflight_allocs[tid]`，没有入口状态则退出。
4. 查询 `counters[tid]`。
5. 计算 `duration = now - start_ns`。
6. 计算 `pages = 1 << order`。
7. 如果返回的 `struct page *page` 非空，累加成功分配次数和页数。
8. 如果 `order >= BIG_ALLOC_ORDER`，累加大块页分配次数和页数。
9. 如果 `page` 为空，累加失败次数。
10. 累加总耗时，并更新最大耗时。
11. 删除 `inflight_allocs[tid]`。

## 6. 用户态设计

用户态文件：`src/memory_monitor.c`。

### proc_mem

`struct proc_mem` 保存目标线程所属进程的内存快照：

- `vmsize_kb`：虚拟内存大小。
- `rss_kb`：物理内存 RSS。
- `rss_anon_kb`：匿名 RSS。
- `rss_file_kb`：文件映射 RSS。
- `rss_shmem_kb`：共享内存 RSS。
- `vmdata_kb`：私有数据段大小。
- `vmstk_kb`：用户栈大小。
- `vmpte_kb`：页表大小。
- `vmswap_kb`：Swap 使用。
- `private_clean_kb`、`private_dirty_kb`：私有 clean/dirty 页面。
- `shared_clean_kb`、`shared_dirty_kb`：共享 clean/dirty 页面。

### sys_mem

`struct sys_mem` 保存系统级内存快照：

- `mem_total_kb`：系统总内存，用于计算目标进程内存占比。
- `nr_dirty`：当前脏页数量。
- `nr_writeback`：当前正在写回页数量。
- `nr_dirtied`：累计变脏页数量。
- `nr_written`：累计写回页数量。
- `pgscan_kswapd`、`pgscan_direct`：后台/直接页面扫描累计值。
- `pgsteal_kswapd`、`pgsteal_direct`：后台/直接页面回收累计值。
- `zone_free_pages`：所有 zone 的空闲页合计。
- `zone_low_pages`：所有 zone 的 low 水位合计。
- `zone_high_pages`：所有 zone 的 high 水位合计。

### target

`struct target` 保存每个目标线程的用户态状态：

- `tid`：目标线程 ID。
- `tgid`：该线程所属进程 ID。
- `last_mem`：上一轮进程内存快照，用于计算 RSS 增量。
- `last_counters`：上一轮 BPF 分配计数，用于计算本周期 delta。
- `active`：目标线程是否仍在监测。
- `have_last`：是否已有上一轮数据。

### 启动流程

1. 检查参数数量，要求至少一个 TID，最多 `MAX_TARGET_TIDS` 个。
2. 逐个解析 TID。
3. 读取每个 TID 的 TGID。
4. 读取每个 TGID 的初始进程内存快照，确认目标存在。
5. 获取系统 possible CPU 数，用于读取 per-CPU map。
6. 打开并加载 BPF skeleton。
7. 将每个 TID 写入 `target_tids`，并初始化 `counters[tid]`。
8. 附加 `fentry/__alloc_pages` 和 `fexit/__alloc_pages`。
9. 读取初始系统内存快照。
10. 进入周期采样循环。

### 周期采样流程

每 1 秒执行一次：

1. 读取当前系统内存快照。
2. 遍历目标 TID。
3. 如果目标线程已退出，输出 `type=MEM_RT_STAT tid=<tid> status=EXITED`，并将其标记为 inactive。
4. 读取该 TID 当前所属 TGID。
5. 读取该 TGID 的进程内存快照。
6. 读取 `counters[tid]`，把 per-CPU value 求和。
7. 输出 `MEM_RT_STAT`。
8. 输出 `MEM_RT_ALLOC`。
9. 保存当前快照作为下一轮的 last。
10. 所有目标 TID 处理完后，输出一行 `MEM_RT_RECLAIM`。
11. 保存系统快照作为下一轮的 last。

## 7. 输出字段

### MEM_RT_STAT

```text
type=MEM_RT_STAT tid=<tid> tgid=<tgid> \
vmsize_kb=<n> rss_kb=<n> rss_delta_kb=<n> mem_pct_x100=<n> \
rss_anon_kb=<n> rss_file_kb=<n> rss_shmem_kb=<n> \
vmdata_kb=<n> vmstk_kb=<n> vmpte_kb=<n> vmswap_kb=<n> \
private_clean_kb=<n> private_dirty_kb=<n> shared_clean_kb=<n> shared_dirty_kb=<n>
```

`mem_pct_x100 = rss_kb * 10000 / MemTotal`。例如 `123` 表示 `1.23%`。

### MEM_RT_ALLOC

```text
type=MEM_RT_ALLOC tid=<tid> tgid=<tgid> \
alloc_events=<delta> alloc_pages=<delta> alloc_fail=<delta> \
avg_ns=<n> max_ns=<n> huge_alloc_events=<delta> huge_alloc_pages=<delta> \
zone_free_pages=<n> zone_low_pages=<n> zone_high_pages=<n>
```

`avg_ns = 本周期 alloc_total_ns 增量 / (alloc_events + alloc_fail)`。

### MEM_RT_RECLAIM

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

验证脚本会启动两个线程的内存测试负载，并将两个 TID 同时传给 `memory_monitor`。期望输出包含：

```text
MEM_RT_STAT
MEM_RT_ALLOC
MEM_RT_RECLAIM
errors 0
```

## 9. 限制

- 进程内存统计是进程级数据，同一进程的多个线程会输出相同的进程内存字段。
- 分配统计按当前 TID 归因，只表示该线程上下文进入了 `__alloc_pages`。
- 回收和写回统计来自 `/proc/vmstat`，是系统级指标，不归因到单个线程。
- 当前不统计缺页中断、缺页类型、缺页耗时。
