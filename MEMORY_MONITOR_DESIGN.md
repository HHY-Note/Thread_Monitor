# Thread Memory Monitor 设计文档

## 1. 设计目标

Thread Memory Monitor 用来补齐“终端软件性能状态监测功能”中的内存类监测能力。当前设计只实现内存类最核心、可直接落地的实时能力：

- `MEM_RT_STAT`：控制台周期显示目标进程内存总量，包括虚拟内存、物理内存、内存利用率、匿名页、文件页、共享页、私有页、页表、用户栈、Swap 和内存增长。
- `MEM_RT_FAULT`：控制台周期显示目标进程缺页中断数量、频率、类型和耗时，包括 minor fault、major fault、读 fault、写 fault。
- `MEM_RT_ALLOC`：控制台周期显示目标进程上下文中的内存分配和释放活动，包括页分配次数、页数量、分配失败、分配耗时、大块分配和内存管理区低/高水位。
- `MEM_RT_RECLAIM`：控制台周期显示目标进程上下文触发的直接内存回收，以及系统页面扫描、页面回收、脏页处理和写回进度。

当前实现不做 malloc/free 用户态 hook，不做每个内存对象生命周期追踪，不维护复杂历史窗口，不做故障诊断模型，不做 GUI 展示，不做数据库存储。设计假设是：用户传入目标进程 PID，监测程序长期运行，控制台持续显示实时状态，日志只保存需要事后定位的详情事件。

## 2. 范围边界

内存类需求中可以分成四项，本方案分别处理：

```text
进程内存统计   -> 用户态周期读取 /proc/<pid>/status、/proc/<pid>/smaps_rollup、/proc/meminfo
内存分配监测   -> BPF 统计目标进程上下文中的页分配、页释放、分配失败和分配耗时
内存回收监测   -> BPF 统计目标进程上下文中的 direct reclaim，用户态读取 /proc/vmstat 补齐系统回收和写回进度
缺页中断监测   -> BPF 统计 handle_mm_fault 入口和返回
```

这里的“目标进程上下文”指事件发生时 `current->tgid` 是目标 PID。页分配、页释放和 direct reclaim 只能说明目标进程当前线程触发了这些内核路径，不保证被释放或回收的每一页都属于目标进程。进程真实占用量以 `/proc` 周期统计为准。kswapd 后台回收、全局脏页和写回进度属于系统级背景指标，不能归因到单个目标进程，但必须输出，才能完整覆盖内存回收监测需求。

## 3. 总体框架

新增三个核心文件：

```text
include/memory_monitor.h      # BPF 和用户态共享协议
bpf/memory_monitor.bpf.c      # 内核态 BPF 程序
src/memory_monitor.c          # 用户态加载器、聚合器、控制台显示和详情日志输出器
```

新增测试文件：

```text
test_memory.c                 # 构造 mmap、逐页访问、释放等测试场景
tools/check_memory_output.awk # 校验控制台实时输出和详情日志格式
tools/run_memory_smoke.sh     # 端到端烟测
```

构建产物：

```text
output/generated/memory_monitor.skel.h
output/obj/memory_monitor.bpf.o
output/obj/memory_monitor.o
output/bin/memory_monitor
output/bin/test_memory
```

整体数据流：

```text
命令行 PID
  -> 用户态检查 /proc/<pid> 是否存在
  -> 用户态加载 BPF skeleton
  -> 用户态写入 target_pids
  -> 用户态创建 ring buffer
  -> 用户态附加缺页、页分配、页释放、direct reclaim BPF 程序
  -> BPF 按 current->tgid 过滤目标进程
  -> BPF 更新 memory_counters，必要时发送 detail event
  -> 用户态周期读取 /proc/<pid>/status、/proc/<pid>/smaps_rollup、/proc/meminfo、/proc/vmstat 和 /proc/zoneinfo
  -> 用户态周期读取 memory_counters 并计算 delta
  -> 用户态消费 ring buffer 中的慢缺页、major fault、分配失败、direct reclaim 事件
  -> 用户态刷新控制台实时状态
  -> 用户态只把详情事件写入日志
```

日志文件固定为三类详情日志：

```text
thread_memory_monitor_fault.log      # major/slow fault 详情
thread_memory_monitor_alloc.log      # fail/slow/huge alloc 详情
thread_memory_monitor_reclaim.log    # direct reclaim 详情
```

周期性总量数据不默认写日志，直接显示在控制台。这样能完整呈现实时状态，同时避免每秒写入大量重复背景指标。

## 4. 共享协议设计

### 常量

只保留启动和事件处理必需常量：

```c
#define MAX_TARGET_PIDS          1024
#define MAX_STACK_DEPTH          64
#define MEMORY_RINGBUF_BYTES     (16 * 1024 * 1024)
#define DEFAULT_MEM_INTERVAL_MS  1000
#define DEFAULT_SLOW_FAULT_NS    1000000ULL
#define DEFAULT_SLOW_ALLOC_NS    1000000ULL
#define DEFAULT_SLOW_RECLAIM_NS  1000000ULL
```

不在共享头中放默认告警阈值。告警不属于第一版最小闭环。

### 事件类型

ring buffer 只输出需要逐条查看的低频详情事件：

```c
#define EVENT_MEM_FAULT_DETAIL    1
#define EVENT_MEM_ALLOC_DETAIL    2
#define EVENT_MEM_RECLAIM_DETAIL  3
```

普通 minor fault、普通页分配和普通页释放只更新计数 map，不发送 ring buffer 事件。

### 公共事件头

```c
struct memory_event_header {
    unsigned int type;
    unsigned int tid;
};
```

公共事件头只保留 `type` 和 `tid`：

- `type` 用于用户态分发事件。
- `tid` 用于定位触发事件的线程。

`pid` 不放入事件头。BPF 只对 `target_pids` 命中的进程发送事件，用户态已有目标进程状态；需要显示进程维度时用用户态上下文处理。
`cpu` 不属于内存类需求字段。
`timestamp_ns` 不放入 BPF 事件结构。详情日志如需时间戳，由用户态写日志时生成。

### 栈快照

复用当前线程 CPU 监测中的固定深度栈结构，避免引入第二套栈协议：

```c
struct stack_snapshot {
    unsigned int depth;
    unsigned long long ips[MAX_STACK_DEPTH];
};
```

### 计数结构

`memory_counters` 是 BPF 和用户态之间唯一的聚合数据结构。它只保存累计值，用户态用上一轮快照计算周期 delta。
由于目标进程可能有多个线程同时在多个 CPU 上触发内存事件，`memory_counters` map 使用 per-CPU value。BPF 只更新当前 CPU 的本地计数，用户态读取时把所有 CPU 的 value 求和。
`fault_max_ns`、`alloc_max_ns`、`reclaim_max_ns` 表示监测启动以来观测到的最大耗时，不做 delta。周期平均耗时通过本周期 `total_ns` delta 除以本周期事件数得到。

```c
struct memory_counters {
    unsigned long long fault_minor;
    unsigned long long fault_major;
    unsigned long long fault_read;
    unsigned long long fault_write;
    unsigned long long fault_slow;
    unsigned long long fault_total_ns;
    unsigned long long fault_max_ns;

    unsigned long long alloc_events;
    unsigned long long alloc_pages;
    unsigned long long free_events;
    unsigned long long free_pages;
    unsigned long long alloc_fail_events;
    unsigned long long alloc_slow;
    unsigned long long alloc_total_ns;
    unsigned long long alloc_max_ns;
    unsigned long long huge_alloc_events;
    unsigned long long huge_alloc_pages;

    unsigned long long reclaim_events;
    unsigned long long reclaim_pages;
    unsigned long long reclaim_slow;
    unsigned long long reclaim_total_ns;
    unsigned long long reclaim_max_ns;
};
```

不按 order 维护数组，不按内存区域维护数组，不按线程维护计数。需要更细粒度定位时依赖 detail event 和日志中的 TID。

### 详情事件

缺页详情事件：

```c
struct mem_fault_detail_event {
    struct memory_event_header header;
    unsigned long long address;
    unsigned long long duration_ns;
    unsigned int flags;
    unsigned int result;
    struct stack_snapshot user_stack;
    struct stack_snapshot kernel_stack;
};
```

分配详情事件：

```c
struct mem_alloc_detail_event {
    struct memory_event_header header;
    unsigned int order;
    unsigned int gfp_flags;
    unsigned int failed;
    unsigned long long duration_ns;
    struct stack_snapshot user_stack;
    struct stack_snapshot kernel_stack;
};
```

回收详情事件：

```c
struct mem_reclaim_detail_event {
    struct memory_event_header header;
    unsigned long long duration_ns;
    unsigned long long reclaimed_pages;
    struct stack_snapshot user_stack;
    struct stack_snapshot kernel_stack;
};
```

## 5. BPF Map 设计

BPF 程序只保留六个 map。

### target_pids

```text
type  = BPF_MAP_TYPE_HASH
key   = unsigned int PID
value = unsigned char，固定写入 1
```

目标进程白名单。BPF 从 `current->tgid` 读取 PID，查到才继续处理。

### memory_counters

```text
type  = BPF_MAP_TYPE_PERCPU_HASH
key   = unsigned int PID
value = struct memory_counters
```

保存每个目标进程在每个 CPU 上的累计计数。用户态周期读取、按 CPU 求和，再和上一轮快照相减。

### inflight_faults

```text
type  = BPF_MAP_TYPE_HASH
key   = unsigned int TID
value = struct fault_start
```

保存正在处理的 `handle_mm_fault` 起始时间、地址和 flags。只在 fentry/fexit 成对可用时启用。
该 value 结构只在 BPF 文件内部定义，不进入共享协议。

### inflight_allocs

```text
type  = BPF_MAP_TYPE_HASH
key   = unsigned int TID
value = struct alloc_start
```

保存正在处理的页分配起始时间、order 和 gfp flags。这个 map 是实现“分配失败次数”和“分配延迟”的必要状态；不保存栈、不保存历史、不按 order 分桶。
该 value 结构只在 BPF 文件内部定义，不进入共享协议。

### inflight_reclaims

```text
type  = BPF_MAP_TYPE_HASH
key   = unsigned int TID
value = struct reclaim_start
```

保存 direct reclaim 起始时间。只在 begin/end 挂点成对可用时启用。
该 value 结构只在 BPF 文件内部定义，不进入共享协议。

### events

```text
type = BPF_MAP_TYPE_RINGBUF
size = MEMORY_RINGBUF_BYTES
```

只发送低频详情事件。普通事件全部走 `memory_counters`。

## 6. BPF 实现方案

### 目标进程匹配

`match_target_process()` 只做一件事：

```text
current task -> tgid -> target_pids[pid] exists
```

BPF 详情事件只携带 `tid`。进程级实时数据由用户态按目标 PID 周期显示，线程级详情由 `tid` 定位。

### 缺页中断监测

首选挂点：

```text
fentry/handle_mm_fault
fexit/handle_mm_fault
```

入口处理：

1. 判断当前进程是否目标 PID。
2. 读取 fault address 和 flags。
3. 写入 `inflight_faults[tid] = {start_ns, address, flags}`。

返回处理：

1. 查找 `inflight_faults[tid]`。
2. 计算 `duration_ns = now - start_ns`。
3. 根据返回值判断是否 major fault。
4. 根据 flags 判断读 fault 或写 fault。
5. 更新 `memory_counters`。
6. 如果是 major fault 或 `duration_ns >= DEFAULT_SLOW_FAULT_NS`，发送 `mem_fault_detail_event`。
7. 删除 `inflight_faults[tid]`。

如果当前内核不支持 fentry/fexit `handle_mm_fault`，第一版不引入替代复杂路径；用户态仍可通过 `/proc/<pid>/stat` 读取 `minflt/majflt` delta 输出基础 `MEM_RT_FAULT`。这种模式没有 fault 耗时和 fault 地址。

### 内存分配监测

首选挂点：

```text
fentry/__alloc_pages 或 fentry/__alloc_pages_noprof
fexit/__alloc_pages 或 fexit/__alloc_pages_noprof
tracepoint/kmem/mm_page_free
```

处理策略：

- 分配入口：记录 `inflight_allocs[tid] = {start_ns, order, gfp_flags}`。
- 分配返回：根据返回的 `struct page *` 判断成功或失败，并计算 `duration_ns`。
- 分配成功：按 `order` 累加 `alloc_events` 和 `alloc_pages`。
- 分配失败：累加 `alloc_fail_events`，并发送 `mem_alloc_detail_event`，其中 `failed=1`。
- 慢分配：如果 `duration_ns >= DEFAULT_SLOW_ALLOC_NS`，累加 `alloc_slow` 并发送 `mem_alloc_detail_event`。
- `mm_page_free`：按 `order` 累加 `free_events` 和 `free_pages`。
- `order >= 9`：累加 `huge_alloc_events` 和 `huge_alloc_pages`，并发送 `mem_alloc_detail_event`。详情事件不额外保存 `huge` 字段，用户态用 `order >= 9` 判断。
- 每次返回都更新 `alloc_total_ns` 和 `alloc_max_ns`。
- 返回后删除 `inflight_allocs[tid]`。

`avg_ns` 的分母是本周期 `alloc_events + alloc_fail_events`。`order >= 9` 按 4KB 基础页近似 2MB 及以上大块分配，用来满足“大页使用情况”的第一版统计需求。

如果当前内核没有可用的 `__alloc_pages` fentry/fexit 符号，则退化为只使用 `tracepoint/kmem/mm_page_alloc` 和 `tracepoint/kmem/mm_page_free` 统计成功分配和释放。退化模式下无法输出分配失败和分配耗时。

内存管理区低/高水位不从 BPF 读取。用户态每个周期读取 `/proc/zoneinfo`，把所有 zone 的 `pages free`、`low`、`high` 汇总后显示到 `MEM_RT_ALLOC`。这三个字段是系统级背景信息，用来解释目标进程分配延迟和失败。

### 内存回收监测

首选挂点：

```text
tracepoint/vmscan/mm_vmscan_direct_reclaim_begin
tracepoint/vmscan/mm_vmscan_direct_reclaim_end
```

begin 处理：

1. 判断当前进程是否目标 PID。
2. 写入 `inflight_reclaims[tid] = {start_ns}`。

end 处理：

1. 查找 `inflight_reclaims[tid]`。
2. 计算 `duration_ns`。
3. 读取 reclaimed pages 字段，如果当前内核事件没有该字段，则记录为 0。
4. 更新 `memory_counters.reclaim_*`。
5. 如果 `duration_ns >= DEFAULT_SLOW_RECLAIM_NS` 或 reclaimed pages 大于 0，发送 `mem_reclaim_detail_event`。
6. 删除 `inflight_reclaims[tid]`。

目标进程归因只监测 direct reclaim。kswapd 后台回收不归因到目标进程，但用户态会从 `/proc/vmstat` 读取 `pgscan_kswapd`、`pgsteal_kswapd` 并显示到 `MEM_RT_RECLAIM`，作为系统级回收背景。

## 7. 用户态实现方案

### 启动流程

`main()` 保持最小流程：

1. 解析命令行 PID。
2. 检查 `/proc/<pid>` 是否存在。
3. 为每个 PID 初始化一份 `process_state`。
4. 打开三个详情日志文件。
5. 加载 BPF skeleton。
6. 写入 `target_pids` 和初始 `memory_counters`。
7. 创建 ring buffer。
8. 附加可用 BPF 程序。
9. 进入主循环。

主循环每 100ms poll ring buffer，每 `DEFAULT_MEM_INTERVAL_MS` 做一次周期采样：

```text
ring_buffer__poll(rb, 100)
if now >= next_sample:
  read_system_memory()
  read_proc_memory(pid)
  read_bpf_counters(pid)
  refresh_console
```

### 用户态数据结构

用户态只保留两类状态：每个目标进程一份 `process_state`，所有目标进程共享一份 `system_memory_snapshot`。前者用于进程内存和 BPF 计数 delta，后者用于系统级回收、脏页和写回 delta。

```c
struct proc_memory_snapshot {
    unsigned long long vmsize_kb;
    unsigned long long rss_kb;
    unsigned long long rss_anon_kb;
    unsigned long long rss_file_kb;
    unsigned long long rss_shmem_kb;
    unsigned long long vmdata_kb;
    unsigned long long vmstk_kb;
    unsigned long long vmpte_kb;
    unsigned long long vmswap_kb;
    unsigned long long private_clean_kb;
    unsigned long long private_dirty_kb;
    unsigned long long shared_clean_kb;
    unsigned long long shared_dirty_kb;
    unsigned long long minflt;
    unsigned long long majflt;
};

struct system_memory_snapshot {
    unsigned long long mem_total_kb;
    unsigned long long nr_free_pages;
    unsigned long long nr_dirty;
    unsigned long long nr_writeback;
    unsigned long long nr_dirtied;
    unsigned long long nr_written;
    unsigned long long pgscan_kswapd;
    unsigned long long pgscan_direct;
    unsigned long long pgsteal_kswapd;
    unsigned long long pgsteal_direct;
    unsigned long long zone_free_pages;
    unsigned long long zone_low_pages;
    unsigned long long zone_high_pages;
};

struct process_state {
    int pid;
    unsigned long long start_time_ticks;
    struct proc_memory_snapshot last_proc;
    struct memory_counters last_counters;
};
```

`start_time_ticks` 来自 `/proc/<pid>/stat`，用于发现 PID 复用。除每个 PID 的上一轮快照和一份系统上一轮快照外，不保存历史数组。

### `/proc` 采样

读取文件：

```text
/proc/<pid>/status
/proc/<pid>/stat
/proc/<pid>/smaps_rollup
/proc/meminfo
/proc/vmstat
/proc/zoneinfo
```

字段来源：

- `VmSize`、`VmRSS`、`RssAnon`、`RssFile`、`RssShmem`、`VmData`、`VmStk`、`VmPTE`、`VmSwap` 来自 `status`。
- `minflt`、`majflt`、`start_time` 来自 `stat`。
- `Private_Clean`、`Private_Dirty`、`Shared_Clean`、`Shared_Dirty` 来自 `smaps_rollup`。
- `MemTotal` 来自 `/proc/meminfo`，用于计算进程内存利用率。
- `nr_free_pages`、`nr_dirty`、`nr_writeback`、`nr_dirtied`、`nr_written`、`pgscan_kswapd`、`pgscan_direct`、`pgsteal_kswapd`、`pgsteal_direct` 来自 `/proc/vmstat`，用于显示 `MEM_RT_RECLAIM`。
- zone `pages free`、`low`、`high` 来自 `/proc/zoneinfo`，用于显示 `MEM_RT_ALLOC` 和判断系统水位背景。

如果 `smaps_rollup` 不可读，私有页和共享页字段输出 0，不终止程序。

### PID 复用保护

启动时记录 `/proc/<pid>/stat` 的 `start_time`。每次周期采样重新读取，如果变化，说明 PID 已经退出并被复用：

```text
输出 type=MEM_RT_STAT ... status=PID_REUSED
停止监测该 PID
```

第一版不自动切换到新进程。

## 8. 控制台实时显示

周期性总量数据默认只显示到控制台，不写日志。控制台每个采样周期输出四组实时行，字段全部来自当前周期采样值或上一轮快照 delta，不引入额外历史结构。

### MEM_RT_STAT

```text
type=MEM_RT_STAT pid=<pid> ts=<ns> interval_ms=<ms> \
vmsize_kb=<n> rss_kb=<n> rss_delta_kb=<signed> mem_pct_x100=<n> \
rss_anon_kb=<n> rss_file_kb=<n> rss_shmem_kb=<n> \
vmdata_kb=<n> vmstk_kb=<n> vmpte_kb=<n> vmswap_kb=<n> \
private_clean_kb=<n> private_dirty_kb=<n> shared_clean_kb=<n> shared_dirty_kb=<n>
```

`rss_delta_kb` 由当前 `rss_kb - last.rss_kb` 得到，用于观察内存增长。`mem_pct_x100 = rss_kb * 10000 / MemTotal`，例如 `123` 表示 `1.23%`，避免控制台输出浮点数。

### MEM_RT_FAULT

```text
type=MEM_RT_FAULT pid=<pid> ts=<ns> interval_ms=<ms> \
minor=<delta> major=<delta> read=<delta> write=<delta> slow=<delta> \
minor_per_sec_x100=<n> major_per_sec_x100=<n> \
avg_ns=<n> max_ns=<n> proc_minflt=<delta> proc_majflt=<delta>
```

说明：

- `minor/major/read/write/slow` 来自 BPF 计数 delta。
- `minor_per_sec_x100 = minor * 100000 / interval_ms`，`major_per_sec_x100` 同理，例如 `250` 表示 `2.50 次/秒`。
- `avg_ns` 使用本周期 `fault_total_ns` delta 计算，`max_ns` 是启动以来最大 fault 耗时。
- `proc_minflt/proc_majflt` 来自 `/proc/<pid>/stat`，作为兜底和校验。
- 如果 BPF 缺页挂点不可用，BPF 字段输出 0，只保留 `proc_minflt/proc_majflt`。

### MEM_RT_ALLOC

```text
type=MEM_RT_ALLOC pid=<pid> ts=<ns> interval_ms=<ms> \
alloc_events=<delta> alloc_pages=<delta> free_events=<delta> free_pages=<delta> \
alloc_fail=<delta> slow=<delta> avg_ns=<n> max_ns=<n> \
huge_alloc_events=<delta> huge_alloc_pages=<delta> \
zone_free_pages=<n> zone_low_pages=<n> zone_high_pages=<n>
```

`avg_ns` 使用本周期 `alloc_total_ns` delta 计算，分母为本周期成功分配和失败分配次数之和。`max_ns` 是启动以来最大页分配耗时。

### MEM_RT_RECLAIM

```text
type=MEM_RT_RECLAIM pid=<pid> ts=<ns> interval_ms=<ms> \
events=<delta> pages=<delta> slow=<delta> avg_ns=<n> max_ns=<n> \
pgscan_kswapd=<delta> pgscan_direct=<delta> pgsteal_kswapd=<delta> pgsteal_direct=<delta> \
dirty_pages=<n> writeback_pages=<n> dirtied=<delta> written=<delta>
```

`events/pages/slow/avg_ns/max_ns` 来自目标进程上下文 direct reclaim。`pgscan_*`、`pgsteal_*`、`dirty_pages`、`writeback_pages`、`dirtied`、`written` 来自 `/proc/vmstat`，表示系统级页面扫描、页面回收、脏页处理和写回进度。多个目标 PID 同时监测时，系统级字段可以重复显示在每个 PID 的 `MEM_RT_RECLAIM` 行中，避免增加额外输出类型。

`avg_ns` 使用本周期 `reclaim_total_ns` delta 计算。`max_ns` 是启动以来最大 direct reclaim 耗时。

## 9. 日志实现

日志只记录低频详情事件，用于事后定位慢缺页、分配失败、慢分配、大块分配和 direct reclaim。周期性总量数据不默认写日志。

### MEM_FAULT_DETAIL

```text
type=MEM_FAULT_DETAIL tid=<tid> ts=<ns> \
addr=<hex> dur=<ns> flags=<hex> result=<hex> \
user_stack=<frames> kernel_stack=<frames>
```

`ts` 是用户态写日志时生成的时间戳，不来自 BPF 事件头。`major` 可由 `result` 判断，`write` 可由 `flags` 判断，不单独输出。

### MEM_ALLOC_DETAIL

```text
type=MEM_ALLOC_DETAIL tid=<tid> ts=<ns> \
order=<n> gfp=<hex> failed=<0|1> dur=<ns> \
user_stack=<frames> kernel_stack=<frames>
```

`pages` 可由 `1 << order` 推导，`slow` 可由 `dur >= DEFAULT_SLOW_ALLOC_NS` 推导，`huge` 可由 `order >= 9` 推导，因此不在详情日志中重复输出。

### MEM_RECLAIM_DETAIL

```text
type=MEM_RECLAIM_DETAIL tid=<tid> ts=<ns> \
pages=<n> dur=<ns> user_stack=<frames> kernel_stack=<frames>
```

`pages` 是回收事件返回的实际回收页数，不是可由其他字段推导的值，因此保留。

## 10. 构建方案

Makefile 新增目标时保持当前目录风格：

```text
MEM_APP      := output/bin/memory_monitor
MEM_TEST_APP := output/bin/test_memory
MEM_BPF_OBJ  := output/obj/memory_monitor.bpf.o
MEM_USER_OBJ := output/obj/memory_monitor.o
MEM_SKEL     := output/generated/memory_monitor.skel.h
```

新增 phony：

```text
memory: $(MEM_APP)
memory-test: $(MEM_TEST_APP) check-memory-output check-memory-args
```

不改动当前 `thread_cpu_monitor` 的默认运行行为。第一版可以让 `make` 仍只构建现有线程 CPU 监测，新增能力通过 `make memory` 构建，避免影响已有功能。

## 11. 测试方案

### test_memory 场景

`test_memory.c` 只保留四类行为：

1. `mmap` 一段匿名内存。
2. 逐页写入，触发 minor write fault 和 RSS 增长。
3. 读取映射内存，保持页面活跃。
4. `munmap` 释放内存。

如果环境允许，增加一个临时文件映射读场景，用于触发 file-backed fault。不要为了测试强行制造 OOM。

### 非特权测试

`tools/check_memory_output.awk` 校验控制台输出和详情日志：

- `MEM_RT_STAT` 中 RSS、VmSize、页表、用户栈、Swap、`mem_pct_x100` 等字段存在。
- `MEM_RT_FAULT` 中 `minor/major/minor_per_sec_x100/major_per_sec_x100/proc_minflt/proc_majflt` 非负。
- `MEM_RT_ALLOC` 中页数量非负。
- `MEM_RT_ALLOC` 中 `avg_ns <= max_ns`，除非本周期没有分配事件。
- `MEM_RT_RECLAIM` 中 `events/pages/slow/pgscan_kswapd/pgscan_direct/pgsteal_kswapd/pgsteal_direct/dirty_pages/writeback_pages/dirtied/written` 非负。
- detail 日志中 `tid/ts` 存在。

### 端到端烟测

`tools/run_memory_smoke.sh`：

1. 构建 `memory_monitor` 和 `test_memory`。
2. 启动 `test_memory`，读取 PID。
3. 在临时目录运行 `memory_monitor` 6 秒。
4. 检查控制台输出 `MEM_RT_STAT` 至少一行。
5. 检查 `MEM_RT_STAT` 中 `rss_kb`、`vmpte_kb`、`mem_pct_x100` 字段存在。
6. 检查 `/proc` 缺页 delta 至少一次增长。
7. 检查 `MEM_RT_RECLAIM` 中脏页和写回字段存在。
8. 如果 BPF 挂点可用，检查 `MEM_RT_FAULT` 或 `MEM_RT_ALLOC` BPF delta 至少一次增长。

direct reclaim、分配失败、major fault 不作为必过项，因为它们依赖系统内存压力和页缓存状态。

## 12. 功能完整性对照

本节用于约束后续实现和验收，确保内存类功能完整覆盖。

| 需求项 | 实现方式 | 输出字段 |
| --- | --- | --- |
| 虚拟内存大小 | `/proc/<pid>/status` | `MEM_RT_STAT.vmsize_kb` |
| 物理内存大小 | `/proc/<pid>/status` | `MEM_RT_STAT.rss_kb` |
| 内存利用率 | `/proc/<pid>/status` + `/proc/meminfo` | `MEM_RT_STAT.mem_pct_x100` |
| 不同类型内存页面数量 | `/proc/<pid>/status` + `smaps_rollup` | `MEM_RT_STAT.rss_anon_kb`、`rss_file_kb`、`rss_shmem_kb`、`private_*`、`shared_*` |
| 私有数据段大小 | `/proc/<pid>/status` | `MEM_RT_STAT.vmdata_kb` |
| 页表大小 | `/proc/<pid>/status` | `MEM_RT_STAT.vmpte_kb` |
| 用户栈大小 | `/proc/<pid>/status` | `MEM_RT_STAT.vmstk_kb` |
| Swap 使用 | `/proc/<pid>/status` | `MEM_RT_STAT.vmswap_kb` |
| 内存增长 | 相邻周期 RSS 差值 | `MEM_RT_STAT.rss_delta_kb` |
| 页面分配总数 | `__alloc_pages` fentry/fexit | `MEM_RT_ALLOC.alloc_events`、`alloc_pages` |
| 页面释放总数 | `kmem/mm_page_free` | `MEM_RT_ALLOC.free_events`、`free_pages` |
| 内存管理区低/高水位 | `/proc/zoneinfo` | `MEM_RT_ALLOC.zone_low_pages`、`zone_high_pages` |
| 当前空闲页背景 | `/proc/zoneinfo` | `MEM_RT_ALLOC.zone_free_pages` |
| 内存分配失败次数 | `__alloc_pages` fexit 返回值 | `MEM_RT_ALLOC.alloc_fail`、`MEM_ALLOC_DETAIL.failed` |
| 分配延迟 | `__alloc_pages` fentry/fexit 时间差 | `MEM_RT_ALLOC.avg_ns`、`max_ns`、`MEM_ALLOC_DETAIL.dur` |
| 大页/大块分配 | `order >= 9` | `MEM_RT_ALLOC.huge_alloc_events`、`huge_alloc_pages`；详情事件可由 `MEM_ALLOC_DETAIL.order >= 9` 判断 |
| 目标进程 direct reclaim | vmscan direct reclaim begin/end | `MEM_RT_RECLAIM.events`、`pages`、`avg_ns`、`max_ns` |
| 系统页面扫描 | `/proc/vmstat` | `MEM_RT_RECLAIM.pgscan_kswapd`、`pgscan_direct` |
| 系统页面回收 | `/proc/vmstat` | `MEM_RT_RECLAIM.pgsteal_kswapd`、`pgsteal_direct` |
| 脏页处理情况 | `/proc/vmstat` | `MEM_RT_RECLAIM.dirty_pages`、`dirtied` |
| 写回操作进度 | `/proc/vmstat` | `MEM_RT_RECLAIM.writeback_pages`、`written` |
| 缺页中断次数 | `handle_mm_fault` + `/proc/<pid>/stat` | `MEM_RT_FAULT.minor`、`major`、`proc_minflt`、`proc_majflt` |
| 缺页发生频率 | 周期 delta / interval | `MEM_RT_FAULT.minor_per_sec_x100`、`major_per_sec_x100` |
| 缺页类型 | `handle_mm_fault` flags/result | `MEM_RT_FAULT.minor`、`major`、`read`、`write` |
| 缺页处理耗时 | `handle_mm_fault` fentry/fexit 时间差 | `MEM_RT_FAULT.avg_ns`、`max_ns`、`MEM_FAULT_DETAIL.dur` |

## 13. 已知限制

- 第一版不监测 malloc/free 用户态分配器事件，因此不能输出每个 malloc 对象的申请和释放位置。
- 第一版不跟踪每个物理页归属，因此页释放和页回收按当前进程上下文归因。
- 第一版不保存历史窗口，内存增长只输出相邻采样周期 delta。
- 第一版不做智能诊断和告警，只提供后续诊断需要的实时基础数据。
- 如果缺页 BPF 挂点不可用，缺页监测退化为 `/proc/<pid>/stat` 的累计计数 delta，没有地址、耗时和栈。
- 如果 vmscan 挂点不可用，目标进程 direct reclaim 字段为 0，但 `/proc/vmstat` 的系统回收、脏页和写回字段仍然输出。

## 14. 开发顺序

1. 新增 `include/memory_monitor.h`，只放本文定义的常量、计数结构和三类详情事件。
2. 新增 `src/memory_monitor.c`，先实现 PID 解析、进程 `/proc` 采样、系统 `/proc` 采样和 `MEM_RT_STAT` 控制台显示。
3. 新增 `bpf/memory_monitor.bpf.c`，实现 `target_pids`、`memory_counters`、`events`。
4. 接入缺页 fentry/fexit，显示 `MEM_RT_FAULT`，并把 major/slow fault 写入 `MEM_FAULT_DETAIL` 日志。
5. 接入页分配 fentry/fexit 和页释放 tracepoint，显示 `MEM_RT_ALLOC`，并把 fail/slow/huge alloc 写入 `MEM_ALLOC_DETAIL` 日志。
6. 接入 direct reclaim begin/end，并合并 `/proc/vmstat` 的系统回收、脏页和写回字段，显示 `MEM_RT_RECLAIM`，并把 direct reclaim 详情写入 `MEM_RECLAIM_DETAIL` 日志。
7. 增加 `test_memory.c`、输出检查脚本和 smoke 脚本。
8. 最后再考虑是否把 `memory_monitor` 合并到现有 `thread_cpu_monitor` 命令中。
