#!/usr/bin/env bash
set -euo pipefail

# 校验日志检查脚本本身，避免端到端 BPF 权限不足时失去基础回归能力。

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp_dir="$(mktemp -d /tmp/thread_cpu_monitor_check.XXXXXX)"

cat >"${tmp_dir}/ok.log" <<'LOG'
type=WAIT tid=1 out=10 in=20 offcpu=10 blocked=8 runq=2 wait=SCHED user_stack=clock_nanosleep;main kernel_stack=hrtimer_nanosleep
type=CPU tid=1 cpu=0 start=20 end=30 dur=10 cpu_total=10
type=CALL source=USER tid=1 ts=30 depth=2 func=work cpu_dur=10 stack=main;work
type=CALL source=KERNEL tid=1 ts=31 depth=2 func=sys_read cpu_dur=11 stack=entry;sys_read
LOG

cat >"${tmp_dir}/bad.log" <<'LOG'
type=WAIT tid=1 out=10 in=20 offcpu=10 blocked=8 runq=2 wait=LOCK
type=CPU tid=1 cpu=0 start=20 end=30 dur=10 cpu_total=10
type=CALL tid=1 ts=30 depth=2 cpu_dur=10 stack=main;work
LOG

cat >"${tmp_dir}/coverage.log" <<'LOG'
type=WAIT tid=1 out=10 in=20 offcpu=10 blocked=8 runq=2 wait=LOCK user_stack=pthread_mutex_lock;main kernel_stack=futex_wait
type=WAIT tid=1 out=20 in=40 offcpu=20 blocked=19 runq=1 wait=IO user_stack=__read;main kernel_stack=pipe_read
type=WAIT tid=1 out=40 in=70 offcpu=30 blocked=27 runq=3 wait=SCHED user_stack=clock_nanosleep;main kernel_stack=hrtimer_nanosleep
type=CPU tid=1 cpu=0 start=70 end=80 dur=10 cpu_total=10
type=CALL source=USER tid=1 ts=80 depth=5 func=deep_busy_leaf cpu_dur=10 stack=main;deep_level_1;deep_level_2;deep_level_3;deep_busy_leaf
type=CALL source=KERNEL tid=1 ts=81 depth=2 func=ksys_read cpu_dur=11 stack=entry_SYSCALL_64;ksys_read
LOG

awk -f "${repo_dir}/tools/check_log.awk" "${tmp_dir}/ok.log" >/dev/null
REQUIRE_WAIT_COVERAGE=1 REQUIRE_CALL_COVERAGE=1 awk -f "${repo_dir}/tools/check_log.awk" "${tmp_dir}/coverage.log" >/dev/null
if awk -f "${repo_dir}/tools/check_log.awk" "${tmp_dir}/bad.log" >/dev/null 2>&1; then
    echo "bad log unexpectedly passed" >&2
    exit 1
fi

echo "check_log self-test passed"
