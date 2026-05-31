#!/usr/bin/env bash
set -euo pipefail

# 校验日志检查脚本本身，避免端到端 BPF 权限不足时失去基础回归能力。

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp_dir="$(mktemp -d /tmp/thread_cpu_monitor_check.XXXXXX)"

cat >"${tmp_dir}/ok.log" <<'LOG'
type=WAIT tid=1 out=10 in=20 offcpu=10 blocked=8 runq=2 wait=SCHED user_stack=clock_nanosleep;main kernel_stack=hrtimer_nanosleep
type=CPU tid=1 cpu=0 start=20 end=30 dur=10 cpu_total=10
type=CALL source=USER tid=1 ts=30 caller=main callee=work depth=2 cpu_at=30 user_stack=work;main kernel_stack=
type=CALL source=KERNEL tid=1 ts=31 caller=entry callee=sys_read depth=2 cpu_at=31 user_stack=work;main kernel_stack=sys_read;entry
LOG

cat >"${tmp_dir}/bad.log" <<'LOG'
type=WAIT tid=1 out=10 in=20 offcpu=10 blocked=8 runq=2 wait=LOCK
type=CPU tid=1 cpu=0 start=20 end=30 dur=10 cpu_total=10
type=CALL tid=1 ts=30 caller=main depth=2 cpu_at=30 user_stack=work;main kernel_stack=futex_wait
LOG

cat >"${tmp_dir}/coverage.log" <<'LOG'
type=WAIT tid=1 out=10 in=20 offcpu=10 blocked=8 runq=2 wait=LOCK user_stack=pthread_mutex_lock;main kernel_stack=futex_wait
type=WAIT tid=1 out=20 in=40 offcpu=20 blocked=19 runq=1 wait=IO user_stack=__read;main kernel_stack=pipe_read
type=WAIT tid=1 out=40 in=70 offcpu=30 blocked=27 runq=3 wait=SCHED user_stack=clock_nanosleep;main kernel_stack=hrtimer_nanosleep
type=CPU tid=1 cpu=0 start=70 end=80 dur=10 cpu_total=10
type=CALL source=USER tid=1 ts=80 caller=deep_level_4 callee=deep_busy_leaf depth=2 cpu_at=80 user_stack=deep_busy_leaf;deep_level_4 kernel_stack=
type=CALL source=KERNEL tid=1 ts=81 caller=entry_SYSCALL_64 callee=ksys_read depth=2 cpu_at=81 user_stack=kernel_wrapper_1;main kernel_stack=ksys_read;entry_SYSCALL_64
LOG

awk -f "${repo_dir}/tools/check_log.awk" "${tmp_dir}/ok.log" >/dev/null
REQUIRE_WAIT_COVERAGE=1 REQUIRE_CALL_COVERAGE=1 awk -f "${repo_dir}/tools/check_log.awk" "${tmp_dir}/coverage.log" >/dev/null
if awk -f "${repo_dir}/tools/check_log.awk" "${tmp_dir}/bad.log" >/dev/null 2>&1; then
    echo "bad log unexpectedly passed" >&2
    exit 1
fi

echo "check_log self-test passed"
