#!/usr/bin/env bash
set -euo pipefail

# 校验日志检查脚本本身，避免端到端 BPF 权限不足时失去基础回归能力。

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp_dir="$(mktemp -d /tmp/thread_cpu_monitor_check.XXXXXX)"

cat >"${tmp_dir}/ok.log" <<'LOG'
type=WAIT tid=1 out=10 in=20 offcpu=10 blocked=8 runq=2 wait=SCHED user_stack=clock_nanosleep;main kernel_stack=hrtimer_nanosleep
type=CPU tid=1 cpu=0 start=20 end=30 dur=10 cpu_total=10 complete=1
type=CALL tid=1 ts=30 reason=sample caller=main callee=work depth=2 cpu_at=30 cpu_dur=10 samples=5 complete=0 stack=main;work user_stack=work;main kernel_stack=
type=SUMMARY tid=1 cpu_total=10 offcpu_total=10 runq_total=2 lock_wait=0 io_wait=0 sched_wait=8 unknown_wait=0 incomplete_offcpu=0 loss=0 loss_oncpu_ringbuf=0 loss_offcpu_ringbuf=0 loss_oncpu_user_stack=0 loss_oncpu_kernel_stack=0 loss_offcpu_user_stack=0 loss_offcpu_kernel_stack=0 loss_sample_gap=0 loss_oncpu_tail_incomplete=0 loss_offcpu_tail_incomplete=0
LOG

cat >"${tmp_dir}/bad.log" <<'LOG'
type=WAIT tid=1 out=10 in=20 offcpu=10 blocked=8 runq=2 wait=LOCK
type=CPU tid=1 cpu=0 start=20 end=30 dur=10 cpu_total=10 complete=1
type=CALL tid=1 ts=30 reason=bad caller=main callee=work depth=2 cpu_at=30 cpu_dur=1 samples=1 complete=1 stack=main;work user_stack=work;main kernel_stack=futex_wait
type=SUMMARY tid=1 cpu_total=10 offcpu_total=10 runq_total=2 lock_wait=8 io_wait=0 sched_wait=0 unknown_wait=0 incomplete_offcpu=0 loss=0 loss_oncpu_ringbuf=0 loss_offcpu_ringbuf=0 loss_oncpu_user_stack=0 loss_oncpu_kernel_stack=0 loss_offcpu_user_stack=0 loss_offcpu_kernel_stack=0 loss_sample_gap=0 loss_oncpu_tail_incomplete=0 loss_offcpu_tail_incomplete=0
LOG

cat >"${tmp_dir}/coverage.log" <<'LOG'
type=WAIT tid=1 out=10 in=20 offcpu=10 blocked=8 runq=2 wait=LOCK user_stack=pthread_mutex_lock;main kernel_stack=futex_wait
type=WAIT tid=1 out=20 in=40 offcpu=20 blocked=19 runq=1 wait=IO user_stack=__read;main kernel_stack=pipe_read
type=WAIT tid=1 out=40 in=70 offcpu=30 blocked=27 runq=3 wait=SCHED user_stack=clock_nanosleep;main kernel_stack=hrtimer_nanosleep
type=CPU tid=1 cpu=0 start=70 end=80 dur=10 cpu_total=10 complete=1
type=CALL tid=1 ts=80 reason=sample caller=main callee=work depth=2 cpu_at=80 cpu_dur=10 samples=5 complete=0 stack=main;work user_stack=work;main kernel_stack=
type=SUMMARY tid=1 cpu_total=10 offcpu_total=60 runq_total=6 lock_wait=8 io_wait=19 sched_wait=27 unknown_wait=0 incomplete_offcpu=0 loss=0 loss_oncpu_ringbuf=0 loss_offcpu_ringbuf=0 loss_oncpu_user_stack=0 loss_oncpu_kernel_stack=0 loss_offcpu_user_stack=0 loss_offcpu_kernel_stack=0 loss_sample_gap=0 loss_oncpu_tail_incomplete=0 loss_offcpu_tail_incomplete=0
LOG

awk -f "${repo_dir}/tools/check_log.awk" "${tmp_dir}/ok.log" >/dev/null
REQUIRE_WAIT_COVERAGE=1 awk -f "${repo_dir}/tools/check_log.awk" "${tmp_dir}/coverage.log" >/dev/null
if awk -f "${repo_dir}/tools/check_log.awk" "${tmp_dir}/bad.log" >/dev/null 2>&1; then
    echo "bad log unexpectedly passed" >&2
    exit 1
fi

echo "check_log self-test passed"
