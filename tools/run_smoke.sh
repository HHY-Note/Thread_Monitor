#!/usr/bin/env bash
set -euo pipefail

# 在临时目录运行端到端烟测，避免覆盖当前目录的正式日志。
# 需要 root 或等价 BPF/perf 权限。

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp_dir="$(mktemp -d /tmp/thread_cpu_monitor_smoke.XXXXXX)"
target_pid=""
trap 'if [[ -n "${target_pid}" ]]; then kill "${target_pid}" 2>/dev/null || true; wait "${target_pid}" 2>/dev/null || true; fi' EXIT

make -C "${repo_dir}" >/dev/null
make -C "${repo_dir}" test >/dev/null

"${repo_dir}/output/bin/test" >"${tmp_dir}/target.out" 2>"${tmp_dir}/target.err" &
target_pid=$!
sleep 1

target_tid="$(awk '/TID:/ {print $2; exit}' "${tmp_dir}/target.out")"
if [[ -z "${target_tid}" ]]; then
    echo "failed to read target TID" >&2
    cat "${tmp_dir}/target.out" >&2 || true
    cat "${tmp_dir}/target.err" >&2 || true
    exit 1
fi

(
    cd "${tmp_dir}"
    timeout 6s "${repo_dir}/output/bin/thread_cpu_monitor" "${target_tid}" \
        >"${tmp_dir}/monitor.out" 2>"${tmp_dir}/monitor.err" || status=$?
    if [[ "${status:-0}" != "0" && "${status:-0}" != "124" ]]; then
        cat "${tmp_dir}/monitor.out" >&2 || true
        cat "${tmp_dir}/monitor.err" >&2 || true
        exit "${status:-1}"
    fi
)

for log in thread_cpu_monitor_cpu.log thread_cpu_monitor_wait.log thread_cpu_monitor_call.log; do
    awk '/^type=/ { lines[++n] = $0 } END { for (i = 1; i < n; i++) print lines[i] }' \
        "${tmp_dir}/${log}" >"${tmp_dir}/checked_${log}"
done

REQUIRE_WAIT_COVERAGE=1 \
REQUIRE_CALL_COVERAGE=1 \
    awk -f "${repo_dir}/tools/check_log.awk" \
        "${tmp_dir}/checked_thread_cpu_monitor_cpu.log" \
        "${tmp_dir}/checked_thread_cpu_monitor_wait.log" \
        "${tmp_dir}/checked_thread_cpu_monitor_call.log"
echo "log_dir=${tmp_dir}"
