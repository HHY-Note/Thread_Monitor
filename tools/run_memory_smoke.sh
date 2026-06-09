#!/usr/bin/env bash
set -euo pipefail

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp_dir="$(mktemp -d /tmp/memory_monitor_smoke.XXXXXX)"
target_pid=""

# Stop the test workload when the smoke script exits.
trap 'if [[ -n "${target_pid}" ]]; then kill "${target_pid}" 2>/dev/null || true; wait "${target_pid}" 2>/dev/null || true; fi' EXIT

# Build only the memory monitor and its memory workload.
make -f "${repo_dir}/Makefile.memory" -C "${repo_dir}" memory memory-test >/dev/null

# Start the workload first so the monitor can attach to a live PID.
"${repo_dir}/output/bin/test_memory" >"${tmp_dir}/target.out" 2>"${tmp_dir}/target.err" &
target_pid=$!
sleep 1

# Read the PID printed by the workload itself.
monitor_pid="$(awk '/PID:/ {print $2; exit}' "${tmp_dir}/target.out")"
if [[ -z "${monitor_pid}" ]]; then
    echo "failed to read target PID" >&2
    cat "${tmp_dir}/target.out" >&2 || true
    cat "${tmp_dir}/target.err" >&2 || true
    exit 1
fi

# Run the monitor long enough to emit realtime lines and detail logs.
(
    cd "${tmp_dir}"
    timeout 6s "${repo_dir}/output/bin/memory_monitor" "${monitor_pid}" \
        >"${tmp_dir}/monitor.out" 2>"${tmp_dir}/monitor.err" || status=$?
    if [[ "${status:-0}" != "0" && "${status:-0}" != "124" ]]; then
        cat "${tmp_dir}/monitor.out" >&2 || true
        cat "${tmp_dir}/monitor.err" >&2 || true
        exit "${status:-1}"
    fi
)

# Check the console output and the three detail logs.
awk -f "${repo_dir}/tools/check_memory_output.awk" \
    "${tmp_dir}/monitor.out" \
    "${tmp_dir}/thread_memory_monitor_fault.log" \
    "${tmp_dir}/thread_memory_monitor_alloc.log" \
    "${tmp_dir}/thread_memory_monitor_reclaim.log"

echo "log_dir=${tmp_dir}"
