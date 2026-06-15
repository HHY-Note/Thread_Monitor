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

# Read the TIDs printed by the workload itself.
mapfile -t monitor_tids < <(awk '/TID:/ {print $2}' "${tmp_dir}/target.out" | head -n 2)
if [[ "${#monitor_tids[@]}" -lt 2 ]]; then
    echo "failed to read target TIDs" >&2
    cat "${tmp_dir}/target.out" >&2 || true
    cat "${tmp_dir}/target.err" >&2 || true
    exit 1
fi

# Run the monitor long enough to emit realtime lines.
(
    cd "${tmp_dir}"
    timeout 6s "${repo_dir}/output/bin/memory_monitor" "${monitor_tids[@]}" \
        >"${tmp_dir}/monitor.out" 2>"${tmp_dir}/monitor.err" || status=$?
    if [[ "${status:-0}" != "0" && "${status:-0}" != "124" ]]; then
        cat "${tmp_dir}/monitor.out" >&2 || true
        cat "${tmp_dir}/monitor.err" >&2 || true
        exit "${status:-1}"
    fi
)

# Check the console output.
awk -f "${repo_dir}/tools/check_memory_output.awk" \
    "${tmp_dir}/monitor.out"

if grep -q 'type=MEM_RT_ALLOC' "${tmp_dir}/monitor.out"; then
    echo "allocation events should not be printed to console" >&2
    exit 1
fi

# Check the allocation event log written by the monitor working directory.
target_tids="$(IFS=,; echo "${monitor_tids[*]}")"
awk -v target_tids="${target_tids}" -f "${repo_dir}/tools/check_memory_alloc_log.awk" \
    "${tmp_dir}/memory_monitor_alloc.log"

echo "tmp_dir=${tmp_dir}"
