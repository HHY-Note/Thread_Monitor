#!/usr/bin/env bash
set -euo pipefail

# 校验不需要 BPF 权限即可完成的参数入口，避免错误目标进入 map 配置。

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
app="${repo_dir}/output/bin/thread_cpu_monitor"
tmp_dir="$(mktemp -d /tmp/thread_cpu_monitor_args.XXXXXX)"
trap 'rm -rf "${tmp_dir}"' EXIT

# 执行一个预期失败的命令，并确认 stderr 中包含指定错误信息。
expect_fail() {
    local name="$1"
    local pattern="$2"
    shift 2

    if "${app}" "$@" >"${tmp_dir}/${name}.out" 2>"${tmp_dir}/${name}.err"; then
        echo "${name}: command unexpectedly succeeded" >&2
        exit 1
    fi
    if ! grep -q "${pattern}" "${tmp_dir}/${name}.err"; then
        echo "${name}: missing expected error '${pattern}'" >&2
        cat "${tmp_dir}/${name}.err" >&2
        exit 1
    fi
}

expect_fail invalid_text "invalid TID" abc
expect_fail invalid_zero "invalid TID" 0
expect_fail missing_tid "failed to read target tid" 999999999
expect_fail too_many_tids "too many TIDs" $(seq 1 1025)

echo "argument self-test passed"
