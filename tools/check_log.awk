# 校验 thread_cpu_monitor_{cpu,wait,call}.log 的基础一致性。
# 用法：awk -f tools/check_log.awk thread_cpu_monitor_{cpu,wait,call}.log

# 从当前日志行中读取 name=value 格式字段的值。
function val(name,    i, a) {
    for (i = 1; i <= NF; i++) {
        if ($i ~ "^" name "=") {
            split($i, a, "=");
            return a[2];
        }
    }
    return "";
}

# 记录一条日志校验失败信息，并累计错误数量。
function fail(kind, line, detail) {
    print kind, "line=" line, detail;
    bad++;
}

{
    type = val("type");
    type_count[type]++;

    if (type == "CPU") {
        start = val("start") + 0;
        end = val("end") + 0;
        dur = val("dur") + 0;
        total = val("cpu_total") + 0;

        if (end - start != dur)
            fail("bad_cpu_duration", NR, $0);
        if (seen_cpu_total && total < last_cpu_total)
            fail("bad_cpu_total_backwards", NR, $0);
        last_cpu_total = total;
        seen_cpu_total = 1;
    } else if (type == "WAIT") {
        out = val("out") + 0;
        in_time = val("in") + 0;
        offcpu = val("offcpu") + 0;
        blocked = val("blocked") + 0;
        runq = val("runq") + 0;
        wait_type = val("wait");

        wait_count[wait_type]++;
        if ($0 !~ /(^| )user_stack=/ || $0 !~ /(^| )kernel_stack=/)
            fail("missing_wait_stack_fields", NR, $0);
        if (in_time - out != offcpu)
            fail("bad_wait_duration", NR, $0);
        if (blocked + runq != offcpu)
            fail("bad_wait_split", NR, $0);
        if (wait_type != "LOCK" && wait_type != "IO" &&
            wait_type != "SCHED" && wait_type != "UNKNOWN")
            fail("bad_wait_type", NR, $0);
    } else if (type == "CALL") {
        call_symbol = val("func");
        source = val("source");
        if ($0 !~ /(^| )stack=/)
            fail("missing_call_stack", NR, $0);
        if ($0 !~ /(^| )ts=/ || $0 !~ /(^| )cpu_dur=/)
            fail("missing_call_time_fields", NR, $0);
        if (call_symbol == "" || val("depth") == "")
            fail("missing_call_frame", NR, $0);
        if (source != "USER" && source != "KERNEL")
            fail("bad_call_source", NR, $0);
        if (val("cpu_dur") + 0 < 0)
            fail("bad_call_duration", NR, $0);
        if (source == "USER")
            user_call_count++;
        if (source == "KERNEL")
            kernel_call_count++;
        if (source == "USER" && call_symbol == "deep_busy_leaf")
            deep_busy_leaf_seen++;
        if (source == "KERNEL" && val("stack") != "")
            kernel_stack_seen++;
        call_sample_count++;
    }
}

END {
    if (ENVIRON["REQUIRE_WAIT_COVERAGE"] == "1") {
        if (wait_count["LOCK"] == 0)
            fail("missing_lock_wait", 0, "");
        if (wait_count["IO"] == 0)
            fail("missing_io_wait", 0, "");
        if (wait_count["SCHED"] == 0)
            fail("missing_sched_wait", 0, "");
    }
    if (ENVIRON["REQUIRE_CALL_COVERAGE"] == "1") {
        if (call_sample_count == 0)
            fail("missing_realtime_call_samples", 0, "");
        if (user_call_count == 0)
            fail("missing_user_call", 0, "");
        if (kernel_call_count == 0)
            fail("missing_kernel_call", 0, "");
        if (deep_busy_leaf_seen == 0)
            fail("missing_deep_user_call", 0, "");
        if (kernel_stack_seen == 0)
            fail("missing_kernel_stack_call", 0, "");
    }

    print "CPU", type_count["CPU"], "WAIT", type_count["WAIT"], \
          "CALL", type_count["CALL"];
    print "wait_LOCK", wait_count["LOCK"] + 0, "wait_IO", wait_count["IO"] + 0, \
          "wait_SCHED", wait_count["SCHED"] + 0, "wait_UNKNOWN", wait_count["UNKNOWN"] + 0;
    print "errors", bad + 0;
    exit bad ? 1 : 0;
}
