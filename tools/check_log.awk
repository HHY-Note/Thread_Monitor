# 校验 thread_cpu_monitor_{cpu,wait,call,summary}.log 的基础一致性。
# 用法：awk -f tools/check_log.awk thread_cpu_monitor_*.log

function val(name,    i, a) {
    for (i = 1; i <= NF; i++) {
        if ($i ~ "^" name "=") {
            split($i, a, "=");
            return a[2];
        }
    }
    return "";
}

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
        complete = val("complete");

        cpu_sum += dur;
        if (complete != "0" && complete != "1")
            fail("bad_cpu_complete", NR, $0);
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

        offcpu_sum += offcpu;
        blocked_sum += blocked;
        runq_sum += runq;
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
        call_symbol = val("callee");
        complete = val("complete");
        reason = val("reason");
        samples = val("samples") + 0;
        if ($0 !~ /(^| )user_stack=/ || $0 !~ /(^| )kernel_stack=/)
            fail("missing_call_stack_fields", NR, $0);
        if ($0 !~ /(^| )ts=/ || $0 !~ /(^| )cpu_at=/)
            fail("missing_call_time_fields", NR, $0);
        if (reason != "sample" && reason != "exit" && reason != "flush")
            fail("bad_call_reason", NR, $0);
        if (reason == "sample" && complete != "0")
            fail("bad_sample_complete", NR, $0);
        if (reason == "exit" && complete != "1")
            fail("bad_exit_complete", NR, $0);
        if (reason == "flush" && complete != "0")
            fail("bad_flush_complete", NR, $0);
        if (complete == "0" && val("samples") == "1" && val("cpu_dur") == "0")
            fail("bad_empty_incomplete_call", NR, $0);
        if (samples <= 0)
            fail("bad_call_counts", NR, $0);
        if (ENVIRON["REQUIRE_DEEP_CALL_STABILITY"] == "1" &&
            call_symbol == "busy_leaf" && reason == "sample")
            deep_busy_leaf_complete++;
        if (ENVIRON["REQUIRE_ONCPU_KERNEL_STACK"] == "1" &&
            val("kernel_stack") != "")
            oncpu_kernel_stack_seen++;
        if (reason == "sample")
            call_sample_count++;
    } else if (type == "SUMMARY") {
        summary_seen++;
        summary_cpu = val("cpu_total") + 0;
        summary_offcpu = val("offcpu_total") + 0;
        summary_runq = val("runq_total") + 0;
        summary_lock = val("lock_wait") + 0;
        summary_io = val("io_wait") + 0;
        summary_sched = val("sched_wait") + 0;
        summary_unknown = val("unknown_wait") + 0;
        summary_loss = val("loss") + 0;
    }
}

END {
    wait_class_sum = summary_lock + summary_io + summary_sched + summary_unknown;
    if (summary_seen == 0)
        fail("missing_summary", 0, "");
    if (summary_cpu != cpu_sum)
        fail("bad_summary_cpu", 0, "summary=" summary_cpu " sum=" cpu_sum);
    if (summary_offcpu != offcpu_sum)
        fail("bad_summary_offcpu", 0, "summary=" summary_offcpu " sum=" offcpu_sum);
    if (summary_runq != runq_sum)
        fail("bad_summary_runq", 0, "summary=" summary_runq " sum=" runq_sum);
    if (wait_class_sum != blocked_sum)
        fail("bad_summary_wait_class", 0, "summary=" wait_class_sum " sum=" blocked_sum);
    if (ENVIRON["REQUIRE_WAIT_COVERAGE"] == "1") {
        if (wait_count["LOCK"] == 0)
            fail("missing_lock_wait", 0, "");
        if (wait_count["IO"] == 0)
            fail("missing_io_wait", 0, "");
        if (wait_count["SCHED"] == 0)
            fail("missing_sched_wait", 0, "");
    }
    if (ENVIRON["REQUIRE_DEEP_CALL_STABILITY"] == "1" && deep_busy_leaf_complete == 0)
        fail("missing_deep_realtime_call", 0, "");
    if (ENVIRON["REQUIRE_ONCPU_KERNEL_STACK"] == "1" && oncpu_kernel_stack_seen == 0)
        fail("missing_oncpu_kernel_stack", 0, "");
    if (ENVIRON["REQUIRE_CALL_SAMPLES"] == "1" && call_sample_count == 0)
        fail("missing_realtime_call_samples", 0, "");

    print "CPU", type_count["CPU"], "WAIT", type_count["WAIT"], \
          "CALL", type_count["CALL"], "SUMMARY", type_count["SUMMARY"];
    print "wait_LOCK", wait_count["LOCK"] + 0, "wait_IO", wait_count["IO"] + 0, \
          "wait_SCHED", wait_count["SCHED"] + 0, "wait_UNKNOWN", wait_count["UNKNOWN"] + 0;
    print "cpu_total", summary_cpu, "offcpu_total", summary_offcpu, \
          "blocked_total", blocked_sum, "runq_total", summary_runq, "loss", summary_loss;
    print "errors", bad + 0;
    exit bad ? 1 : 0;
}
