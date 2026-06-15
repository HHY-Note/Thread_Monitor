# Extract key=value fields from one allocation log line.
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

BEGIN {
    if (target_tids != "") {
        n = split(target_tids, tids, ",");
        for (i = 1; i <= n; i++)
            required[tids[i]] = 1;
    }
}

{
    type = val("type");
    if (type != "MEM_ALLOC_EVENT")
        next;

    alloc_count++;
    if (val("tid") == "" || val("tgid") == "" || val("ts_ns") == "" ||
        val("cpu") == "" || val("gfp_flags") == "" || val("preferred_nid") == "" ||
        val("order") == "" || val("pages") == "" || val("success") == "" ||
        val("alloc_fail") == "" || val("duration_ns") == "" || val("huge") == "" ||
        val("huge_pages") == "" || val("zone_free_pages") == "" ||
        val("zone_low_pages") == "" || val("zone_high_pages") == "")
        fail("missing_alloc_event_field", NR, $0);

    if ((val("success") + 0) != 0 && (val("success") + 0) != 1)
        fail("bad_success", NR, $0);
    if ((val("alloc_fail") + 0) != 0 && (val("alloc_fail") + 0) != 1)
        fail("bad_alloc_fail", NR, $0);
    if ((val("success") + 0) + (val("alloc_fail") + 0) != 1)
        fail("bad_success_fail_pair", NR, $0);
    if (val("pages") + 0 < 1)
        fail("bad_pages", NR, $0);
    if ((val("huge") + 0) == 0 && (val("huge_pages") + 0) != 0)
        fail("bad_huge_pages", NR, $0);
    if (target_tids != "" && !(val("tid") in required))
        fail("unexpected_tid", NR, $0);
    if (target_tids != "")
        seen[val("tid")]++;
}

END {
    if (alloc_count == 0)
        fail("missing_mem_alloc_event", 0, "");
    for (tid in required) {
        if (seen[tid] == 0)
            fail("missing_target_tid", 0, tid);
    }

    print "MEM_ALLOC_EVENT", alloc_count + 0;
    print "errors", bad + 0;
    exit bad ? 1 : 0;
}
