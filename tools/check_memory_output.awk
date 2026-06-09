# Extract key=value fields from one monitor output line.
function val(name,    i, a) {
    for (i = 1; i <= NF; i++) {
        if ($i ~ "^" name "=") {
            split($i, a, "=");
            return a[2];
        }
    }
    return "";
}

# Record one validation failure and keep scanning remaining lines.
function fail(kind, line, detail) {
    print kind, "line=" line, detail;
    bad++;
}

{
    type = val("type");
    # Validate the process memory snapshot line.
    if (type == "MEM_RT_STAT") {
        stat_count++;
        if (val("rss_kb") == "" || val("vmsize_kb") == "" ||
            val("vmpte_kb") == "" || val("vmstk_kb") == "" ||
            val("vmswap_kb") == "" || val("mem_pct_x100") == "")
            fail("missing_stat_field", NR, $0);
        if (val("rss_kb") + 0 < 0 || val("mem_pct_x100") + 0 < 0)
            fail("bad_stat_value", NR, $0);
    # Validate the page-fault realtime line.
    } else if (type == "MEM_RT_FAULT") {
        fault_count++;
        if (val("minor") == "" || val("major") == "" ||
            val("minor_per_sec_x100") == "" || val("major_per_sec_x100") == "" ||
            val("proc_minflt") == "" || val("proc_majflt") == "")
            fail("missing_fault_field", NR, $0);
    # Validate the allocation realtime line.
    } else if (type == "MEM_RT_ALLOC") {
        alloc_count++;
        if (val("alloc_pages") == "" || val("free_pages") == "" ||
            val("avg_ns") == "" || val("max_ns") == "")
            fail("missing_alloc_field", NR, $0);
        if ((val("alloc_events") + val("alloc_fail")) > 0 &&
            val("avg_ns") + 0 > val("max_ns") + 0)
            fail("bad_alloc_avg", NR, $0);
    # Validate the reclaim and writeback realtime line.
    } else if (type == "MEM_RT_RECLAIM") {
        reclaim_count++;
        if (val("pgscan_kswapd") == "" || val("pgscan_direct") == "" ||
            val("pgsteal_kswapd") == "" || val("pgsteal_direct") == "" ||
            val("dirty_pages") == "" || val("writeback_pages") == "" ||
            val("dirtied") == "" || val("written") == "")
            fail("missing_reclaim_field", NR, $0);
    # Detail logs must keep the minimal identity fields.
    } else if (type ~ /^MEM_.*_DETAIL$/) {
        detail_count++;
        if (val("tid") == "" || val("ts") == "")
            fail("missing_detail_identity", NR, $0);
    }
}

END {
    # A valid smoke output must contain all four realtime line types.
    if (stat_count == 0)
        fail("missing_rt_stat", 0, "");
    if (fault_count == 0)
        fail("missing_rt_fault", 0, "");
    if (alloc_count == 0)
        fail("missing_rt_alloc", 0, "");
    if (reclaim_count == 0)
        fail("missing_rt_reclaim", 0, "");

    print "MEM_RT_STAT", stat_count + 0, "MEM_RT_FAULT", fault_count + 0, \
          "MEM_RT_ALLOC", alloc_count + 0, "MEM_RT_RECLAIM", reclaim_count + 0, \
          "DETAIL", detail_count + 0;
    print "errors", bad + 0;
    exit bad ? 1 : 0;
}
