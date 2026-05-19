#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

#include "thread_cpu_monitor.h"
#include "thread_cpu_monitor.skel.h"

static FILE *event_file;

// 将 BPF 发送的每一次 on/off CPU 片段事件写入当前目录日志文件。
static int handle_event(void *ctx, void *data, size_t data_sz)
{
    const struct thread_cpu_event *event = data;
    const char *type = event->type == EVENT_ONCPU ? "ONCPU" : "OFFCPU";

    fprintf(event_file, "%s tgid=%d tid=%d cpu=%d start_ns=%llu end_ns=%llu duration_ns=%llu\n",
            type, event->tgid, event->tid, event->cpu, event->start_ns, event->end_ns,
            event->duration_ns);
    fflush(event_file);
    return 0;
}

// 遍历 thread_records，打印每个已记录线程的累计时间和最近一次片段。
static void print_thread_times(int map_fd)
{
    struct thread_key key = {}, next_key;
    int has_key = 0;

    printf("\nTHREAD CPU TIME\n");
    printf("%-8s %-8s %-5s %-12s %-12s %-18s %-18s %-12s %-18s %-18s %-12s %-8s %-8s\n",
           "TGID", "TID", "CPU", "ON_TOTAL", "OFF_TOTAL",
           "ON_START_NS", "ON_END_NS", "ON_DUR",
           "OFF_START_NS", "OFF_END_NS", "OFF_DUR", "ON#", "OFF#");

    while (bpf_map_get_next_key(map_fd, has_key ? &key : NULL, &next_key) == 0) {
        struct thread_cpu_record value = {};

        if (bpf_map_lookup_elem(map_fd, &next_key, &value) == 0) {
            printf("%-8d %-8d %-5d %-12.3f %-12.3f %-18llu %-18llu %-12.3f "
                   "%-18llu %-18llu %-12.3f %-8llu %-8llu\n",
                   next_key.tgid, next_key.tid, value.last_cpu,
                   (double)value.oncpu_ns / 1000000.0,
                   (double)value.offcpu_ns / 1000000.0,
                   value.last_on_start_ns, value.last_on_end_ns,
                   (double)value.last_on_duration_ns / 1000000.0,
                   value.last_off_start_ns, value.last_off_end_ns,
                   (double)value.last_off_duration_ns / 1000000.0,
                   value.oncpu_slices, value.offcpu_slices);
        }

        key = next_key;
        has_key = 1;
    }
}

// 程序入口：不传参数采集所有线程，传入一个或多个 TID 时只采集这些线程。
int main(int argc, char **argv)
{
    struct thread_cpu_monitor_bpf *skel = NULL;
    struct ring_buffer *rb = NULL;
    struct rlimit rlim = {
        .rlim_cur = RLIM_INFINITY,
        .rlim_max = RLIM_INFINITY,
    };
    time_t last_print;
    int target_tids[MAX_TARGET_TIDS];
    int target_count = argc - 1;
    int err = 0;
    int i;

    if (target_count > MAX_TARGET_TIDS) {
        fprintf(stderr, "too many TIDs, max %d\n", MAX_TARGET_TIDS);
        return 1;
    }

    for (i = 0; i < target_count; i++) {
        char *end = NULL;
        long tid;

        errno = 0;
        tid = strtol(argv[i + 1], &end, 10);
        if (errno || *end != '\0' || tid <= 0 || tid > INT_MAX) {
            fprintf(stderr, "Usage: %s [TID ...]\n", argv[0]);
            return 1;
        }
        target_tids[i] = (int)tid;
    }

    if (setrlimit(RLIMIT_MEMLOCK, &rlim))
        fprintf(stderr, "warning: failed to increase rlimit: %s\n", strerror(errno));

    skel = thread_cpu_monitor_bpf__open();
    if (!skel) {
        fprintf(stderr, "failed to open BPF skeleton\n");
        return 1;
    }

    skel->rodata->filter_enabled = target_count > 0;
    err = thread_cpu_monitor_bpf__load(skel);
    if (err) {
        fprintf(stderr, "failed to load BPF skeleton: %d\n", err);
        goto cleanup;
    }

    for (i = 0; i < target_count; i++) {
        unsigned char enabled = 1;

        err = bpf_map_update_elem(bpf_map__fd(skel->maps.target_tids), &target_tids[i],
                                  &enabled, BPF_ANY);
        if (err) {
            fprintf(stderr, "failed to add target TID %d: %s\n", target_tids[i], strerror(errno));
            goto cleanup;
        }
    }

    err = thread_cpu_monitor_bpf__attach(skel);
    if (err) {
        fprintf(stderr, "failed to attach BPF skeleton: %d\n", err);
        goto cleanup;
    }

    event_file = fopen("thread_cpu_events.log", "w");
    if (!event_file) {
        fprintf(stderr, "failed to open thread_cpu_events.log: %s\n", strerror(errno));
        err = 1;
        goto cleanup;
    }

    rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "failed to create ring buffer\n");
        err = 1;
        goto cleanup;
    }

    if (target_count == 0) {
        printf("Monitoring all threads\n");
    } else {
        printf("Monitoring TIDs");
        for (i = 0; i < target_count; i++)
            printf(" %d", target_tids[i]);
        printf("\n");
    }

    last_print = time(NULL);
    while (1) {
        ring_buffer__poll(rb, 100);
        if (time(NULL) - last_print >= 1) {
            print_thread_times(bpf_map__fd(skel->maps.thread_records));
            fflush(stdout);
            last_print = time(NULL);
        }
    }

cleanup:
    ring_buffer__free(rb);
    if (event_file)
        fclose(event_file);
    thread_cpu_monitor_bpf__destroy(skel);
    return err < 0 ? -err : err;
}
