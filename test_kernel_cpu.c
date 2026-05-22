#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static volatile uint64_t sink;

/* 返回当前内核线程 ID，便于采集器精确指定目标线程。 */
static long current_tid(void)
{
    return syscall(SYS_gettid);
}

/* 通过 /dev/urandom 大块 read 让目标线程在内核态消耗可采样的 CPU 时间。 */
static void kernel_read_random(int fd, char *buf, size_t len)
{
    ssize_t n;

    n = read(fd, buf, len);
    if (n < 0) {
        fprintf(stderr, "read /dev/urandom failed: %s\n", strerror(errno));
        exit(1);
    }
    sink += (unsigned char)buf[0] + (unsigned char)buf[(size_t)n - 1];
}

static void user_wrapper_2(int fd, char *buf, size_t len)
{
    kernel_read_random(fd, buf, len);
}

static void user_wrapper_1(int fd, char *buf, size_t len)
{
    user_wrapper_2(fd, buf, len);
}

int main(void)
{
    const size_t len = 8 * 1024 * 1024;
    char *buf;
    int fd;

    fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "open /dev/urandom failed: %s\n", strerror(errno));
        return 1;
    }

    buf = malloc(len);
    if (!buf) {
        fprintf(stderr, "malloc failed\n");
        return 1;
    }

    printf("PID: %d\n", getpid());
    printf("TID: %ld\n", current_tid());
    fflush(stdout);

    while (1)
        user_wrapper_1(fd, buf, len);
}
