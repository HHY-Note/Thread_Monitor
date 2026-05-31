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

// 获取当前线程的内核 TID。
// 监控程序按 TID 精确指定目标线程，所以测试程序启动后会把这个值打印出来。
static long current_tid(void)
{
    return syscall(SYS_gettid);
}

// 通过 /dev/urandom 大块 read 让目标线程在内核态消耗可采样的 CPU 时间。
// 读取结果写入 volatile 全局变量，防止编译器删除这条测试路径。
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

// 用户态包装函数第二层。
// 它让内核态 CPU 测试也保留一层可见的用户态调用关系。
static void user_wrapper_2(int fd, char *buf, size_t len)
{
    kernel_read_random(fd, buf, len);
}

// 用户态包装函数第一层。
// 主循环从这里进入 /dev/urandom read 路径，用于验证 CALL 和内核栈采样。
static void user_wrapper_1(int fd, char *buf, size_t len)
{
    user_wrapper_2(fd, buf, len);
}

// 内核态 CPU 测试程序入口。
// 它打开 /dev/urandom 后持续执行大块 read，供监控器观察内核态 onCPU 行为。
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
