#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static volatile uint64_t sink;
static pthread_mutex_t test_mutex = PTHREAD_MUTEX_INITIALIZER;
static int request_fds[2];
static int pipe_fds[2];
static int random_fd;
static char *random_buf;

// 获取当前线程的内核 TID。
// 监控程序按 TID 精确指定目标线程，所以测试程序启动后会把这个值打印出来。
static long current_tid(void)
{
    return syscall(SYS_gettid);
}

// 执行一段纯用户态计算来稳定消耗 CPU。
// volatile 全局变量 sink 会保存结果，防止编译器把这段计算优化掉。
static void burn_cpu(unsigned int rounds, uint64_t seed)
{
    uint64_t value = seed;
    unsigned int i;

    for (i = 0; i < rounds; i++) {
        value ^= value << 7;
        value ^= value >> 9;
        value += i + 0x9e3779b97f4a7c15ULL;
    }
    sink += value;
}

// 深用户态调用链的叶子函数。
// 烟测会检查 CALL 日志中是否能看到 deep_busy_leaf，验证用户栈调用关系。
static void deep_busy_leaf(void)
{
    burn_cpu(3000000, 0x4444ULL);
}

// 深用户态调用链第四层。
static void deep_level_4(void)
{
    deep_busy_leaf();
}

// 深用户态调用链第三层。
static void deep_level_3(void)
{
    deep_level_4();
}

// 深用户态调用链第二层。
static void deep_level_2(void)
{
    deep_level_3();
}

// 深用户态调用链入口。
static void deep_level_1(void)
{
    deep_level_2();
}

// 执行大块 /dev/urandom read，让目标线程在内核态消耗可采样 CPU 时间。
// 这条路径用于验证 source=KERNEL 的 CALL 记录。
static void kernel_read_random(void)
{
    ssize_t n;

    n = read(random_fd, random_buf, 4 * 1024 * 1024);
    if (n <= 0) {
        fprintf(stderr, "read /dev/urandom failed: %s\n", strerror(errno));
        exit(1);
    }
    sink += (unsigned char)random_buf[0] + (unsigned char)random_buf[(size_t)n - 1];
}

// 内核态调用测试的用户态包装层第二层。
static void kernel_wrapper_2(void)
{
    kernel_read_random();
}

// 内核态调用测试的用户态包装层第一层。
static void kernel_wrapper_1(void)
{
    kernel_wrapper_2();
}

// 产生 SCHED WAIT：目标线程主动 nanosleep。
static void do_sched_wait(void)
{
    struct timespec ts = {
        .tv_sec = 0,
        .tv_nsec = 2000000,
    };

    nanosleep(&ts, NULL);
}

// 产生 LOCK WAIT：主线程等待后台线程周期性持有的互斥锁。
static void do_lock_wait(void)
{
    pthread_mutex_lock(&test_mutex);
    pthread_mutex_unlock(&test_mutex);
}

// 产生 IO WAIT：主线程阻塞读取管道，直到后台线程写入一个字节。
static void do_io_wait(void)
{
    const char request = 'r';
    char reply;

    while (write(request_fds[1], &request, 1) < 0 && errno == EINTR)
        ;
    while (read(pipe_fds[0], &reply, 1) < 0 && errno == EINTR)
        ;
}

// 后台线程周期性持有互斥锁，为主线程制造 LOCK WAIT。
static void *mutex_owner(void *arg)
{
    (void)arg;

    while (1) {
        pthread_mutex_lock(&test_mutex);
        usleep(5000);
        pthread_mutex_unlock(&test_mutex);
        usleep(1000);
    }
    return NULL;
}

// 后台线程周期性写管道，为主线程制造 IO WAIT。
static void *pipe_writer(void *arg)
{
    const char reply = 'x';
    char request;

    (void)arg;
    while (1) {
        while (read(request_fds[0], &request, 1) < 0 && errno == EINTR)
            ;
        usleep(8000);
        if (write(pipe_fds[1], &reply, 1) < 0 && errno != EINTR)
            return NULL;
    }
    return NULL;
}

// 综合测试入口。
// 主线程循环制造 CPU、USER CALL、KERNEL CALL、SCHED WAIT、LOCK WAIT、IO WAIT 六类场景。
int main(void)
{
    pthread_t owner;
    pthread_t writer;

    random_fd = open("/dev/urandom", O_RDONLY);
    if (random_fd < 0) {
        fprintf(stderr, "open /dev/urandom failed: %s\n", strerror(errno));
        return 1;
    }

    random_buf = malloc(4 * 1024 * 1024);
    if (!random_buf) {
        fprintf(stderr, "malloc failed\n");
        return 1;
    }

    if (pipe(request_fds) != 0 || pipe(pipe_fds) != 0) {
        fprintf(stderr, "pipe failed: %s\n", strerror(errno));
        return 1;
    }

    if (pthread_create(&owner, NULL, mutex_owner, NULL) != 0 ||
        pthread_create(&writer, NULL, pipe_writer, NULL) != 0) {
        fprintf(stderr, "pthread_create failed\n");
        return 1;
    }

    printf("PID: %d\n", getpid());
    printf("TID: %ld\n", current_tid());
    fflush(stdout);

    while (1) {
        deep_level_1();
        kernel_wrapper_1();
        burn_cpu(600000, 0xabcdefULL);
        do_sched_wait();
        burn_cpu(600000, 0x123456ULL);
        do_lock_wait();
        burn_cpu(600000, 0x789abcULL);
        do_io_wait();
    }
    return 0;
}
