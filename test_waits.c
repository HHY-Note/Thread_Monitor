#define _GNU_SOURCE
#include <errno.h>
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
static int pipe_fds[2];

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

// 产生明确的 SCHED 等待栈。
// nanosleep 会让目标线程主动睡眠，监控器应把这类 WAIT 归入调度/睡眠等待。
static void do_sched_wait(void)
{
    struct timespec ts = {
        .tv_sec = 0,
        .tv_nsec = 2000000,
    };

    nanosleep(&ts, NULL);
}

// 产生明确的 LOCK 等待栈。
// 另一个线程会周期性持有互斥锁，使这里阻塞在 pthread_mutex_lock。
static void do_lock_wait(void)
{
    pthread_mutex_lock(&test_mutex);
    pthread_mutex_unlock(&test_mutex);
}

// 产生明确的 IO 等待栈。
// 当管道暂时没有数据时，read 会阻塞，监控器应把这类 WAIT 归入 IO。
static void do_io_wait(void)
{
    char byte;

    usleep(5000);
    while (read(pipe_fds[0], &byte, 1) < 0 && errno == EINTR)
        ;
}

// 后台线程：周期性持有互斥锁。
// 它为主线程制造可重复的 pthread_mutex_lock 阻塞场景。
static void *mutex_owner(void *arg)
{
    (void)arg;

    while (1) {
        pthread_mutex_lock(&test_mutex);
        usleep(3000);
        pthread_mutex_unlock(&test_mutex);
        usleep(1000);
    }
    return NULL;
}

// 后台线程：周期性向管道写入一个字节。
// 它让主线程的 read 阻塞一段时间后又能继续循环，形成稳定的 IO WAIT 样本。
static void *pipe_writer(void *arg)
{
    const char byte = 'x';

    (void)arg;
    while (1) {
        usleep(20000);
        if (write(pipe_fds[1], &byte, 1) < 0 && errno != EINTR)
            return NULL;
    }
    return NULL;
}

// WAIT 综合测试程序入口。
// 它创建辅助线程后，主线程循环制造 CPU、SCHED、LOCK、IO 四类观测场景。
int main(void)
{
    pthread_t owner;
    pthread_t writer;

    if (pipe(pipe_fds) != 0) {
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
        burn_cpu(600000, 0xabcdefULL);
        do_sched_wait();
        burn_cpu(600000, 0x123456ULL);
        do_lock_wait();
        burn_cpu(600000, 0x789abcULL);
        do_io_wait();
    }

    return 0;
}
