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

/* 返回当前内核线程 ID，便于采集器精确指定目标线程。 */
static long current_tid(void)
{
    return syscall(SYS_gettid);
}

/* 生成稳定的用户态 onCPU 调用栈，供 CALL 统计验证。 */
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

/* 产生明确的 SCHED 等待栈。 */
static void do_sched_wait(void)
{
    struct timespec ts = {
        .tv_sec = 0,
        .tv_nsec = 2000000,
    };

    nanosleep(&ts, NULL);
}

/* 产生明确的 LOCK 等待栈。 */
static void do_lock_wait(void)
{
    pthread_mutex_lock(&test_mutex);
    pthread_mutex_unlock(&test_mutex);
}

/* 产生明确的 IO 等待栈。 */
static void do_io_wait(void)
{
    char byte;

    usleep(5000);
    while (read(pipe_fds[0], &byte, 1) < 0 && errno == EINTR)
        ;
}

/* 周期性持有互斥锁，让主线程阻塞在 pthread_mutex_lock。 */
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

/* 周期性写管道，让主线程阻塞在 read。 */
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

/* 主线程交替制造 CPU、SCHED、LOCK、IO 四类观测场景。 */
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
