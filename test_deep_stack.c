#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static volatile uint64_t sink;

/* 返回当前内核线程 ID，便于采集器精确指定目标线程。 */
static long current_tid(void)
{
    return syscall(SYS_gettid);
}

/* 消耗可观测 CPU 时间，形成稳定的 onCPU 叶子函数。 */
static void busy_leaf(unsigned int rounds, uint64_t seed)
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

static void level_4(void)
{
    busy_leaf(12000000, 0x4444ULL);
}

static void level_3(void)
{
    level_4();
}

static void level_2(void)
{
    level_3();
}

static void level_1(void)
{
    level_2();
}

/* 深用户栈测试：用于验证 CALL 能实时输出多层 onCPU 调用关系。 */
int main(void)
{
    printf("PID: %d\n", getpid());
    printf("TID: %ld\n", current_tid());
    fflush(stdout);

    while (1) {
        level_1();
        nanosleep(&(struct timespec){ .tv_sec = 0, .tv_nsec = 1000000 }, NULL);
    }

    return 0;
}
