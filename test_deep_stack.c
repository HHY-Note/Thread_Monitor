#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static volatile uint64_t sink;

// 获取当前线程的内核 TID。
// 监控程序按 TID 精确指定目标线程，所以测试程序启动后会把这个值打印出来。
static long current_tid(void)
{
    return syscall(SYS_gettid);
}

// 执行较长时间的纯用户态计算。
// 该函数作为深调用链的叶子函数，保证采样器有足够机会采到完整栈。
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

// 深调用链的第四层，也是最终消耗 CPU 的一层。
// 监控器应能在 CALL 日志中看到 level_3 调用 level_4。
static void level_4(void)
{
    busy_leaf(12000000, 0x4444ULL);
}

// 深调用链的第三层。
// 它用于增加调用深度，验证相邻调用关系不会只停留在浅层函数。
static void level_3(void)
{
    level_4();
}

// 深调用链的第二层。
// 保留独立层级可以让 CALL 日志输出 level_1 -> level_2 -> level_3 等关系。
static void level_2(void)
{
    level_3();
}

// 深调用链的入口层。
// 主循环从这里进入深栈测试路径。
static void level_1(void)
{
    level_2();
}

// 深用户栈测试程序入口。
// 它打印 PID/TID 后持续运行深调用链，并短暂睡眠以产生可切换的运行节奏。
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
