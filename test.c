#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

static volatile uint64_t sink;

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

// 第一组调用链的叶子函数。
// 这里真正消耗 CPU，用于让采样器看到 chain_a1 -> chain_a2 -> chain_a3 的调用关系。
static void chain_a3(void)
{
    burn_cpu(800000, 0x11111111ULL);
}

// 第一组调用链的中间层。
// 保留独立函数是为了在 CALL 日志里形成清晰的多层 caller/callee 关系。
static void chain_a2(void)
{
    chain_a3();
}

// 第一组调用链的入口函数。
// 主循环调用它后，监控器应该能够采到完整的 A 链路。
static void chain_a1(void)
{
    chain_a2();
}

// 第二组调用链的叶子函数。
// 与 A 链使用不同 seed，制造另一条可区分的 CPU 调用路径。
static void chain_b4(void)
{
    burn_cpu(800000, 0x22222222ULL);
}

// 第二组调用链的第三层。
// 该层用于增加栈深度，验证 CALL 输出能覆盖连续相邻帧。
static void chain_b3(void)
{
    chain_b4();
}

// 第二组调用链的第二层。
// 它只转调下一层，用于保持测试调用栈结构稳定。
static void chain_b2(void)
{
    chain_b3();
}

// 第二组调用链的入口函数。
// 主循环调用它后，监控器应该能够采到完整的 B 链路。
static void chain_b1(void)
{
    chain_b2();
}

// 让线程短暂进入睡眠状态。
// 这样测试程序会周期性切出 CPU，便于同时产生 CPU 和 WAIT 事件。
static void short_wait(void)
{
    struct timespec ts = {
        .tv_sec = 0,
        .tv_nsec = 1000000,
    };

    nanosleep(&ts, NULL);
}

// 基础测试程序入口。
// 它打印 PID/TID 后持续交替执行两条 CPU 调用链和一次短等待，供监控器实时采集。
int main(void)
{
    printf("PID: %d\n", getpid());
    printf("TID: %ld\n", current_tid());
    fflush(stdout);

    while (1) {
        chain_a1();
        chain_b1();
        short_wait();
    }

    return 0;
}
