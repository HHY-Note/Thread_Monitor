#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

static volatile uint64_t sink;

static long current_tid(void)
{
    return syscall(SYS_gettid);
}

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

static void chain_a3(void)
{
    burn_cpu(800000, 0x11111111ULL);
}

static void chain_a2(void)
{
    chain_a3();
}

static void chain_a1(void)
{
    chain_a2();
}

static void chain_b4(void)
{
    burn_cpu(800000, 0x22222222ULL);
}

static void chain_b3(void)
{
    chain_b4();
}

static void chain_b2(void)
{
    chain_b3();
}

static void chain_b1(void)
{
    chain_b2();
}

static void short_wait(void)
{
    struct timespec ts = {
        .tv_sec = 0,
        .tv_nsec = 1000000,
    };

    nanosleep(&ts, NULL);
}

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
