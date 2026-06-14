#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <pthread.h>
#include <unistd.h>

// 防止编译器优化掉测试进程对匿名映射的读写。
static volatile uint64_t sink;

// 按页写入并读取映射，稳定触发 RSS 变化和页分配活动。
static void touch_mapping(unsigned char *mem, size_t len)
{
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    size_t i;

    for (i = 0; i < len; i += page)
        mem[i] = (unsigned char)i;
    for (i = 0; i < len; i += page)
        sink += mem[i];
}

static void *worker(void *arg)
{
    const size_t len = 64 * 1024 * 1024;

    (void)arg;
    printf("TID: %ld\n", syscall(SYS_gettid));
    fflush(stdout);

    while (1) {
        // 每轮重新 mmap 一段匿名内存，制造分配、访问和释放活动。
        unsigned char *mem = mmap(NULL, len, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mem == MAP_FAILED) {
            fprintf(stderr, "mmap failed: %s\n", strerror(errno));
            return NULL;
        }
        touch_mapping(mem, len);
        usleep(200000);
        munmap(mem, len);
        usleep(200000);
    }
}

// 测试入口：两个线程循环申请、访问、释放匿名内存供监测程序采样。
int main(void)
{
    pthread_t thread;

    if (pthread_create(&thread, NULL, worker, NULL) != 0) {
        fprintf(stderr, "pthread_create failed\n");
        return 1;
    }
    worker(NULL);
    return 0;
}
