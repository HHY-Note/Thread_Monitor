#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

// 防止编译器优化掉测试进程对匿名映射的读写。
static volatile uint64_t sink;

// 按页写入并读取映射，稳定触发缺页和 RSS 变化。
static void touch_mapping(unsigned char *mem, size_t len)
{
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    size_t i;

    for (i = 0; i < len; i += page)
        mem[i] = (unsigned char)i;
    for (i = 0; i < len; i += page)
        sink += mem[i];
}

// 测试入口：循环申请、访问、释放匿名内存供监测程序采样。
int main(void)
{
    const size_t len = 64 * 1024 * 1024;

    printf("PID: %d\n", getpid());
    fflush(stdout);

    while (1) {
        // 每轮重新 mmap 一段匿名内存，制造分配、缺页和释放事件。
        unsigned char *mem = mmap(NULL, len, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mem == MAP_FAILED) {
            fprintf(stderr, "mmap failed: %s\n", strerror(errno));
            return 1;
        }
        touch_mapping(mem, len);
        usleep(200000);
        munmap(mem, len);
        usleep(200000);
    }
}
