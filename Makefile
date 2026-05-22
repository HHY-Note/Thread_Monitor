# 构建输出目录。生成的 BPF 对象、skeleton 和最终程序都放在这里。
OUTPUT := .output

# 可通过环境变量覆盖工具链，例如 make CLANG=clang-18。
CLANG ?= clang
CC ?= cc
BPFTOOL ?= bpftool

ARCH ?= $(shell uname -m | sed 's/x86_64/x86/' \
                 | sed 's/aarch64/arm64/' \
                 | sed 's/arm.*/arm/' \
                 | sed 's/loongarch64/loongarch/')

# BPF 和用户态都需要 include/；用户态还需要 .output 中生成的 skeleton。
INCLUDES := -I$(OUTPUT) -Iinclude
CFLAGS := -g -O2 -Wall

BPF_CFLAGS := -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) $(INCLUDES)

# libbpf 依赖 elf/zlib。
KERNEL_LIBBPF := /usr/src/linux-headers-$(shell uname -r)/tools/bpf/resolve_btfids/libbpf/libbpf.a
ifneq ($(wildcard $(KERNEL_LIBBPF)),)
LDLIBS := $(KERNEL_LIBBPF) -lelf -lz
else
LDLIBS := -lbpf -lelf -lz
endif

APP := $(OUTPUT)/thread_cpu_monitor
TEST_APP := $(OUTPUT)/test
TEST_WAITS_APP := $(OUTPUT)/test_waits
TEST_DEEP_STACK_APP := $(OUTPUT)/test_deep_stack
TEST_KERNEL_CPU_APP := $(OUTPUT)/test_kernel_cpu
BPF_OBJ := $(OUTPUT)/thread_cpu_monitor.bpf.o
SKEL := $(OUTPUT)/thread_cpu_monitor.skel.h
VMLINUX := $(OUTPUT)/vmlinux.h

.PHONY: all test check-log check-args vmlinux clean clean-generated

all: $(APP)

test: $(TEST_APP) $(TEST_WAITS_APP) $(TEST_DEEP_STACK_APP) $(TEST_KERNEL_CPU_APP) check-log check-args

check-log:
	tools/test_check_log.sh

check-args: $(APP)
	tools/test_args.sh

vmlinux: $(VMLINUX)

$(OUTPUT):
	mkdir -p $(OUTPUT)

$(VMLINUX): | $(OUTPUT)
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

# 编译 eBPF 程序，生成可由内核加载的 BPF ELF 对象。
$(BPF_OBJ): bpf/thread_cpu_monitor.bpf.c include/thread_cpu_monitor.h $(VMLINUX) | $(OUTPUT)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

# 根据 BPF 对象生成 libbpf skeleton，用户态用它访问 map 和程序。
$(SKEL): $(BPF_OBJ)
	$(BPFTOOL) gen skeleton $< > $@

# 编译用户态加载器。
$(OUTPUT)/thread_cpu_monitor.o: src/thread_cpu_monitor.c include/thread_cpu_monitor.h $(SKEL) | $(OUTPUT)
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

# 链接最终可执行程序。
$(APP): $(OUTPUT)/thread_cpu_monitor.o
	$(CC) $(CFLAGS) $^ $(LDLIBS) -o $@

$(TEST_APP): test.c | $(OUTPUT)
	$(CC) -g -O0 -fno-omit-frame-pointer -fno-inline -Wall $< -o $@

$(TEST_WAITS_APP): test_waits.c | $(OUTPUT)
	$(CC) -g -O0 -fno-omit-frame-pointer -fno-inline -Wall $< -pthread -o $@

$(TEST_DEEP_STACK_APP): test_deep_stack.c | $(OUTPUT)
	$(CC) -g -O0 -fno-omit-frame-pointer -fno-inline -Wall $< -o $@

$(TEST_KERNEL_CPU_APP): test_kernel_cpu.c | $(OUTPUT)
	$(CC) -g -O0 -fno-omit-frame-pointer -fno-inline -Wall $< -o $@

clean:
	rm -rf $(OUTPUT)

clean-generated: clean
	rm -f thread_cpu_monitor_*.log
