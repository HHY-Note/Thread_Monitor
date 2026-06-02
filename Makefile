# 构建输出目录。生成头文件、中间对象和最终程序分目录保存。
OUTPUT := output
GEN_DIR := $(OUTPUT)/generated
OBJ_DIR := $(OUTPUT)/obj
BIN_DIR := $(OUTPUT)/bin

# 项目内依赖目录。可把本地依赖头文件放到 lib/include，把库文件放到 lib/。
LIB_DIR ?= lib
# 默认要求使用项目内依赖，避免静默退回系统旧版本。
USE_SYSTEM_DEPS ?= 0

# 可通过环境变量覆盖工具链，例如 make CLANG=clang-18。
CLANG ?= clang
CC ?= cc
BPFTOOL ?= bpftool

ARCH ?= $(shell uname -m | sed 's/x86_64/x86/' \
                 | sed 's/aarch64/arm64/' \
                 | sed 's/arm.*/arm/' \
                 | sed 's/loongarch64/loongarch/')

# BPF 和用户态都需要 include/；用户态还需要 generated/ 中生成的 skeleton。
# lib/include 用于项目内本地依赖；目录不存在时不会影响系统依赖构建。
INCLUDES := -I$(GEN_DIR) -Iinclude -I$(LIB_DIR)/include
CFLAGS := -g -O2 -Wall

BPF_CFLAGS := -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) $(INCLUDES)

# 优先使用项目内 lib/ 的依赖。静态库要求 libbpf/libelf/zlib 三个 .a 都存在；
# 如果 lib/ 下放的是 .so，则通过 rpath 让 output/bin/ 中的程序优先查找 ../../lib。
LOCAL_STATIC_LIBS := $(LIB_DIR)/libbpf.a $(LIB_DIR)/libelf.a $(LIB_DIR)/libz.a
LOCAL_SHARED_LIBS := $(wildcard $(LIB_DIR)/libbpf.so $(LIB_DIR)/libbpf.so.* \
                               $(LIB_DIR)/libelf.so $(LIB_DIR)/libelf.so.* \
                               $(LIB_DIR)/libz.so $(LIB_DIR)/libz.so.*)
KERNEL_LIBBPF := /usr/src/linux-headers-$(shell uname -r)/tools/bpf/resolve_btfids/libbpf/libbpf.a
ifeq ($(wildcard $(LOCAL_STATIC_LIBS)),$(LOCAL_STATIC_LIBS))
LDLIBS := $(LOCAL_STATIC_LIBS)
else ifneq ($(LOCAL_SHARED_LIBS),)
LDFLAGS += -L$(LIB_DIR) -Wl,-rpath,'$$ORIGIN/../../$(LIB_DIR)'
LDLIBS := -lbpf -lelf -lz
else ifeq ($(USE_SYSTEM_DEPS),1)
ifneq ($(wildcard $(KERNEL_LIBBPF)),)
LDLIBS := $(KERNEL_LIBBPF) -lelf -lz
else
LDLIBS := -lbpf -lelf -lz
endif
else
$(error missing project-local dependencies in $(LIB_DIR); keep bundled lib/ or run make USE_SYSTEM_DEPS=1 to use system libraries)
endif

APP := $(BIN_DIR)/thread_cpu_monitor
TEST_APP := $(BIN_DIR)/test
BPF_OBJ := $(OBJ_DIR)/thread_cpu_monitor.bpf.o
USER_OBJ := $(OBJ_DIR)/thread_cpu_monitor.o
SKEL := $(GEN_DIR)/thread_cpu_monitor.skel.h
VMLINUX := $(GEN_DIR)/vmlinux.h

.PHONY: all test check-log check-args vmlinux clean clean-generated

all: $(APP)

test: $(TEST_APP) check-log check-args

check-log:
	tools/test_check_log.sh

check-args: $(APP)
	tools/test_args.sh

vmlinux: $(VMLINUX)

$(GEN_DIR) $(OBJ_DIR) $(BIN_DIR):
	mkdir -p $@

$(VMLINUX): | $(GEN_DIR)
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

# 编译 eBPF 程序，生成可由内核加载的 BPF ELF 对象。
$(BPF_OBJ): bpf/thread_cpu_monitor.bpf.c include/thread_cpu_monitor.h $(VMLINUX) | $(OBJ_DIR)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

# 根据 BPF 对象生成 libbpf skeleton，用户态用它访问 map 和程序。
$(SKEL): $(BPF_OBJ) | $(GEN_DIR)
	$(BPFTOOL) gen skeleton $< > $@

# 编译用户态加载器。
$(USER_OBJ): src/thread_cpu_monitor.c include/thread_cpu_monitor.h $(SKEL) | $(OBJ_DIR)
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

# 链接最终可执行程序。
$(APP): $(USER_OBJ) | $(BIN_DIR)
	$(CC) $(CFLAGS) $^ $(LDFLAGS) $(LDLIBS) -o $@

$(TEST_APP): test.c | $(BIN_DIR)
	$(CC) -g -O0 -fno-omit-frame-pointer -fno-inline -Wall $< -pthread -o $@

clean:
	rm -rf $(OUTPUT)

clean-generated: clean
	rm -f thread_cpu_monitor_*.log
