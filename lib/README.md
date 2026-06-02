# 本地依赖

这个目录用于放项目内本地依赖头文件和库文件。

约定布局：

```text
lib/include/       # 依赖头文件，例如 bpf/libbpf.h 和 gelf.h
lib/libbpf.a       # 可选的静态 libbpf
lib/libelf.a       # 可选的静态 libelf
lib/libz.a         # 可选的静态 zlib
lib/lib*.so*       # 可选的动态库
lib/licenses/      # 随库一起保留的版权说明
```

当 `libbpf.a`、`libelf.a`、`libz.a` 同时存在时，Makefile 会直接静态链接它们。如果这里放的是动态库，`output/bin/` 下的程序会带上指向本目录的 rpath。默认构建要求使用本目录中的依赖；只有显式 `make USE_SYSTEM_DEPS=1` 才允许退回系统库。

当前随项目放入的是 x86_64 Linux 静态库：

```text
libbpf 1.7.0
libelf 0.195
zlib    1.3.2
```

这些静态库适合在兼容的 x86_64 Linux 环境中使用。换成 ARM、LoongArch 或其他架构时，需要重新准备对应架构的本地依赖库。

库文件来源：

```text
libbpf  官方源码 tag v1.7.0
libelf  elfutils 官方源码 0.195
zlib    官方源码 1.3.2
```

对应版权说明保存在 `lib/licenses/`。
