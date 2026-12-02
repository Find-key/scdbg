# 测试指南

> 状态：2026-11
>
> 目标：一条命令能验证改动，关键行为有回归测试，手工测试覆盖终端交互与真实目标。
>
> 已验证环境：CMake 4.2.3 / GCC 15.2 / Python 3.12 / libdw 0.194；普通、FetchContent Capstone、`MINIDBG_WITH_CAPSTONE=OFF`、`MINIDBG_SANITIZE=ON` 均为 `4/4` 通过（unit / unwind_edges / 119-case integration / ctrl_c）。

## 1. 一键：CMake + CTest

```bash
cmake -B build
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
```

`ctest` 会运行四个测试：

| 名称 | 内容 |
|------|------|
| `unit` | CLI 解析、字符串工具、LEB128 的单元测试 |
| `unwind_edges` | 合成 target 的 unwinder 边界：截断、循环、坏栈、读内存失败、无 CFI fallback |
| `integration` | 119 个脚本化用例：PIE / 非 PIE / DWARF4 / DWARF5 / CFI / 类型表达式 / 命令层 / context / pwndbg UI / glibc 堆与 errno / 无调试信息 / 崩溃 / 参数 / attach / 信号 / x / search / GOT / PLT / checksec / 反汇编 |
| `ctrl_c` | 在 pty 中运行死循环目标，发送 Ctrl-C，验证回到提示符 |

如果 Capstone 被找到（系统库或 FetchContent），CMake 会额外给集成测试传 `--require-disasm`，确保测到的是**真正的反汇编**，而不是无 Capstone 的降级路径。

当前性能基线：Phase 4 111 用例基线约 24 秒，ASan 约 68 秒（当前共 119 用例）；`hello` 启动约 0.09 秒。CFI 用例需要 `gdb` 做调用链对照，生成 stripped/no-CFI 变体需要 binutils。

常用变体：

```bash
# Release
cmake -B build-release -DCMAKE_BUILD_TYPE=Release
cmake --build build-release -j
ctest --test-dir build-release --output-on-failure

# ASan + UBSan
cmake -B build-asan -DMINIDBG_SANITIZE=ON
cmake --build build-asan -j
ctest --test-dir build-asan --output-on-failure

# 离线 / 不要 Capstone：验证降级路径
cmake -B build-nocap -DMINIDBG_WITH_CAPSTONE=OFF
cmake --build build-nocap -j
ctest --test-dir build-nocap --output-on-failure

# 只用系统 Capstone，不联网
cmake -B build -DMINIDBG_FETCH_CAPSTONE=OFF
```

## 2. 单独运行

```bash
# 单元测试
./build/minidbg_unit_tests

# 全部集成测试（Capstone 构建）
python3 tests/integration/run_tests.py --scdbg ./build/scdbg --require-disasm

# 只跑名字里包含 nearpc 的用例
python3 tests/integration/run_tests.py --scdbg ./build/scdbg --filter nearpc

# 保留临时编译出来的测试目标 / 源码，方便复现
python3 tests/integration/run_tests.py --scdbg ./build/scdbg --filter attach --keep

# Ctrl-C 的 pty 冒烟测试
python3 tests/integration/ctrl_c.py --scdbg ./build/scdbg
```

`run_tests.py` 会自动把测试目标编译到临时目录，不会污染仓库。它会在输出里打印每个用例的 `[PASS]` / `[FAIL]`，最后给出 `N test(s) run, M failure(s)`；有失败时退出码为 1。

`--require-disasm`：如果二进制是用 `-DMINIDBG_WITH_CAPSTONE=OFF` 构建的，反汇编相关用例会失败而不是静默通过。

> `break printf` 可以在启动时建立 pending 断点；一次 `c` 即可在首次调用命中。新增 `bp_*` 测试覆盖管理、条件、命令、动态库生命周期、共享内部停点、硬件 watchpoint、单步与信号。

## 3. 手工冒烟测试

自动测试覆盖输出，但下面这些建议人工过一遍（尤其是改过命令层或 ptrace 之后）。

### 3.1 基础流程

```bash
./build/scdbg ./build/hello
```

```text
scdbg> break main
Set breakpoint at address 0x...
scdbg> c
Hit breakpoint at address 0x...
  int main() {
>     std::printf("Hello, World!\n");
      return 0;
  }
scdbg> n
scdbg> c
Hello, World!
Process ... exited with code 0
```

检查点：`Set/Hit` 地址一致；源码行正确；`n` 停在下一行；退出信息正常。

### 3.2 内存 / 反汇编 / pwn

```bash
./build/scdbg --batch \
    -ex 'break main' -ex c \
    -ex 'x/16gx $rsp' -ex 'nearpc 8' -ex 'checksec' -ex got -ex plt \
    --args ./build/hello
```

检查点：

- `x` 的地址 + 值格式正确，断点地址显示原始字节
- `nearpc` 标记 `->` 当前指令，带 `<main+off>` 和源码行
- `checksec` 的 PIE/NX/RELRO/Canary 与实际编译选项一致
- `got` 在 `c`（动态链接器完成重定位）之后显示 libc 地址

### 3.3 attach / detach

```bash
./build/scdbg --batch -ex 'register read rip' -ex bt -ex detach --attach <pid>
```

目标需要允许 attach（Yama）：

```bash
# 目标进程里加：
prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
# 或临时放宽：
sudo sysctl kernel.yama.ptrace_scope=0
```

检查点：`Attached to process ...`、寄存器/回溯可读、`Detached from process ...` 之后目标仍在运行（`kill -0 <pid>`）。

### 3.4 信号投递

用 `tests/integration/run_tests.py` 里的 `sigwait` 目标，或手动：

```bash
cat > /tmp/sigwait.cpp <<'CPP'
#include <csignal>
#include <cstdio>
volatile sig_atomic_t got = 0;
void handler(int) { got = 1; }
int main() {
    std::signal(SIGUSR1, handler);
    while (!got) { }
    std::printf("got signal\n");
    return 0;
}
CPP
g++ -g -O0 -gdwarf-4 /tmp/sigwait.cpp -o /tmp/sigwait
LINE=$(grep -n 'while (!got)' /tmp/sigwait.cpp | cut -d: -f1)
./build/scdbg --batch -ex "break /tmp/sigwait.cpp:$LINE" -ex c -ex 'signal 10' --args /tmp/sigwait
```

检查点：输出 `got signal`，目标正常退出。

### 3.5 Ctrl-C

```bash
python3 tests/integration/ctrl_c.py --scdbg ./build/scdbg
```

期望：目标在死循环中运行时按 Ctrl-C，调试器输出 `Program stopped by signal 2 (Interrupt)` 并回到 `scdbg>`，自身不退出。

### 3.6 DWARF5 / 无调试信息

```bash
g++ -g -O0 -gdwarf-5 examples/hello.cpp -o /tmp/hello5
./build/scdbg --batch -ex 'break main' -ex c --args /tmp/hello5

g++ -g0 -O0 examples/hello.cpp -o /tmp/hello0
./build/scdbg --batch -ex 'break main' -ex c -ex bt --args /tmp/hello0
```

检查点：DWARF5 直接支持源码断点、单步与变量，ELF 降级仅用于无调试信息的目标；`-g0` 下 `bt` 用 ELF 符号显示 `main`。

## 4. 覆盖表

| 行为 | 测试 |
|------|------|
| 空输入 / 非法参数 / 重复断点 / 退出状态 | `empty_input`, `invalid_*`, `duplicate_breakpoint`, `exit_handling` |
| PIE / 非 PIE 基址 | `non_pie_base`, `basic_break`, `star_address_breakpoint` |
| DWARF5 / 编译器默认 DWARF / 独立调试文件 / 共享库源码 | `dwarf5_*`, `dwarf_default_session` |
| 无 DWARF 的 ELF 符号 | `no_debug_symbols` |
| 源码行 / 变量 / 回溯 / finish | `source_line_*`, `variables_alias`, `backtrace_alias`, `finish` |
| 参数传递 | `target_arguments` |
| 崩溃 / 信号 | `segfault_reporting`, `signal_delivery` |
| attach / detach | `attach_detach` |
| libc 符号 / 跨模块断点 / libc 回溯 | `libc_symbol_lookup`, `libc_breakpoint_and_backtrace` |
| x / search / GOT / PLT / checksec | `examine_*`, `search_memory`, `got_and_plt`, `checksec` |
| Capstone 反汇编 | `disassembly_formats`, `nearpc`, `disassemble_symbol` |
| 断点编号 / pending / 动态库重载 / 条件 / 命令 / watchpoint / 内存写入 | `bp_*`（25 个） |
| CFI 展开 / 优化代码 / 信号帧 / inline 链 | `cfi_*`（34 个） |
| 类型与表达式 / 多维数组 / 位域 / 匿名成员 / inline 局部变量 | `expr_structs`, `expr_condition`, `expr_multidim_array`, `expr_bitfield_anon`, `expr_inline_locals` |
| 命令注册表 / 帮助 / 配置 / context / 日志 / source / pwndbg 配色与跳转预测 | `phase6_help_and_settings`, `phase6_context_on_stop`, `phase6_logging_and_source`, `phase6_pwndbg_ui` |
| glibc 堆 / tcache / bins / vis / errno | `phase7_heap_tcache_bins_vis_errno` |
| Ctrl-C | `ctrl_c`（pty） |

## 5. 新增测试

### 集成测试

在 `tests/integration/run_tests.py` 中：

1. 往 `SOURCES` 加测试程序源码（C++，尽量 -O0、行为确定）。
2. 在 `main()` 的构建区调用 `harness.build("name", "source", DWARF4 + [...])`。
3. 写 `def test_xxx():`，用 `harness.run(...)` 或 `harness.run_attach(...)`。
4. 把 `("xxx", test_xxx)` 加到 `tests` 列表。
5. 断言用 `require(condition, message, output)`。

约定：

- **不要断言 PIE 的绝对地址**；用正则 `0x[0-9a-f]+`。
- 目标输出和调试器输出共享 stdout，断言用子串/正则，不要整段比对。
- 需要 attach 的目标要加 `prctl(PR_SET_PTRACER, ...)`。
- 依赖 Capstone 的用例：检查输出里是否有 `disassembler unavailable`，并用 `harness.require_disasm` 决定是否失败。
- 调试单个用例：`--filter 名字 --keep`。

### 单元测试

在 `tests/unit/test_utils.cpp` 里加 `check(...)`；它只链接 `utils.cpp` / `dwarf_util.cpp` / `cli.cpp` / `command.cpp`，不依赖 libelfin 或 Capstone，适合放纯函数测试。

## 6. CI

[CI workflow](../.github/workflows/ci.yml) 做两件事：

- `ubuntu-latest` 上安装 `libcapstone-dev`
- 矩阵 `MINIDBG_SANITIZE=OFF/ON`，分别 `cmake --build` 和 `ctest --output-on-failure`

CI 中 Capstone 使用系统库（4.x），本地/FetchContent 使用 5.0.x；`cs_*` API 在两者间兼容。

## 7. 手工构建（没有 CMake 时的备用方案）

普通环境优先用第 1 节。只有 CI 容器或最小化环境没有 CMake 时，才用下面的命令。

```bash
cd /path/to/minidbg

# linenoise 是 C，单独编译
gcc -std=gnu99 -O2 -w -Iext/linenoise -c ext/linenoise/linenoise.c -o build/review/linenoise.o

# 不带 Capstone
g++ -std=c++14 -Wall -Wextra -g -O0 \
    -Iinclude -Iext/linenoise -Iext/libelfin -Iext/libelfin/elf  \
    src/*.cpp build/review/linenoise.o \
    -o build/review/scdbg \
    -Lext/libelfin/elf -lelf++ $(pkg-config --cflags --libs libdw) \
    -Wl,-rpath,$PWD/ext/libelfin/elf

# 带 Capstone 静态库（路径按你的安装位置调整）
g++ -std=c++14 -Wall -Wextra -g -O0 \
    -DMINIDBG_HAVE_CAPSTONE=1 \
    -Iinclude -I"$CAPSTONE_PREFIX/include" \
    -Iext/linenoise -Iext/libelfin -Iext/libelfin/elf  \
    src/*.cpp build/review/linenoise.o "$CAPSTONE_PREFIX/lib/libcapstone.a" \
    -o build/review/scdbg \
    -Lext/libelfin/elf -lelf++ $(pkg-config --cflags --libs libdw) \
    -Wl,-rpath,$PWD/ext/libelfin/elf

# 单元测试
g++ -std=c++14 -Wall -Wextra -g -O0 -Iinclude \
    tests/unit/test_utils.cpp src/utils.cpp src/dwarf_util.cpp src/cli.cpp src/command.cpp \
    -o build/review/unit_tests

# unwinder 边界测试
g++ -std=c++14 -Wall -Wextra -g -O0 -Iinclude \
    tests/unit/test_unwinder.cpp src/unwinder.cpp src/registers.cpp \
    $(pkg-config --cflags --libs libdw) -o build/review/unwind_tests
```

然后：

```bash
./build/review/unit_tests
./build/review/unwind_tests
python3 tests/integration/run_tests.py --scdbg ./build/review/scdbg --require-disasm
python3 tests/integration/ctrl_c.py --scdbg ./build/review/scdbg
```

## 8. 常见问题

- **`cmake: command not found`**：用第 7 节的手工构建，或先安装 CMake。
- **CMake 报 `CMakeCache.txt` 路径不一致**：旧的 `build/` 是从别的绝对路径配置的。删掉 `build/CMakeCache.txt`、`build/CMakeFiles`、`build/Makefile`、`build/cmake_install.cmake` 后重新 `cmake -B build` 即可；不要为了绕开 cache 长期改用 `build/xxx` 之类的临时目录。
- **attach 报 `Operation not permitted`**：Yama `ptrace_scope`；用 `PR_SET_PTRACER` 或 `sudo sysctl kernel.yama.ptrace_scope=0`。
- **`libelf++.so` 找不到**：从仓库根目录运行，或设置 `LD_LIBRARY_PATH=ext/libelfin/elf`；手工构建已加 rpath。
- **ASan 报泄漏**：集成 harness 已设置 `ASAN_OPTIONS=detect_leaks=0`；手工运行请照做。
- **源码行显示不出来**：`break file:line` 的 `file` 是按 DWARF CU 路径的**后缀**匹配；用 `stacktest.cpp:12` 或完整绝对路径。源码文件被移动/删除时只能显示地址。
- **`x/i` 显示原始字节**：说明二进制没有 Capstone；用 `cmake -B build`（系统/FetchContent）或手工加 `-DMINIDBG_HAVE_CAPSTONE=1`。
- **目标 stdout 顺序看起来乱**：目标与调试器共享 stdout，管道下是块缓冲；测试只断言子串，不依赖顺序。
- **`--batch` 退出码**：0 成功、1 命令失败、2 用法错误；`--batch` 下有 `-ex` 时不会读 stdin。

## Phase 3 验证记录（2026-11-29）

新增的断点用例先在未实现版本验证失败，再实现并回归；覆盖多模块同名符号、已解析断点的动态库重载、隐藏单步同时触发 watchpoint、同一源码行多次写入、故障指令后的信号投递、命令块 EOF、字面文本保真与活动 INT3 内存写入。

最终验收使用普通 Capstone 构建、ASan+UBSan 构建、`MINIDBG_WITH_CAPSTONE=OFF` 构建，均运行完整 CTest（unit / unwind_edges / 111-case integration / ctrl_c）。无 Capstone 构建也不再产生 `format_bytes` 未使用函数警告。

pty 测试设置 24×80 窗口、发送 CR 回车；先等命令结果再等提示符，避免把输入重绘误认作命令执行。

## Phase 2B 验收

`--filter dwarf` 覆盖 DWARF5 / 编译器默认版本 / 非 PIE / 独立 `.gnu_debuglink`、源码行断点、共享库源码 next/finish 与变量、PIE 静态变量重定位及 8 字节指针宽度。原 DWARF4 用例继续保留。执行普通、ASan/UBSan、无 Capstone 三种完整 CTest 矩阵；依赖安装 `libdw-dev libelf-dev pkg-config`。Phase 2B 当时栈展开仍使用 rbp 链，Phase 4 已改为 CFI。

Phase 2B 当时集成用例为 75 个（新增 10 个，原 DWARF5 降级用例提升为源码支持断言）；Phase 4 后当前为 111 个。寄存器 frame-base 用例用等价的 CFA-20 / rbp-4 DWARF 表达式验证读取值为77。测试设置 DEBUGINFOD_URLS 为空，避免继承 cookie 的远程符号服务器配置。

寄存器 frame-base 递归回归验证两个帧可具有相同 PC，但各自局部变量使用各自的 rbp 地址；不能用 PC 相等判断当前帧。DWARF2 的常见 breg6+16 frame base 也由后端识别；其他未实现的表达式返回 unavailable。CFI 用例加入后 ASan 全套约 68 秒；integration 超时上限为 600 秒，断言保持不变。

## Phase 4 验收（CFI）

`--filter cfi` 覆盖 20 个与 gdb 逐帧对照的调用链（O0/O2 × PIE/non-PIE × 有无帧指针）、`finish` / `next` 在 `-O2 -fomit-frame-pointer` 下的递归返回、信号 trampoline、inline 链、stripped `.eh_frame`、无 CFI 的 frame-pointer fallback、函数入口未执行 prologue、以及寄存器写入后的 frame cache 失效。

测试额外依赖 `gdb`（参考调用链）和 binutils（`nm` / `objcopy` / `strip` 生成变体）；CI 安装 `gdb`。`unwind_edges` 用合成 target 验证有界读取、循环检测、栈指针单调性、CFI 缺失 fallback 和错误路径，不依赖真实进程。

当前完整矩阵：普通 111 用例约 24 秒；无 Capstone 约 24 秒；ASan+UBSan 约 68 秒。

## Phase 5 验收（类型/表达式）

`expr_structs` / `expr_condition` 用例在 `-O0 -fno-omit-frame-pointer` 下覆盖：`p x`、`p/x`、结构体 `p n1`、成员 `p n1.val`、指针链 `p n1.next->val`、解引用 `p *n1.next`、数组 `p arr` / `p arr[1]`、`p &x`、`p/s msg`、全局 `p global`、`ptype n1` / `ptype struct node`，以及 `set x` / `set arr[1]` / `set n1.next->val` / `set global` / `set $rax`。

类型图覆盖基础类型、指针、数组、结构体/联合、typedef、const/volatile、enum；条件断点复用表达式，`variables` 对聚合类型做类型化打印。后续已补齐多维数组完整布局（`expr_multidim_array`）、位域读写与匿名 `struct`/`union` 成员（`expr_bitfield_anon`）以及 inline 作用域局部变量（`expr_inline_locals`）；目前仅不支持 inferior 函数调用（`call`）。

## Phase 6 / Phase 7 验收（命令层、pwndbg UI 与 glibc 堆）

当前集成测试共 119 个用例，新增覆盖：
- `phase6_help_and_settings` / `phase6_context_on_stop` / `phase6_logging_and_source`：`command_registry`、`help`、配置项 `set`/`show`、`context` 停点自动渲染、`source` 与 `set logging`。
- `phase6_pwndbg_ui`：语义内存配色、寄存器望远镜与跨停点变化高亮、`EFLAGS` 解码与条件跳转预测。
- `phase7_heap_tcache_bins_vis_errno`：`heap` / `tcache` / `bins` / `vis` 与 `errno` 读取。
