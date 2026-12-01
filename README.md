# minidbg (`scdbg`)

**一个用 C++ 编写的 Linux x86-64 命令行调试器，面向日常源码调试与 pwn 实战。**

参考 [Writing a Linux Debugger](https://blog.tartanllama.xyz/) 起步，现已演进为支持 DWARF2–5、CFI 栈展开、类型/表达式求值、pwndbg 风格 `context` 面板与 glibc 堆视图的独立调试器。

[GitHub](https://github.com/sadsnowcat/minidbg) · [变更记录](CHANGELOG.md) · [依赖说明](docs/DEPENDENCIES.md) · [测试指南](docs/TESTING.md) · [架构设计](docs/REFACTOR.md)

---

## 核心特性

- **进程控制与断点**：`fork`+`execv` 启动（支持透传参数）或 `--attach <pid>` / `detach`；软件断点（地址 / 函数 / `file:line` / `brva` / pending 符号 / 条件 / ignore / 命中命令）与硬件 watchpoint（`watch` / `awatch`，DR0–DR3）；支持 `--batch` + `-ex` 脚本化。
- **DWARF2–5 与 CFI 栈展开**：基于 `libdw` / `libdwfl` 读取 `.eh_frame` / `.debug_frame` 与独立 debuglink/build-id 调试文件，支持 `-O2`、`-fomit-frame-pointer`、信号帧、inline 帧与跨模块符号（含 libc）；无 CFI 时自动回退到有界 rbp 链，无 DWARF 时回退到 ELF 符号表。
- **类型与表达式**：`p[/x|d|u|c|s]`、`ptype`、`set` 支持 `$reg`、局部/全局/inline 变量、结构体/联合（含位域与匿名成员）、一维/多维数组、`*`/`&`/`.`/`->`/`[]`、基础 cast 与指针加减。
- **pwndbg 风格交互体验**：
  - 全局语义内存配色（代码红 / 栈粉 / 堆绿 / 可写黄 / 只读蓝），交互终端默认开启；
  - `context`（`ctx`）停点自动面板：自适应终端宽度横幅、寄存器单列望远镜与跨停点 `*REG` 变化高亮、`EFLAGS` 标志位解码、反汇编语法着色与条件跳转预测（`✔ JUMP TAKEN` / `✘ NOT TAKEN`）、可选 `set context-clear on` 清屏重绘；
  - `command_registry` 统一 `help [cmd]`、linenoise Tab 补全、`~/.scdbg_history` 历史持久化、`~/.scdbginit` 自动加载与 `set logging`。
- **pwn 与 glibc 堆视图**：`x`、`search`、`nearpc`/`disassemble`（Capstone，支持无库降级）、`vmmap`、`stack`/`tele`、`got`/`plt`、`checksec`、`pie`/`libc`/`canary`/`errno`，以及兼容 glibc 2.30–2.43+（含 safe-linking）的 `heap` / `tcache` / `bins` / `vis`。

---

## 快速开始

### 环境要求（Linux x86-64 / WSL2）

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake pkg-config libdw-dev libelf-dev libcapstone-dev

# 如需运行完整集成测试（CFI 对照与变体生成）
sudo apt-get install -y python3 gdb binutils
```

> 未安装 `libcapstone-dev` 时 CMake 默认 FetchContent 拉取固定版本 `5.0.3`；完全离线构建可加 `-DMINIDBG_WITH_CAPSTONE=OFF`（反汇编自动降级为原始字节）。

### 构建与测试

```bash
cmake -B build
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
```

CTest 包含 4 组测试：`unit`、`unwind_edges`、`integration`（119 个用例）与 `ctrl_c`。Sanitizer 构建：

```bash
cmake -B build-asan -DMINIDBG_SANITIZE=ON
cmake --build build-asan -j"$(nproc)"
ctest --test-dir build-asan --output-on-failure
```

---

## 使用示例

### 交互式调试

```bash
./build/scdbg ./build/stacktest
# 透传参数给目标程序
./build/scdbg --args ./build/hello arg1 arg2
# 附加到运行中进程
./build/scdbg --attach <pid>
```

推荐在 `~/.scdbginit` 中写入常用配置，交互启动时自动加载：

```text
set context on
set context-clear on
set prompt status
```

### 批处理模式（脚本 / CI）

`--batch` 退出码：`0` 全部成功、`1` 命令失败、`2` 命令行用法错误。

```bash
./build/scdbg --batch \
    -ex 'break main' -ex c \
    -ex 'x/16gx $rsp' -ex 'nearpc 8' -ex checksec -ex got \
    --args ./build/hello
```

---

## 命令速查

在调试器内输入 `help` 查看全部命令，`help <cmd>` 查看单个命令用法与别名；交互模式下支持 **Tab 补全**（命令、子命令、ELF 符号）。

### 执行与断点

| 命令 | 别名 | 说明 |
| --- | --- | --- |
| `continue` | `c` | 继续执行直到断点、信号或退出 |
| `step` / `stepi` | `s` / `si` | 源码级 / 指令级单步进入 |
| `next` / `nexti` | `n` / `ni` | 源码级 / 指令级步过调用 |
| `finish` | `fin` | 步出当前函数 |
| `break <addr\|*addr\|func\|file:line>` | `b` | 设置软件断点（支持 pending 符号与 PIE） |
| `brva <offset>` | `breakrva` | 在 `PIE_base + offset` 下断点 |
| `watch` / `awatch <expr> [size]` | — | 硬件写 / 读写监视点（1/2/4/8 字节，DR0–DR3） |
| `info breakpoints` / `sharedlibrary` / `line` | `info b` | 查看断点、模块基址或源码行 |
| `delete` / `disable` / `enable <id>` | `d` | 删除、禁用或启用断点 |
| `ignore <id> <n>` / `condition <id> [expr]` | — | 设置忽略次数或表达式条件 |
| `commands <id> [cmd; ...]` | — | 断点命中动作（`silent` / `printf` / `continue`，多行以 `end` 结束） |
| `signal [signo]` / `detach` / `quit` | `q` | 投递信号 / 分离进程 / 退出 |

### 检查、表达式与反汇编

| 命令 | 别名 | 说明 |
| --- | --- | --- |
| `p[/x\|d\|u\|c\|s] <expr>` | `print` | 表达式求值与格式化打印 |
| `ptype <expr\|type>` | — | 打印值或类型声明 |
| `set <lvalue> = <expr>` | — | 修改变量、位域/匿名成员、数组元素或寄存器 |
| `variables` / `list [addr]` | `vars`, `v` / `l` | 查看作用域局部变量 / 源码上下文 |
| `backtrace` / `frames` | `bt` | CFI 调用栈回溯 / 逐帧详情（含 inline 与 locals） |
| `register dump\|read\|write` | `reg` | 查看或修改 CPU 寄存器 |
| `memory read\|write` | `mem` | 读写 8 字节内存 |
| `x/<n><b\|h\|w\|g><x\|d\|u\|o\|t\|c\|s\|i> <expr>` | — | 检查内存或反汇编指令 |
| `nearpc [count] [addr]` / `disassemble [target] [count]` | `np` / `disas` | 反汇编（含语法着色与条件跳转预测） |
| `symbol <name>` / `search <val\|"str">` | `sym` / `find` | 跨模块查符号 / 搜索可读内存 |

### pwn、glibc 堆与配置

| 命令 | 别名 | 说明 |
| --- | --- | --- |
| `context [section ...]` | `ctx` | 渲染 `regs` / `disasm` / `source` / `stack` / `backtrace` 面板 |
| `vmmap` / `stack [count]` / `tele <expr> [count]` | `sta` | 内存映射 / 栈望远镜 / 任意地址望远镜 |
| `got` / `plt` / `checksec` / `pie` / `libc` / `canary` / `errno` | — | pwn 常用信息与保护检查 |
| `heap [count]` / `tcache` / `bins` / `vis [count]` | `vis_heap_chunks` | glibc 堆块遍历、tcache（含 safe-linking）、bins 与可视化转储 |
| `set` / `show <option>` | — | 配置 `context` / `context-clear` / `context-sections` / `color` / `prompt` / `logging` |
| `source <file>` / `help [cmd]` | `h` | 执行脚本文件 / 查看帮助 |

---

## 注意事项与限制

- **目标平台**：仅支持 Linux x86-64 单线程目标；程序在启动时直接拉起，无独立 `run` 命令，先 `c` 运行到断点再单步。
- **attach 权限**：受 Yama `ptrace_scope=1` 限制时可能返回 `EPERM`，需要时执行 `sudo sysctl kernel.yama.ptrace_scope=0`。
- **远程调试符号**：若环境设置了 `DEBUGINFOD_URLS`，首次加载共享库可能等待网络；本地运行时可加 `DEBUGINFOD_URLS= ./build/scdbg ...`。
- **功能边界**：不支持 inferior 函数调用（`call`）与内置 ROP gadget 搜索；`checksec` 保持最小实现，复杂分析请配合外部工具。

---

## 项目结构

```text
minidbg/
├── CMakeLists.txt      # 构建与 CTest 配置（产物名 scdbg）
├── include/            # 模块头文件（target / module / debug_info / unwinder / expr / command / context / theme / heap / pwn 等）
├── src/                # 调试器实现
├── examples/           # 示例目标程序（hello.cpp / stacktest.cpp）
├── tests/              # 单元测试（unit/）与 119 个集成测试 + Ctrl-C pty 测试（integration/）
├── docs/               # 架构设计、依赖策略、测试指南、交接文档与 ADR
└── ext/                # vendored 依赖（linenoise、libelfin/elf）
```
