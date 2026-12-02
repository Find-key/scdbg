# scdbg

**轻量、开箱即用的 Linux x86-64 命令行调试器，兼顾 C/C++ 源码调试与二进制 / pwn 实战。**

`scdbg` 使用类似 GDB 的命令习惯，内置 pwndbg 风格的上下文面板、内存语义配色、反汇编跳转预测与 glibc 堆视图，无需配置复杂插件即可直接上手。

[快速开始](#快速开始) · [使用示例](#使用示例) · [个性化配置](#个性化配置) · [命令速查](#命令速查) · [常见问题](#常见问题与使用限制) · [变更记录](CHANGELOG.md)

---

## 主要特性

- **源码级调试**：原生支持 DWARF2–5 与独立调试符号文件，支持 `-O2`、`-fomit-frame-pointer`、信号帧与内联帧的调用栈回溯；无调试信息时自动回退到 ELF 符号表。
- **表达式与类型检查**：`p` / `ptype` / `set` 支持寄存器（`$rax` 等）、局部/全局/内联变量、结构体与联合（含位域、匿名成员）、多维数组、指针运算与基础类型转换。
- **灵活的断点与监视点**：支持函数名、地址、`file:line`、PIE 偏移（`brva`）与延迟解析符号（如 `break printf`），支持条件断点、忽略次数、命中自动执行命令块，以及硬件读写监视点（`watch` / `awatch`）。
- **pwndbg 风格交互面板**：
  - 语义内存配色（代码红 / 栈粉 / 堆绿 / 可写黄 / 只读蓝），交互终端默认开启；
  - `context`（`ctx`）自动面板：寄存器望远镜与跨停点变化高亮（`*REG`）、`EFLAGS` 标志位解码、反汇编语法高亮与条件跳转预测（`✔ JUMP TAKEN` / `✘ NOT TAKEN`）；
  - 支持 `Tab` 补全（命令、子命令、ELF 符号）、命令历史持久化（`~/.scdbg_history`）与启动脚本（`~/.scdbginit`）。
- **二进制 / pwn 与 glibc 堆工具**：内置 `vmmap`、`stack`、`tele`、`search`、`nearpc`、`got`、`plt`、`checksec`、`pie`、`libc`、`canary`、`errno`，以及兼容 glibc 2.30–2.43+（含 safe-linking）的 `heap`、`tcache`、`bins`、`vis`。
- **脚本化与批处理**：支持 `--batch` + `-ex`、标准输入管道与 `source <file>`，方便在脚本或 CI 中自动化运行。

---

## 快速开始

### 1. 安装依赖

支持 **Linux x86-64** 或 **WSL2（x86-64）**。以 Ubuntu / Debian 为例：

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake pkg-config libdw-dev libelf-dev libcapstone-dev
```

> **提示**：
> - 未安装 `libcapstone-dev` 时，CMake 默认会自动下载固定版本 Capstone `5.0.3`；
> - 如需完全离线构建且不依赖 Capstone，可在配置时加上 `-DSCDBG_WITH_CAPSTONE=OFF`（反汇编会自动降级为原始字节显示）。

### 2. 编译构建

```bash
git clone https://github.com/sadsnowcat/scdbg.git
cd scdbg
cmake -B build
cmake --build build -j"$(nproc)"
```

构建完成后，可执行文件位于 `./build/scdbg`（同时会编译示例程序 `./build/hello` 和 `./build/stacktest`）。

可选：查看版本或命令行帮助：

```bash
./build/scdbg --version
./build/scdbg --help
```

### 3. 启动方式

```bash
# 启动并调试目标程序
./build/scdbg ./build/stacktest

# 向目标程序传递参数（--args 或 -- 之后全部透传给目标）
./build/scdbg --args ./build/hello arg1 arg2
./build/scdbg -- ./build/hello --flag value

# 附加到正在运行的进程
./build/scdbg --attach <pid>
./build/scdbg -p <pid>

# 非交互批处理模式
./build/scdbg --batch -ex 'break main' -ex c -ex bt --args ./build/hello
```

> **注意**：`scdbg` 在启动时会直接拉起目标程序并停在入口前，没有单独的 `run` 命令；下好断点后输入 `c`（`continue`）即可开始运行。

---

## 使用示例

### 源码调试

```text
$ ./build/scdbg ./build/stacktest
scdbg> break main
scdbg> c
scdbg> variables
scdbg> p/x $rsp
scdbg> n
scdbg> bt
scdbg> q
```

使用表达式查看或修改变量与结构体成员：

```text
scdbg> p node
scdbg> p node.next->val
scdbg> ptype node
scdbg> set node.val = 42
scdbg> set $rax = 0x10
```

给断点附加条件或自动动作：

```text
scdbg> break worker
scdbg> condition 1 i == 10
scdbg> commands 1 silent; printf "hit i=%d\n" i; continue
```

### 二进制逆向 / pwn 与堆检查

开启停点自动上下文面板，按 PIE 偏移下断并查看内存、保护与 glibc 堆状态：

```text
scdbg> set context on
scdbg> checksec
scdbg> brva 0x1234
scdbg> c
scdbg> nearpc 10
scdbg> vmmap
scdbg> tele $rsp 12
scdbg> got
scdbg> canary
scdbg> heap
scdbg> tcache
scdbg> bins
scdbg> vis 8
```

### 自动化批处理（脚本 / CI）

`--batch` 模式下会依次执行所有 `-ex` 命令（未提供 `-ex` 时从标准输入读取命令）并在结束后自动退出；退出码：`0` 表示全部成功，`1` 表示命令执行失败，`2` 表示命令行参数错误。

```bash
./build/scdbg --batch \
    -ex 'break main' -ex c \
    -ex 'x/16gx $rsp' -ex 'nearpc 8' -ex checksec -ex got \
    --args ./build/hello
```

也可以通过管道传入命令：

```bash
printf 'break main\nc\nbt\n' | ./build/scdbg --batch ./build/hello
```

---

## 个性化配置

`scdbg` 在交互启动时会自动读取 `~/.scdbginit`（每行一条命令）。推荐配置：

```text
set context on
set context-clear on
set prompt status
```

交互模式支持以下运行时配置项（随时可用 `show` 或 `show <option>` 查看当前值）：

| 配置命令 | 可选值 | 说明 |
| --- | --- | --- |
| `set context <on\|off>` | `on` / `off`（默认 `off`） | 每次停下时自动渲染 `context` 面板 |
| `set context-clear <on\|off>` | `on` / `off`（默认 `off`） | 渲染 `context` 前先清屏，保持固定视图 |
| `set context-sections <...>` | `regs` `disasm` `source` `stack` `backtrace` | 自定义 `context` 面板显示的区块与顺序 |
| `set color <on\|off>` | `on` / `off`（交互终端默认 `on`） | 开关 ANSI 语义配色 |
| `set prompt <status\|default>` | `default` / `status` | 切换简洁提示符或带状态信息的提示符 |
| `set logging <on\|off>` | `on` / `off`（默认 `off`） | 将会话输出同步写入日志文件 |
| `set logging file <path>` | 文件路径（默认 `scdbg.log`） | 设置日志输出路径 |

其他交互特性：
- **Tab 补全**：支持补全命令名、子命令与目标程序中的 ELF 符号。
- **历史记录**：交互命令自动保存到 `~/.scdbg_history`。
- **快捷键**：目标运行中按 `Ctrl-C` 可中断并回到 `scdbg>` 提示符；在提示符下按 `Ctrl-D` 退出调试器。

---

## 命令速查

在调试器内输入 `help` 查看完整命令列表，输入 `help <cmd>` 查看具体用法与别名。命令支持唯一前缀简写。

### 执行控制

| 命令 | 别名 | 说明 |
| --- | --- | --- |
| `continue` | `c` | 继续运行直到命中断点、收到信号或进程退出 |
| `step` / `stepi` | `s` / `si` | 源码级 / 指令级单步进入 |
| `next` / `nexti [n]` | `n` / `ni` | 源码级 / 指令级步过（`ni` 支持指定步数） |
| `finish` | `fin` | 运行到当前函数返回 |
| `signal [signo]` | — | 向目标投递指定信号（或当前挂起信号）并继续运行 |
| `detach` | — | 从目标进程分离，目标继续独立运行 |
| `quit` | `q` | 退出 `scdbg` |

### 断点与监视点

| 命令 | 别名 | 说明 |
| --- | --- | --- |
| `break <addr\|*addr\|func\|file:line>` | `b` | 设置软件断点（支持 pending 符号与 PIE） |
| `brva <offset>` | `breakrva` | 在 `PIE_base + offset` 处下断点 |
| `watch <addr> [size]` | — | 设置硬件写监视点（1 / 2 / 4 / 8 字节，DR0–DR3） |
| `awatch <addr> [size]` | — | 设置硬件读写监视点（1 / 2 / 4 / 8 字节，DR0–DR3） |
| `info breakpoints` | `info b` | 列出所有断点与监视点状态 |
| `delete <id>` | `d` | 删除指定断点或监视点 |
| `disable <id>` / `enable <id>` | — | 禁用或启用指定断点 / 监视点 |
| `ignore <id> <count>` | — | 忽略后续 N 次断点命中 |
| `condition <id> [expr]` | — | 为断点设置或清除条件表达式 |
| `commands <id> [cmd; ...]` | — | 设置断点命中动作（`silent` / `printf` / `continue`，多行以 `end` 结束） |

### 源码、变量与表达式

| 命令 | 别名 | 说明 |
| --- | --- | --- |
| `print[/x\|d\|u\|c\|s] <expr>` | `p` | 计算并格式化打印类 C 表达式 |
| `ptype <expr\|type>` | — | 打印变量或类型的声明 |
| `set <lvalue> = <expr>` | — | 修改变量、结构体/位域成员、数组元素或寄存器 |
| `variables` | `vars`, `v` | 列出当前作用域的局部变量 |
| `list [addr]` | `l` | 显示当前 PC 或指定地址附近的源码 |
| `backtrace` | `bt` | 打印调用栈回溯（CFI 优先，自动回退） |
| `frames` | — | 逐帧显示 CFI、内联帧与局部变量详情 |
| `info line [addr]` | — | 查看当前或指定地址对应的源码位置 |

### 寄存器、内存与反汇编

| 命令 | 别名 | 说明 |
| --- | --- | --- |
| `register dump\|read <r>\|write <r> <val>` | `reg` | 查看全部寄存器，或读写单个寄存器 |
| `memory read <addr>\|write <addr> <val>` | `mem` | 读写目标 8 字节内存 |
| `x/<n><b\|h\|w\|g><x\|d\|u\|o\|t\|c\|s\|i> <expr>` | — | 按格式检查内存或反汇编指令 |
| `nearpc [count] [addr\|symbol]` | `np` | 反汇编 PC 或目标地址附近指令（含跳转预测） |
| `disassemble [addr\|symbol] [count]` | `disas` | 反汇编指定函数或地址范围 |
| `symbol <name>` | `sym` | 跨已加载模块查找符号地址 |
| `search <value\|"string">` | `find` | 在可读内存中搜索数值或字符串 |

### 二进制 / pwn 与 glibc 堆

| 命令 | 别名 | 说明 |
| --- | --- | --- |
| `context [section ...]` | `ctx` | 手动渲染面板（可指定 `regs` / `disasm` / `source` / `stack` / `backtrace`） |
| `vmmap` | — | 查看进程内存映射（`/proc/<pid>/maps`）与当前 PC 位置 |
| `info sharedlibrary` | — | 列出已加载共享库与基址 |
| `stack [count]` | `sta` | 栈内存望远镜（默认 16 项） |
| `tele <expr> [count]` | `telescope` | 从任意地址 / 表达式展开指针链 |
| `got` / `plt` | — | 查看 GOT 表项与解析地址 / PLT stub |
| `checksec` | — | 检查 PIE / NX / RELRO / Canary / Fortify 保护 |
| `pie` / `libc` / `canary` / `errno` | — | 快速查看 PIE 基址、libc 基址、栈 Canary、线程 `errno` |
| `heap [count]` | — | 遍历并汇总 glibc 堆块 |
| `tcache` | — | 检查 `tcache_perthread_struct` 与 safe-linking 链表 |
| `bins` | — | 查看 tcachebins 及 arena 空闲链（unsorted / small / large） |
| `vis [count]` | `vis_heap_chunks` | 以十六进制 / ASCII 可视化转储堆块 |

### 会话与脚本

| 命令 | 别名 | 说明 |
| --- | --- | --- |
| `set <option> <value>` / `show [option]` | — | 修改或查看调试器配置 |
| `source <file>` | — | 从文件批量执行调试命令 |
| `help [cmd]` | `h` | 查看帮助信息 |

---

## 常见问题与使用限制

- **仅支持 Linux x86-64 单线程目标**：暂不支持多线程调度或远程 gdbserver 协议。
- **`--attach` 提示 `Operation not permitted`**：系统开启了 Yama `ptrace_scope=1` 限制。可在目标程序内调用 `prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0)`，或临时执行 `sudo sysctl kernel.yama.ptrace_scope=0`。
- **首次加载共享库等待较久**：若环境中设置了 `DEBUGINFOD_URLS`，`libdwfl` 可能会尝试联网拉取系统库调试符号。本地调试时可临时禁用：
  ```bash
  DEBUGINFOD_URLS= ./build/scdbg ./your_program
  ```
- **不支持的表达式与功能**：暂不支持在目标进程内调用函数（`call`）以及内置 ROP gadget 搜索；复杂静态分析建议配合外部工具使用。

---

## 更多文档

如果你想运行完整测试套件、了解构建开关或参与开发，请参阅：

- [变更记录](CHANGELOG.md)
- [依赖说明与构建开关](docs/DEPENDENCIES.md)
- [测试指南](docs/TESTING.md)
- [架构设计](docs/REFACTOR.md)

---

## 许可证

本项目基于 [MIT License](LICENSE) 开源；第三方依赖许可说明见 [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES)。
