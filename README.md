# minidbg

**一个用 C++ 编写的 x86-64 Linux 调试器。可执行文件名：`scdbg`。**

minidbg 是一个面向 Linux x86-64 的轻量级命令行调试器，基于 Linux `ptrace` 控制目标进程，支持寄存器 / 内存读写、软件断点、源码级与指令级单步、以及进程内存映射查看等基本调试能力。项目参考 [Writing a Linux Debugger](https://blog.tartanllama.xyz/)

[项目地址](https://github.com/sadsnowcat/minidbg) · [变更记录](CHANGELOG.md)

## 功能

- 启动并控制目标进程（在 `main()` 中通过 `fork` + `execv` 直接拉起被调试程序，支持把命令行参数传给被调试程序；因此没有独立的 `run` 命令）
- 批处理模式（`--batch` + `-ex`），便于脚本化和 CI 回归测试；`--batch` 下退出码：0 成功、1 命令失败、2 用法错误
- 软件断点（x86 `INT3`）：编号管理、pending 符号、多地址、条件、忽略次数、命中命令；支持共享地址的内部临时断点
- 硬件数据 watchpoint：`watch`（写）与 `awatch`（读写），DR0–DR3，最多四个
- 读取 / 修改寄存器（`register dump | read | write`）
- 读取 / 修改目标进程内存（`memory read | write`）
- 源码级调试：命中断点 / 单步时显示对应源代码行（`print_source`，基于 DWARF 行号信息）
- 单步执行：
  - `step`  —— 源码级单步（step in）
  - `stepi` —— 指令级单步
  - `next`  —— 步过当前函数调用（step over）
  - `finish`—— 步出当前函数（step out）
- 进程内存映射查看（`vmmap`，解析 `/proc/<pid>/maps`，并高亮当前 PC 所在区间）
- 局部变量查看（`variables`，自解析 DWARF 位置表达式，支持 `DW_OP_fbreg` / 寄存器 / 全局变量）
- 按名符号查找（`symbol`）、调用栈回溯（`backtrace`）与栈检查（`stack`：pwndbg 风格 8 字节内存视图；`frames`：逐帧详情；`tele`：任意地址望远镜）
- 交互式调试 shell（基于 linenoise，支持命令历史与行编辑）；Ctrl-C 取消当前输入行
- 命令前缀缩写（如 `c` = `continue`、`b` = `break`、`n` = `next`），以及 `bt` / `vars` / `si` 等显式别名
- 无 DWARF 时的降级：`break <func>` / `bt` 会回退到 ELF 符号表（stripped 但仍保留 `.symtab`/`.dynsym` 的二进制也能用）
- 多模块符号解析：主程序 + libc / ld.so / 其他共享库；`bt` / `stack` 能显示 libc 符号（如 `_IO_printf`、`__libc_start_main`），`symbol` 会标注所属模块，`break <func>` 可下到 libc 函数
- 每个模块独立计算 load bias；非 PIE 主程序为 0，PIE / 共享库按 `maps.start - file_offset`
- 附加到运行中的进程（`--attach PID` / `-p PID`），支持 `detach`；`target` 抽象已经把 ptrace 收敛到单一实现
- 信号投递（`signal <n>`）：停在断点或信号后，把指定信号交给被调试进程继续执行
- **CFI 栈展开**：基于 libdwfl 的 `.eh_frame` / `.debug_frame`，支持 `-O2` / `-fomit-frame-pointer`、信号帧与 inline 帧；无 CFI 时回退到有界、校验的 rbp 链，并标记 `[frame-pointer fallback]`
- **类型/表达式**：`p` / `p/x` / `p/d` / `p/s`、`ptype`、`set`；支持 `$reg`、局部/全局变量、`*`、`&`、`.`、`->`、`[]`、基础类型 cast 和结构体/数组/指针打印
- pwn 常用视图：
  - `x/<count><size><format> <expr>`：内存查看，地址可以是表达式（`$rsp+8`、`&x`、`n1.next`、`arr`），大小 `b/h/w/g`，格式 `x/d/u/o/t/c/s/i`
  - `search <value|"string">`（`find`）：在可读映射中搜索数值或字符串
  - `got` / `plt`：解析 `.rela.plt` + `.dynsym`，显示 GOT 当前值、解析后的 libc 地址和 PLT 入口
  - `checksec`：PIE / NX / RELRO / Canary / Fortify
  - `nearpc` / `disassemble`：从 PC 或任意地址/符号开始反汇编，带源码行与符号偏移；`x/i` 也会调用反汇编器

## 环境要求

- Linux x86-64（在 WSL2 下开发验证）
- C++14 兼容的编译器（gcc / clang）
- CMake ≥ 3.16
- GNU make（构建 `ext/libelfin/elf`）
- pkg-config、elfutils libdw / libelf 开发包（Ubuntu：`sudo apt-get install libdw-dev libelf-dev pkg-config`）
- Python 3、gdb 与 binutils（仅集成测试需要；CFI 用例用 gdb 做调用链对照，`nm`/`objcopy`/`strip` 生成变体）

> 当前针对 x86-64 Linux 开发，暂不支持其他架构或操作系统。

## 依赖

- [libelfin](https://github.com/TartanLlama/libelfin) —— 仅用于 ELF 解析（随仓库提供于 `ext/libelfin`，旧 DWARF 后端不再编译/链接）
- elfutils libdw / libdwfl —— DWARF2–5、行表、作用域与位置表达式、独立调试文件查找；通过系统开发包动态链接
- [linenoise](https://github.com/antirez/linenoise) —— 命令行编辑与交互（随仓库提供于 `ext/linenoise`）
- [Capstone](https://www.capstone-engine.org/) —— x86-64 反汇编（BSD-3）。默认优先使用系统库；找不到时 CMake 会 FetchContent 固定版本。可用 `-DMINIDBG_WITH_CAPSTONE=OFF` 关闭，降级为原始字节。
- 依赖选型与许可证说明见 [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md)。

## 快速开始

```bash
cmake -B build
cmake --build build
```

构建完成后：

```
build/
├── scdbg                 # 调试器本体
├── hello                 # 示例目标程序（已带 -g -O0 调试信息，使用编译器默认 DWARF 版本）
├── stacktest             # 变量 / 回溯测试目标
├── minidbg_unit_tests    # 单元测试（CLI / 字符串 / LEB128）
└── minidbg_unwind_tests  # unwinder 边界 / fallback 单元测试
```

> 首次构建会同时编译 `ext/libelfin`，仅生成 `libelf++.so`；Capstone 优先使用系统库，找不到时会联网 FetchContent 固定版本。完全离线时用 `cmake -B build -DMINIDBG_WITH_CAPSTONE=OFF`。

### 构建并运行测试

```bash
ctest --test-dir build --output-on-failure
```

测试包含：

- `unit`：命令行解析 / 字符串工具 / LEB128 的单元测试；
- `integration`：119 个用例，编译一组测试目标（PIE / 非 PIE / DWARF3 / DWARF4 / DWARF5 / CFI / 无调试信息 / 崩溃 / 参数传递 / attach / 信号 / 反汇编 / GOT / checksec / 表达式与类型 / Phase 6 命令层与 context / Phase 7 glibc heap 与 errno），用 `--batch` 驱动调试器并断言输出。

也可以单独运行集成测试和 Ctrl-C pty 测试：

```bash
python3 tests/integration/run_tests.py --scdbg ./build/scdbg
python3 tests/integration/ctrl_c.py --scdbg ./build/scdbg
```

更完整的测试矩阵、手工冒烟流程和排错说明见 [docs/TESTING.md](docs/TESTING.md)。

Sanitizer 构建（ASan + UBSan）：

```bash
cmake -B build -DMINIDBG_SANITIZE=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

## 运行

```bash
./build/scdbg ./build/hello
# 或把参数传给被调试程序
./build/scdbg --args ./build/hello arg1 arg2
```

启动后进入交互式 shell：

```
scdbg>
```

### 批处理模式

`--batch` 适合脚本、CI 和快速排错。`-ex` 可以重复，命令按顺序执行：

```bash
./build/scdbg --batch \
    -ex 'break main' -ex c -ex 'bt' -ex 'variables' \
    --args ./build/hello
```

也可以从 stdin 读命令：

```bash
printf 'break main\nc\nbt\n' | ./build/scdbg --batch ./build/hello
```

`--batch` 退出码：全部命令成功为 `0`，任一命令失败为 `1`，命令行用法错误为 `2`。

### pwn 常用流程

```bash
# 看内存、GOT/PLT、保护
./build/scdbg --batch \
    -ex 'break main' -ex c \
    -ex 'x/16gx $rsp' -ex 'nearpc 8' -ex 'checksec' -ex got -ex plt \
    --args ./build/hello

# 搜索字符串 / 数值
./build/scdbg --batch \
    -ex 'break main' -ex c \
    -ex 'search "/bin/sh"' -ex 'search 0x41414141' \
    --args ./build/hello

# attach 一个运行中的进程并 detach
./build/scdbg --batch -ex 'register read rip' -ex bt -ex detach --attach <pid>
```

> 受 Yama `ptrace_scope=1` 限制时，attach 只会允许父进程或显式调用
> `prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY)` 的目标。调试器会把 `EPERM`
> 明确报出来；需要时用 `sudo sysctl kernel.yama.ptrace_scope=0` 放宽。

### 一个完整示例

`break main` 会通过 DWARF 或 ELF 符号找到入口地址，因此 PIE + ASLR 下也能直接使用，不需要先 `setarch -R`。只有硬编码地址断点（`break 0x...`）才需要固定基址：

```bash
./build/scdbg ./build/hello
```

```
scdbg> break main
Set breakpoint at address 0x555555555151
scdbg> c
Hit breakpoint at address 0x555555555151
  #include <cstdio>

  int main() {
>     std::printf("Hello, World!\n");
      return 0;
  }
scdbg> n
  int main() {
      std::printf("Hello, World!\n");
>     return 0;
  }
scdbg> c
Hello, World!
Process 1234 exited with code 0
```

> `next` 从 `return 0;` 会停在函数的 `}` 行；再执行一次 `next` 或 `c` 才会真正离开函数。

## 命令列表

| Command                       | Description                                          | Example                              |
| ----------------------------- | ---------------------------------------------------- | ------------------------------------ |
| `continue` (`c`)              | 继续执行，直到断点或程序结束                         | `c`                                  |
| `break <addr \| func \| file:line>` (`b`) | 设置软件断点，支持**地址 / 函数名 / 源码行**三种形式（地址可用十进制或 `0x` 十六进制；`break *0x...` 精确下在给定地址） | `break main`                         |
| `info sharedlibrary` | 显示加载模块及基址 | `info sharedlibrary` |
| `info line [address]` | 查询运行时地址或当前 PC 的源码位置 | `info line` |
| `list [address]` (`l`) | 显示运行时地址或当前 PC 附近源码 | `list` |
| `info breakpoints` (`info b`) | 显示编号、位置、pending、启用状态、命中/忽略次数与条件 | `info b` |
| `delete <id>` | 删除软件断点或 watchpoint | `delete 1` |
| `disable <id>` / `enable <id>` | 禁用 / 启用，保留编号与配置 | `disable 1` |
| `ignore <id> <n>` | 忽略后续 n 次命中；命中计数仍递增 | `ignore 1 2` |
| `condition <id> [expr]` | 设置表达式条件；省略 expr 清除 | `condition 1 $rdi == 3`、`condition 2 n->val == 1` |
| `commands <id> [cmd; ...]` | 设置命中命令；多行模式用 `end` 结束 | `commands 1 silent; printf "hit\n"; continue` |
| `watch <expr> [size]` | 硬件写监视点，地址支持表达式，size 为 1/2/4/8，默认 8 | `watch &x 4` |
| `awatch <expr> [size]` | 硬件读写监视点；x86 无独立的只读监视模式 | `awatch &x 4` |
| `register dump`               | 打印全部寄存器                                       | `register dump`                      |
| `register read <reg>`         | 读取指定寄存器                                       | `register read rip`                  |
| `register write <reg> <val>`  | 修改指定寄存器                                       | `register write rip 0x555555555149`  |
| `memory read <addr>`          | 读取指定地址处的 8 字节内存                          | `memory read 0x400000`               |
| `memory write <addr> <val>`   | 向指定地址写入 8 字节数据                            | `memory write 0x400000 0x1234`       |
| `x/<count><size><format> <expr>` | 内存查看；地址支持表达式、`$reg±offset`，大小 `b/h/w/g`，格式 `x/d/u/o/t/c/s/i` | `x/1gx &x`、`x/16gx $rsp` |
| `search <value or "string">` (`find`) | 在可读映射中搜索 8 字节数值或字符串          | `search "/bin/sh"`                   |
| `nearpc [count] [addr]`       | 从 PC（或指定地址/符号）开始反汇编，带源码行与 `->` 当前指令 | `nearpc 10`                          |
| `disassemble <target> [count]` (`disas`, `dis`) | 从地址或函数名开始反汇编 | `disassemble main 12`                |
| `got`                         | 显示 `.rela.plt` 对应的 GOT 地址、当前值和解引用后的符号 | `got`                                |
| `plt`                         | 显示 PLT 入口（扫描 `ff 25` + GOT 目标）              | `plt`                                |
| `checksec`                    | PIE / NX / RELRO / Canary / Fortify                  | `checksec`                           |
| `signal <n>`                  | 继续执行并把信号 n 投递给 inferior                   | `signal 10`                          |
| `detach`                      | 从被调试进程分离                                     | `detach`                             |
| `vmmap` (`vm`)                | 打印进程内存映射，并高亮当前 PC 所在区间             | `vmmap`                              |
| `step` (`s`)                  | 源码级单步（step in）                                | `step`                               |
| `stepi` (`si`)                | 指令级单步（无 DWARF 时也至少打印新 PC）             | `stepi`                              |
| `next` (`n`)                  | 步过函数调用（step over）                            | `next`                               |
| `finish` (`fin`)              | 步出当前函数（step out）                             | `finish`                             |
| `symbol <name>`               | 跨模块查找 ELF 符号，显示类型、**运行时地址**与所属模块 | `symbol printf`                      |
| `backtrace` (`bt`)            | 打印调用栈回溯（运行时地址 + `func+off`；DWARF 优先，ELF 符号兜底） | `bt`                                |
| `variables` (`v`, `vars`)     | 打印当前函数作用域内局部变量的名字、地址与值（自解析 DWARF 位置） | `variables`                          |
| `p/<fmt> <expr>`              | 打印表达式；`fmt` 为 `x`/`d`/`u`/`c`/`s` | `p *ptr`、`p/x $rsp` |
| `ptype <expr\|type>`         | 打印表达式类型或类型声明 | `ptype n1`、`ptype struct node` |
| `set <lvalue> = <expr>`       | 给变量/成员/数组元素/寄存器赋值 | `set x = 99`、`set $rax = 1` |
| `stack` (`sta`)               | pwndbg 风格栈视图：从 rsp 起每 8 字节一行，指针望远镜解引用（—▸），代码指针标注 (func+off) 与指令字节 | `stack`                              |
| `tele <expr> [count]`         | 望远镜式查看表达式地址起的内存（默认 16 行），指针自动解引用 | `tele &x 8`、`tele 0x7fffffffe000` |
| `frames`                      | 逐帧打印调用栈详情：函数、pc、rbp、CFA、返回地址、帧大小、inline 链与局部变量（CFI + fallback） | `frames`                             |
| `help` (`h`)                  | 打印命令列表                                         | `help`                               |
| `quit` (`q`)                  | 退出调试器（Ctrl-D 同样可用）                        | `quit`                               |


### 断点管理示例

```bash
./build/scdbg --batch -ex 'break printf' -ex 'info b' -ex c -ex bt --args ./build/hello
```

```text
break tick
condition 1 $rdi == 3
ignore 1 2
commands 1
silent
printf "hit at third call\n"
continue
end
c
```

条件复用 `p` 的表达式引擎，支持 `$reg`、变量、成员、数组、指针解引用、比较（`==`/`!=`/`<`/`<=`/`>`/`>=`）、`&&`/`||`/`!`。先扣减 ignore，再判断条件；hit_count 包含被忽略及条件不满足的命中。

命令列表只支持 `silent`、`printf "literal"`、`continue`（或 `c`）；`printf` 输出字面文本，支持 `\n`、`\t`、`\\`、`\"` 转义，不做格式参数求值。`continue` 必须是最后一条。单行列表用分号分隔（引号内分号保留），多行列表以 `end` 原子替换；空列表可清除配置，缺少 `end` 会返回失败。新命令采用表中完整拼写；`info b` 是支持的缩写。

watchpoint 地址必须非零且按 size 对齐，捕获访问后停止；禁用的 watchpoint 保留硬件槽位，删除后释放。软件断点与 `next` / `finish` 的临时断点共享物理 INT3；内部断点不占用用户编号、不出现在 `info b`。断点处的内存读写会隐藏并保留 INT3，删除时恢复最新写入的指令。

### 命令缩写

命令支持前缀缩写，例如 `c` = `continue`、`n` = `next`、`s` = `step`、`b` = `break`、`sta` = `stack`、`fin` = `finish`。

以下别名是显式映射，不受前缀匹配影响：

- `bt` = `backtrace`
- `vars` = `variables`
- `si` = `stepi`
- `v` = `variables`，`vm` = `vmmap`
- `find` = `search`
- `np` = `nearpc`
- `h` = `help`，`q` = `quit`

注意：`b` 固定是 `break`；`s` 固定是 `step`；`f` 会被 `finish` 捕获，`frames` 请用 `fr` 或全名。

### 数值格式

地址与数值支持 `0x` / `0X` 十六进制前缀，也接受十进制（前导 0 不会被当成八进制）。例如 `break 4198400` 与 `break 0x401000` 等价。

## 使用注意 / 已知限制

1. **断点支持地址 / 源码行 / 函数名**。`break` 支持三种形式：`break <address>`（十进制或 `0x` 十六进制，`break *0x...` 表示精确地址）、`break <file>:<line>`（源码行）、`break <function>`（函数名）。函数名断点优先匹配 DWARF `subprogram`（下在 prologue 之后的第一条语句），找不到时回退到 ELF 符号表（下在符号入口）；源码行断点按 DWARF 行号定位。`file` 按路径后缀匹配，例如 `break stacktest.cpp:12`。
2. **PIE 与 ASLR**。加载基址从 `/proc/<pid>/maps` 中按程序路径计算（`start - file_offset`），所以 `break main` / `symbol` / `bt` 在 ASLR 开启时也能用。只有硬编码地址断点才需要 `setarch -R` 或先看 `vmmap`。
3. **DWARF 版本**。系统 libdw 后端支持 DWARF2–5；默认 `g++ -g` 无需再指定 `-gdwarf-4`。通过 libdwfl 查找独立 debuglink/build-id 调试文件；缺失或不可解析时退回 ELF 符号/地址模式。
4. **先 `c` 再单步**。程序启动后第一次停在动态加载器（`ld-linux`）中，此时 PC 不在你的代码里，`step` / `next` / `finish` 无法工作。请先 `c` 跑到你的断点，再进行单步。
5. **无独立 `run` 命令**。被调试程序在 `main()` 中通过 `fork` + `execv` 直接拉起，进入 shell 即已开始调试。要传参数用 `--args <prog> <args...>`。
6. **栈展开默认使用 CFI**（libdwfl `.eh_frame` / `.debug_frame`），支持 `-O2`、`-fomit-frame-pointer`、信号帧和 inline 帧；无 CFI 时回退到有界、校验的 rbp 链，并显示 `[frame-pointer fallback]`。JIT / 既无 CFI 又无可靠 rbp 的代码仍可能提前停止。
7. **局部变量使用 CFI CFA / frame registers**，支持 `DW_OP_fbreg` / 寄存器 / `DW_OP_addr` 与部分位置列表；结构体/数组/指针解引用通过 `p` 查看，`variables` 仍是标量地址视图。`<optimized out>` 和 inline 函数的局部变量尚未按作用域拆分。
8. **工具范围**：`checksec` 保留现有最小实现，不再扩展；ROP/gadget 不内置，请使用 ROPgadget/ropper 等外部工具。`got` / `plt` 继续保留。
9. **类型/表达式是核心子集**：支持基础类型、指针、数组、结构体/联合、typedef/enum 和常见 cast；还不支持函数调用、位域/匿名成员、多维数组的完整布局、复杂 C++ 名称和 inline 局部变量。`variables` 对标量保留原有地址/值视图，对结构体/数组使用类型化打印；`p`/`ptype` 提供完整类型化视图。
10. **`Ctrl-C`**：提示符处取消当前输入行；spawn 的目标运行时会收到 `SIGINT` 并停下，attach 的目标由调试器发 `SIGSTOP` 停下；调试器自身不会被杀。后续会用 `PTRACE_SEIZE + PTRACE_INTERRUPT` 做更精确的中断。
11. **attach 权限**：受 Yama `ptrace_scope` 限制时，只有父进程或显式 `prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY)` 的目标允许 attach；`EPERM` 会明确报出。必要时 `sudo sysctl kernel.yama.ptrace_scope=0`。
12. **`got` 只解析 `.rela.plt`**（`R_X86_64_JUMP_SLOT`），不包括 `.rela.dyn` 的 `GLOB_DAT` 和符号版本信息；`plt` 通过扫描 `ff 25` 指令定位入口，适用于常见的 x86-64 PLT/PLT.sec 布局。
13. **pending 符号断点**：可以启动后直接 `break printf` + `c`。未解析的函数名会保留为 pending，并通过动态加载器 `_dl_debug_state` 停点刷新模块与解析位置；支持后续 `dlopen` / `dlclose` / 重载及多个模块的同名函数。没有可用 loader rendezvous 时会给出警告，pending 只能在后续停止时解析。拼错的函数名也会成为 pending，请用 `info b` 检查。
14. **反汇编**：默认用 Capstone；`-DMINIDBG_WITH_CAPSTONE=OFF` 或找不到库时，`x/i` / `nearpc` / `disassemble` 会退化为原始字节并给出提示。`search <number>` 固定搜索 8 字节小端值，搜索字符串请用引号。`x` 在断点地址处会显示被 `INT3` 覆盖前的原始字节。
15. **共享库 DWARF 按需加载**：启动只解析主程序；`bt` / `stack` 对尚未加载 DWARF 的共享库先用 ELF 符号，避免启动时解析 libc 调试信息，隐藏帧可能只有裸地址。`vars`、源码行、`disassemble` 会按需加载对应模块；加载后 `bt` 能显示更多 libc 帧。

## 项目结构

```
minidbg/
├── CMakeLists.txt
├── CHANGELOG.md          # 版本变更记录
├── docs/
│   ├── REFACTOR.md       # 走向 gdb/pwndbg 的重构设计
│   ├── DEPENDENCIES.md   # 外部依赖策略与许可证
│   └── TESTING.md        # 测试指南（CTest / 手工 / 排错）
├── src/
│   ├── main.cpp          # 入口：命令行解析、fork + execv / attach、batch / 交互分发
│   ├── cli.cpp           # --batch / -ex / --args / --attach / --help 解析
│   ├── target.cpp        # target 接口的 ptrace 实现（唯一允许调用 ptrace 的地方）
│   ├── debug_info.cpp    # libdw/libdwfl PIMPL 后端：函数、行表、类型图、变量位置
│   ├── expr.cpp          # p/ptype/set：表达式解析、类型化读取与打印
│   ├── debugger.cpp      # 核心逻辑：命令路由、断点、stop_event、源码视图、栈回溯、frame cache
│   ├── unwinder.cpp      # libdwfl CFI 栈展开 + 有界 rbp fallback
│   ├── breakpoint.cpp    # 软件断点 (INT3)，通过 target 读写内存
│   ├── registers.cpp     # 寄存器描述与访问，通过 target 读写
│   ├── pwn.cpp           # x / search / nearpc / disassemble / got / plt / checksec
│   ├── disasm.cpp        # Capstone 封装（无 Capstone 时返回空，由 pwn 降级）
│   ├── maps.cpp          # /proc/<pid>/maps 解析（target / vmmap 共用）
│   ├── module.cpp        # module / address_space：主程序与共享库、每模块 load bias
│   ├── utils.cpp         # 字符串分割 / trim / 数字解析
│   ├── vmmap.cpp         # vmmap 命令
│   ├── symbol.cpp        # 符号类型转换
│   ├── dwarf_util.cpp    # DWARF 表达式原语（ULEB128/SLEB128 解码）
│   ├── variables.cpp     # variables 命令：自解析 DWARF 局部变量
│   └── stack.cpp         # stack/tele（pwndbg 风格内存转储）与 frames（CFI 逐帧详情）
├── include/
│   ├── cli.hpp           # 命令行选项结构
│   ├── target.hpp        # target / stop_event / resume_mode 接口
│   ├── maps.hpp          # map_entry 与 maps 解析声明
│   ├── module.hpp        # module / address_space / 跨模块查找声明
│   ├── pwn.hpp           # x / search / nearpc / disassemble / got / plt / checksec 声明
│   ├── disasm.hpp        # 反汇编接口
│   ├── debugger.hpp      # 调试器类定义
│   ├── unwinder.hpp      # stack_frame / unwind_result / unwinder 接口
│   ├── breakpoint.hpp    # 断点类
│   ├── registers.hpp     # 寄存器描述
│   ├── utils.hpp         # 工具函数声明
│   ├── vmmap.hpp         # vmmap 声明
│   ├── symbol.hpp        # 符号查找声明
│   ├── dwarf_util.hpp    # LEB128 解码声明
│   ├── variables.hpp     # print_variables 与变量收集接口声明
│   └── stack.hpp         # print_stack / print_telescope / print_frames 声明
├── tests/
│   ├── unit/test_utils.cpp        # 单元测试（CLI / 字符串 / LEB128）
│   ├── unit/test_unwinder.cpp     # unwinder 边界与 fallback 单元测试
│   └── integration/run_tests.py   # 编译测试目标 + 脚本化会话 + golden 断言（111 个用例）
├── examples/
│   ├── hello.cpp         # 示例目标程序
│   └── stacktest.cpp     # 变量 / 回溯测试目标程序（带 -g -O0）
└── ext/
    ├── linenoise/        # 命令行编辑与交互
    └── libelfin/         # ELF / DWARF 支持（构建时 make）
```

### DWARF5 与独立调试文件（Phase 2B）

默认 `g++ -g -O0` 生成的 DWARF5 已可用于函数/源码行断点、step/next/finish、variables/frames、反汇编源码标注和函数符号化；共享库使用各自的 load bias。`info sharedlibrary` 显示模块路径与基址，`info line [runtime-address]` 显示源文件/行号，`list [runtime-address]` 显示源码上下文。

后端通过 libdwfl 标准查找规则读取 `.gnu_debuglink` 与本机 build-id 调试文件；不需要把 DWARF 嵌在被调试 ELF 内。缺少或无法解析调试信息时仍保留 ELF/地址模式。C++ 符号输出支持解码。

变量支持基本标量、指针、fbreg/寄存器/静态地址与部分位置列表，复杂或不可用位置明确显示 unavailable；frame base 已改为使用 CFI CFA / 帧寄存器，优化程序不再依赖 rbp+16。通用表达式与类型系统仍是下一阶段。

### CFI 栈展开（Phase 4）

`unwinder` 用 libdwfl 读取目标模块的 `.eh_frame` / `.debug_frame`，根据每个停点的寄存器状态逐帧恢复 PC、RSP、RBP 和 CFA；支持无帧指针的 `-O2` 代码、信号 trampoline 和 `DW_TAG_inlined_subroutine` inline 链。`bt` / `frames` / `variables` / `finish` / `next` 共享同一份停点 frame cache，寄存器/内存/PC 写入或 continue 会使其失效。

没有 CFI 的代码（例如 `-fno-asynchronous-unwind-tables` 并移除 `.eh_frame`）会回退到有界、对齐且单调递增的 rbp 链，并在输出中标记 `[frame-pointer fallback]`；函数入口处会先读取 RSP 上的返回地址，避免把调用者的 rbp 当成当前帧。展开过程中会校验 PC 是否落在可执行映射、栈指针是否单调、帧是否成环。

测试矩阵包含 20 个与 gdb 对照的 CFI 用例（O0/O2、PIE/non-PIE、有无帧指针）、`finish` / `next` 递归、信号帧、inline、stripped `.eh_frame`、无 CFI fallback 和 frame cache 失效。

### 类型与表达式（Phase 5）

`p` / `ptype` / `set` 使用 libdw 的纯数据类型图：基础类型、指针、一维与多维数组、结构体/联合（含位域与匿名 struct/union 成员）、typedef、const/volatile 和 enum。表达式支持 `$reg`、局部/全局/inline 作用域变量、`*`、`&`、`.`、`->`、`[]`、基础 cast 以及指针加减；结构体/数组会递归打印，`p/s` 读取 C 字符串。

`set` 支持标量变量、结构体成员（含位域与匿名成员）、多维数组元素、解引用左值和 `$reg`；赋值后会让 frame cache 失效；对位域取地址 `&` 会明确报错。当前仍不支持函数调用与复杂 C++ 模板名表达式。

### 命令层与上下文面板（Phase 6）

- **命令注册表与补全**：`command_registry` 统一管理所有命令、显式别名与子命令；`help [cmd]` 支持按命令或别名查详情；交互模式下通过 linenoise 提供命令/子命令/符号 Tab 补全，并将历史持久化到 `~/.scdbg_history`。
- **配置与脚本**：`set context on|off`、`set context-clear on|off`、`set context-sections <regs|disasm|source|stack|backtrace ...>`、`set color on|off`（交互终端默认自动开启）、`set prompt default|status`、`set logging on|off` / `set logging file <path>`，可通过 `show [option]` 查看；`source <file>` 执行脚本文件，交互启动时自动加载 `~/.scdbginit`（或 `~/.minidbginit`）。
- **Context 面板（pwndbg 风格）**：自适应终端宽度的居中 Unicode 横幅；按内存权限语义着色（代码红 / 栈粉 / 堆绿 / 可写黄 / 只读蓝）；寄存器单列望远镜展开（含 ASCII 字符串与反汇编预览）、跨停点变化 `*REG` 高亮、`EFLAGS` 标志位解码；反汇编语法着色与条件跳转预测（`✔ JUMP TAKEN` / `✘ NOT TAKEN`）；`vmmap` 与 `stack` 共享同一套语义配色。

### glibc 堆视图与 `errno`（Phase 7）

- `heap [count]`：遍历 `[heap]` 映射中的所有 chunk，标注 `tcache_perthread_struct`、`Allocated chunk`、`Free chunk (tcache ...)`、`Free chunk (bin)` 与 `Top chunk` 以及 `P/M/A` 标志位。
- `tcache`：自动识别 glibc 2.30–2.41（`0x290` / 64 bins）与 glibc 2.42+（`0x300` / 76 bins）的 `tcache_perthread_struct`，并对 glibc 2.32+ safe-linking 指针自动解码，检测环与损坏链表。
- `bins`：展示 `tcachebins` 及 arena 空闲块（unsorted/small/large），自动标注指向 libc `rw-p` 段的 `<main_arena>` 指针。
- `vis [count]`（`vis_heap_chunks` / `vis-heap-chunks`）：pwndbg 风格堆块十六进制/ASCII 可视化视图，支持 `set color on` 分块着色。
- `errno`：通过 `__errno_location` 的 GOTTPOFF 偏移与 `fs_base` 动态读取当前线程 `errno` 及错误说明（无硬编码 glibc 偏移）。

若用户环境设置了 `DEBUGINFOD_URLS`，libdwfl 会按该设置查找远程调试文件，首次查询可能等待网络。仅使用本地文件时可用 `DEBUGINFOD_URLS= ./build/scdbg ...`；回归测试清空该变量以避免网络影响。大型系统调试文件的首次索引也会增加启动时间。C++ 复杂名称含空格时仍受现有命令分词器限制，可用 linkage name。
