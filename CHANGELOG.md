# Changelog

本项目的重要变更都记录在这里。格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)。

> 版本说明：仓库目前还没有打 tag。`[Unreleased]` 对应当前工作区状态（Phase 0–7：稳定化、target/module、断点管理器、libdw/DWARF5、CFI、完整类型/表达式、命令层与 pwndbg UI、glibc 堆视图与 errno）；`0.1.0` 是 2026-08 的初始可用版本。

## [Unreleased] — 2026-11-29

### Added

- **pwndbg 风格 UI 升级**：新增 `include/theme.hpp` / `src/theme.cpp`，实现全局内存权限语义着色（代码红 / 栈粉 / 堆绿 / 可写黄 / 只读蓝）、自适应终端宽度居中 Unicode 横幅、`REGISTERS` 单列望远镜展开 + 跨停点变化 `*REG` 高亮 + `EFLAGS` 标志位解码、望远镜 ASCII 字符串与 Capstone 单指令预览、`DISASM` 语法着色与条件跳转预测（`✔ JUMP TAKEN` / `✘ NOT TAKEN`）、`vmmap` 语义配色、`set context-clear on|off` 清屏重绘，以及交互 TTY 默认自动开启 `color`；新增 `phase6_pwndbg_ui`，总计 119 个集成用例。
- **Phase 7 glibc 堆视图与 `errno`**：新增 `include/heap.hpp` / `src/heap.cpp`，实现 `heap [count]`、`tcache`（兼容 glibc 2.30–2.41 与 2.42+ `tcache_perthread_struct`，支持 safe-linking 解码与环/损坏检测）、`bins`（`tcachebins` + arena free bins + `<main_arena>` 标注）、`vis` / `vis_heap_chunks`（支持彩色分块 hex/ASCII 视图）以及 `errno`（通过 `__errno_location` GOTTPOFF + `fs_base` 动态读取）；新增集成用例 `phase7_heap_tcache_bins_vis_errno`，总计 118 个集成用例。
- **Phase 6 命令层与上下文面板**：新增 `command_registry`（统一命令/显式别名/子命令、`help [cmd]`、linenoise Tab 补全与 `~/.scdbg_history` 持久化）、`context`（`ctx`）面板与停点自动渲染、`set`/`show` 配置（`context` / `context-sections` / `color` / `prompt` / `logging`）、`source <file>` 与交互启动自动加载 `~/.scdbginit`；新增单元测试与 3 个集成用例（`phase6_help_and_settings` / `phase6_context_on_stop` / `phase6_logging_and_source`），总计 117 个集成用例。
- **Phase 5 完成**：在核心类型/表达式基础上补齐多维数组完整布局（多 `DW_TAG_subrange_type` 嵌套）、位域（DWARF3 `DW_AT_bit_offset` 与 DWARF4/5 `DW_AT_data_bit_offset` 读写、有符号扩展、`&` 取址报错）、匿名 `struct`/`union` 成员递归查找与打印，以及 inline 作用域局部变量（`dwarf_getscopes_die` 词法父链 + `DW_OP_breg*` 寄存器相对位置）；新增 `expr_multidim_array` / `expr_bitfield_anon` / `expr_inline_locals`，集成测试增至 114 个。
- **Phase 5 核心**：`type_info` 类型图、`p` / `ptype` / `set`、`$reg`/变量/`*`/`&`/`.`/`->`/`[]`、基础 cast、结构体/数组/指针打印和赋值；条件断点复用表达式，`variables` 对聚合类型做类型化打印；新增 `expr_structs` / `expr_condition` 用例，总计 111 个集成用例。
- **Phase 4 CFI**：`unwinder` 基于 libdwfl 的 `.eh_frame` / `.debug_frame`，支持信号帧、inline 帧、`-O2` / `-fomit-frame-pointer`；无 CFI 时使用有界、校验的 rbp 链 fallback。`bt` / `finish` / `next` / `frames` / `variables` 共享每停点 frame cache。新增 34 个集成用例和 `unwind_edges` 单元测试（Phase 4 后 109；Phase 5 后总计 111）。
- **Phase 2B**：libdw/libdwfl `debug_info` 后端、DWARF2–5、共享库源码/变量、独立 debuglink/build-id 查找；公共查询数据不含第三方 DWARF 类型。新增 10 个集成用例，总计 75 个。
- `info sharedlibrary`、`info line [address]`、`list [address]` 源码与模块查询；C++ 符号解码。

- **断点管理器（Phase 3）**：用户编号、共享物理位置、pending 符号、loader rendezvous、动态库卸载/重载、多模块同名位置、`info breakpoints` / `delete` / `disable` / `enable` / `ignore` / `condition` / `commands`；`next` / `finish` 使用内部断点。
- **硬件 watchpoint**：`watch`（写）/ `awatch`（读写），对齐的 1/2/4/8 字节，DR0–DR3，支持条件、计数与命令列表。
- **断点回归**：新增 25 个集成用例；连同原有 40 个与 DWARF5 的 10 个，总计 75 个。

- **批处理模式**：`--batch`、`-ex/--command`、`--args`、`--`、`--help`、`--version`；支持把参数透传给被调试程序；退出码 0/1/2。
- **target / stop_event 抽象**：`ptrace` 收敛到 `ptrace_target`；`stop_event` 统一表示 trap / step / signal / exited / signalled；寄存器改用 `PTRACE_GETREGSET`。
- **进程附加**：`--attach PID` / `-p PID`，`detach` 命令；分离前会移除断点，附加目标在调试器退出时自动 detach。
- **信号投递**：`signal <n>`，把指定信号交给 inferior 后继续执行。
- **pwn 视图**：
  - `x/<count><size><format> <addr>`，支持 `$reg±offset`、`b/h/w/g`、`x/d/u/o/t/c/s/i`
  - `search <value or "string">`（`find`）
  - `got` / `plt`（`.rela.plt` + `.dynsym`）
  - `checksec`（PIE / NX / RELRO / Canary / Fortify）
- **Capstone 反汇编**：`nearpc`、`disassemble`、`x/i`，带源码行、`<func+off>` 和当前指令标记；无 Capstone 时降级为原始字节。
- **模块表 / address_space**：主程序 + libc + ld.so + 其他共享库；每个模块独立 load bias；跨模块 `symbol` / `break <func>` / `bt` / `stack` 符号化。
- **测试体系**：
  - 单元测试（CLI / 字符串 / LEB128）
  - 119 个集成用例（PIE / 非 PIE / DWARF4 / DWARF5 / 无调试信息 / 崩溃 / 参数 / attach / 信号 / x / search / GOT / PLT / checksec / 反汇编 / libc 符号 / 断点管理器 / CFI / 类型表达式 / 命令层 / context / pwndbg UI / glibc 堆与 errno）
  - `ctrl_c` pty 测试
  - CTest / GitHub Actions / `SCDBG_SANITIZE` ASan+UBSan 选项
- **文档**：`docs/REFACTOR.md`、`docs/TESTING.md`、`docs/DEPENDENCIES.md`。

### Changed

- 已通过内部 `elf_image`（基于系统 `libelf`）彻底替换并移除 `ext/libelfin`，消除公共头文件泄漏与异常路径 fd 泄漏；系统 `libdw` / `libelf` 通过 `pkg-config` 链接，示例使用编译器默认 DWARF 版本。

- `x` / `tele` / `watch` / `awatch` 的地址参数统一复用表达式引擎，支持 `&x`、`n1.next`、`arr`、`$rsp+8`。
- 可执行文件、CMake 项目名、C++ 命名空间（`scdbg`）、构建选项（`SCDBG_*`）与测试目标已全部统一为 `scdbg`；`--version`、提示符、usage 和集成测试参数（`--scdbg`）同步更新。
- `symbol` 输出改为**运行时地址 + 所属模块**（例如 `printf func 0x... libc.so.6`）。
- `bt` / `stack` 的代码指针可以显示 libc 符号（如 `_IO_printf`、`puts`、`__libc_start_main`）。
- `x/i` 从“打印 8 字节机器码”改为真正的逐条反汇编。
- 主程序改由 `execv` 拉起，支持目标参数。
- 断点地址支持十进制、`0x` 十六进制和 `break *0x...`。
- 行号断点在循环条件等“一行多个行表项”的情况下只取第一个位置。
- 内存读取会覆盖断点处被 `INT3` 替换的原始字节，`x` / `nearpc` 不会把 `0xcc` 当作代码显示出来。
- CMake 默认优先系统 Capstone，找不到时 FetchContent 固定 `5.0.3`；可关闭。
- **性能**：`debug_info` 改为按需解析；`bt` / `stack` 对尚未加载 DWARF 的共享库优先使用 ELF 符号；`find_line` 改为二分；`next` 的内部断点批量建立。hello 启动约 0.09s，Phase 4 时 111 用例基线约 24s，ASan 约 68s（当前共 119 用例）。

### Fixed

- 活动软件断点处内存写入保留 INT3，并在删除时恢复新指令；禁用断点不覆盖内存视图。
- SINGLESTEP 同时命中硬件 watchpoint 时检查 DR6；隐藏单步与源码步进不会吞掉已接受的 watchpoint / 信号停止。
- 仅回退自有 INT3 的 RIP；故障指令后的 `signal` 能按请求投递信号。
- Ctrl-C pty 测试设置窗口尺寸，使用回车并等待执行输出，避免行编辑重绘造成假成功。
- hello 示例保留真正的 printf 调用，避免编译器折叠成 puts 使 pending 验收命令无法命中；忽略 build-* 测试构建目录。

- 空输入导致 `args[0]` 越界。
- 同一地址重复下断点会保存 `0xcc` 并在命中后死循环。
- 程序退出后仍用未初始化的 `siginfo` 报垃圾信号、读取旧寄存器。
- `ptrace` 失败被吞：`memory read` 不再返回 `0xffffffffffffffff`，非法断点地址不再假装成功。
- DWARF5 目标直接 `terminate`；现在启动时检测版本，关闭源码视图但保留 ELF 符号断点/回溯。
- 非 PIE 的 `m_load_address` 未初始化。
- `break foo:abc`、未知寄存器等非法输入触发未捕获异常 / UB。
- `next` 停在 `end_sequence` / 无源码地址；行号查找在函数结尾 `}` 行失败。
- `register dump` 格式挤在一起；`print_source` 多空行/少一行。
- Ctrl-C 杀掉调试器自身；现在提示符处取消当前行，目标运行时停下并回到提示符。
- `bt` / `symbol` 打印未重定位地址；现在统一为运行时地址。
- `libelfin` 的 `git describe` 在 vendored 源码上打印 `fatal`；改为空版本回退。

### Dependencies

- **新增** elfutils libdw / libdwfl（LGPLv3+ / GPLv2+），通过 pkg-config 作为必需系统依赖，负责 DWARF2–5 与 CFI 栈展开。
- **新增** Capstone 4.x/5.x（BSD-3），系统库优先，FetchContent 固定 5.0.3，CI 安装 `libcapstone-dev`。
- **保留** linenoise（BSD-2）；vendored `ext/libelfin` 已完全移除，由系统 `libelf` 替换。
- 依赖策略、许可证与构建开关见 `docs/DEPENDENCIES.md`。

### Known limitations

- 仅支持 Linux x86-64 单线程目标，尚不支持多线程（`info threads`）、`follow-fork-mode` 与独立 `run` 重启。
- pending 符号依赖加载器 `_dl_debug_state`；不可用时仅在后续停止解析。`commands` 列表支持 `silent` / 字面文本 `printf` / `continue`。
- libc 若无 DWARF 调试信息，仍回退到 ELF 导出符号（隐藏帧显示地址）。
- 不支持 inferior 函数调用（`call`）、Python 脚本扩展与内置 ROP gadget 搜索。
- `heap` / `bins` / `vis` 目前面向主线程 `[heap]`（main arena）与标准 glibc 布局。

## [0.1.0] — 2026-08-29

### Added

- 基于 `ptrace` 的 x86-64 Linux 调试器骨架：`fork` + `execl` 拉起目标。
- 软件断点（`INT3`），支持地址断点。
- 寄存器读写（`register dump/read/write`）与内存读写（`memory read/write`）。
- 源码级视图（DWARF 行号表）与 `step` / `stepi` / `next` / `finish`。
- `vmmap`（解析 `/proc/<pid>/maps` 并高亮 PC）。
- `symbol` 符号查找、`backtrace` 调用栈、`variables` 局部变量。
- `stack` / `tele` / `frames`（pwndbg 风格内存视图与 rbp 链逐帧详情）。
- linenoise 交互式 shell，命令前缀缩写。
- 源码行 / 函数名断点（依赖 DWARF），`is_suffix` 路径匹配。
- 随仓库提供 `ext/libelfin` 与 `ext/linenoise`，CMake 构建 `hello` / `stacktest` 示例。
- README 初版：功能、构建、命令表、已知限制。

### Known limitations (0.1.0)

- 仅支持 DWARF ≤ 4（libelfin 限制）。
- 单一模块，共享库符号不可用。
- 栈展开依赖 rbp，`-O2` 不可靠。
- 无批处理模式、无 attach、无测试。
