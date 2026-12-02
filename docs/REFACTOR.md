# 走向 gdb / pwndbg：minidbg 重构设计

> 状态：draft v0.1
>
> 本文回答三个问题：**缺哪些抽象**、**每个抽象长什么样**、**按什么顺序迁移**。
> 它不是"重写一遍 gdb"的计划——gdb 有近 40 年积累，单人项目不可能追平。目标是：用 1～2 个月做到 **L1（日常可用的 gdb 核心子集）**，再用 3～6 个月做到 **L2（对优化代码可信、可脚本化、有 pwndbg 式上下文）**。

---

## 0. 当前进度（2026-12）

| 阶段 | 状态 | 说明 |
|------|------|------|
| Phase 0：稳定化 + 测试骨架 | ✅ 完成 | 空行/重复断点/退出/ptrace 错误/DWARF5/非 PIE/输入解析全部修复；`--batch` / `-ex` / CTest / CI / ASan |
| Phase 1：target / session / attach | ✅ 完成 | `target` + `stop_event` 抽象；ptrace 收敛到 `target.cpp`；`--attach` / `detach`；`signal <n>`；Ctrl-C 中断 |
| pwn essentials | ✅ 完成 | `x` / `search` / `got` / `plt` / `checksec`，以及 Capstone 驱动的 `nearpc` / `disassemble` / `x/i` |
| Phase 2A：module / address_space + 共享库符号 | ✅ 完成 | 主程序 + libc/ld.so 模块表、每模块 load bias、跨模块 `symbol` / `break` / `bt` |
| Phase 3：breakpoint manager | ✅ 完成 | pending / info / delete / condition / watchpoint / commands |
| Phase 2B：libdw + DWARF5 | ✅ 完成 | `debug_info` 接口 + libdw/libdwfl；DWARF2–5、debuglink/build-id |
| Phase 4：CFI 展开 | ✅ 完成 | libdwfl `.eh_frame`/`.debug_frame`、信号帧、inline 链、rbp fallback |
| Phase 5：类型/表达式 | ✅ 完成 | `type_info` + expr：p/ptype/set、结构体/多维数组/位域/匿名成员/inline 局部变量/基础 cast |
| Phase 6：命令层 / context / pwndbg UI | ✅ 完成 | `command_registry`、`help`、Tab 补全、`context`、`theme` 语义配色、`set`/`show`、`source`、`logging`、`~/.scdbginit` |
| Phase 7：pwndbg 堆视图与扩展 | 🟡 核心完成 | `heap`/`tcache`/`bins`/`vis`/`errno` 已完成；Python 扩展待做，不做 ROP/gadget |
| 后续演进 | ⏭ 下一步 | Python 扩展、多线程支持，以及工程债清理（拆解 `debugger.cpp`、去除公共头文件 `libelfin` 泄漏、升级 C++17 等） |

> 当前 `grep -rn "ptrace(" src/` 除了 `main.cpp` 的 `PTRACE_TRACEME`（spawn 子进程）之外，只命中 `target.cpp`。这是 Phase 1 的核心验收标准。

### 接下来的执行顺序（pwn 优先）

原路线是 2B → Phase 3 → Phase 4 → Phase 5。基于"日常 pwn"目标，Phase 2B–Phase 7 核心功能已按下面顺序完成：

1. **断点管理器（1–2 周，✅ 已完成）**
   - pending symbol：`break printf` 在 libc 加载前就能下，加载后自动解析
   - `info breakpoints` / `delete` / `disable` / `ignore` / `condition`，以及 `commands`（silent / printf / continue）
   - watchpoint（DR0–DR3 + `PTRACE_POKEUSER`）
   - internal 临时断点统一走管理器，替换现在的 `set_breakpoint_at_address(..., true)` 手工管理
   - 验收：启动时 `break printf` → `c` 自动命中；`info b` / `delete` / `condition` 可用；watchpoint 命中；现有 111 个用例全绿

2. **libdw + DWARF5（2–3 周，✅ 已完成）**
   - `debug_info` 接口；libdw 后端；line / function / type 查询
   - 去掉"必须 `-gdwarf-4`"的限制；有 libc debug info 时显示 libc 源码
   - CMake / CI 接 `libdw-dev`；保留 libelfin 作为过渡或对照
   - 验收：gcc 默认 DWARF5 目标源码级可用；`bt` / `list` / `variables` 不崩；现有测试全绿

3. **CFI 展开（3–4 周，✅ 已完成）**
   - `.eh_frame`（libdw 的 CFI 或 libunwind 过渡）；frame cache；inline frames
   - `bt` / `finish` / `next` 在 `-O2 -fomit-frame-pointer` 下可用
   - 验收：与 gdb 在 20 个语料上逐帧对齐；无帧指针的 `bt` 正确（已完成，111 个集成用例）

4. **类型 / 值 / 表达式（3–5 周，✅ 已完成）**
   - type graph、value、DWARF 位置求值、Pratt parser
   - `p` / `ptype` / `set`，条件断点已复用同一套表达式
   - 重写 `variables`，支持结构体 / 多维数组 / 指针 / 位域 / 匿名成员 / inline 局部变量 / `<optimized out>`
   - 验收：`p *ptr`、`p arr[1]`、`p s->next->val`、`p/x $rsp+8`、多维数组、位域读写与 inline 局部变量均已覆盖

5. **命令层、context 与 pwndbg 风格 UI（✅ 已完成）**
   - `command_registry`、`help`、linenoise Tab 补全、`~/.scdbg_history`、`~/.scdbginit`、`set`/`show`、`source`、`logging`
   - 停点自动 `context` 面板、全局语义配色、`REGISTERS` 望远镜与变化高亮、`EFLAGS` 解码、条件跳转预测

6. **glibc 堆视图与 `errno`（✅ 已完成，当前共 119 个集成用例）**
   - `heap` / `tcache` / `bins` / `vis`（`vis_heap_chunks`）与 `errno`

之后：Python 扩展、多线程支持以及架构清理（拆解 `debugger.cpp`、去除 `ext/libelfin` 依赖、升级 C++17）。ROP/gadget 与 checksec 扩展不内置，交给外部工具。

时间按每天 2–3 小时、单人估算；每阶段都要求 `ctest` + ASan 通过。

---

## 1. 先把"接近 gdb/pwndbg"变成可验收的目标

"接近"必须落到场景上，否则会无限膨胀。建议用下面 20 个场景作为总验收表，每个阶段都对照它打分。

### L1：能替代 gdb 完成日常调试

| # | 场景 |
|---|------|
| 1 | `scdbg --args ./prog a b`，`start` 停在 main |
| 2 | PIE + ASLR 开启时，`break func` / `break file:line` 正确命中 |
| 3 | `c` / `step` / `next` / `finish` 在 `-O0` 下行为正确 |
| 4 | `bt` 能穿过 `main → libc`，帧数、返回地址正确 |
| 5 | `info registers`、`x/16gx $rsp`、`p/x $rax+8` |
| 6 | `p *ptr`、`p arr[3]`、`p s.member`、`p node->next->val` |
| 7 | `watch *(int*)0x...` 在写入时停下 |
| 8 | `break foo if x == 3`、`ignore 1 5` |
| 9 | `commands 1` → `silent` / `printf` / `continue` |
| 10 | `info breakpoints`、`delete`、`disable` |
| 11 | `attach <pid>` 检查运行中的进程并 `detach` |
| 12 | SIGSEGV 停下，打印故障地址、寄存器、`bt`，可选择放行信号 |
| 13 | 没有 DWARF 的二进制：只显示地址也能工作，不崩 |
| 14 | DWARF5（gcc 默认）二进制完整可用 |
| 15 | 非 PIE、静态链接、stripped + 独立 debug 文件 |
| 16 | 多线程：`info threads`、`thread N`、每线程 `bt` |
| 17 | `--batch -ex '...' -- ./prog` 输出确定，可供 CI 断言 |

### L2：好用、可信、可扩展

| # | 场景 |
|---|------|
| 18 | `-O2 -fomit-frame-pointer` 下 `bt` / `finish` / `next` 仍正确（CFI 展开） |
| 19 | 停在任何地方自动打印 context：源码、寄存器、反汇编、栈、bt |
| 20 | `vmmap` / `telescope` / `nearpc` / `got` / `checksec` / `heap`（pwndbg 风格） |

> 一条经验：**不要以"功能数量"为目标，以这 20 个场景 100% 正确为目标。** gdb 的 90% 功能没人用，真正让人离不开它的是那 20 个动作在任意二进制上都对。

---

## 2. 现状诊断：六个断层

把上次 review 里的 bug 归因，会发现它们不是零散错误，而是六个缺失的抽象：

| 断层 | 现在的表现 | 根因 |
|------|-----------|------|
| **没有 target 抽象** | ptrace 调用散落在 debugger/breakpoint/stack 里；attach、core、远程都无从谈起 | 进程控制、内存、寄存器没有统一接口 |
| **没有地址空间/模块** | 一个全局 `m_load_address`；非 PIE 直接崩；libc 符号查不到 | 没有 `module`、`load bias` 概念 |
| **没有断点生命周期** | 临时断点手工 set/remove；重复下断点把 0xcc 写回代码；无 info/delete | 断点不是被管理的资源，而是一次性操作 |
| **没有帧抽象** | 所有展开靠 `rbp+8`；`-O1` 全废；inline 不可见 | 没有 unwinder，也没有 frame cache |
| **没有类型/值系统** | 变量只能打印 8 字节十六进制；结构体、数组、指针不可读 | 没有 `type` / `value` / 表达式求值 |
| **没有命令/事件层** | if-else 前缀匹配；`bt`/`vars` 失效；无 help/completion/脚本 | 命令不是注册表，停止不是事件 |

**重构的本质就是逐层补上这六个 seam，而不是把文件挪来挪去。** 每补一个，现有的一批 bug 会成片消失。

---

## 3. 目标架构

```
┌────────────────────────────────────────────────────────────────────┐
│  CLI / REPL    │  context 渲染  │  命令注册表  │  Python 绑定（后期） │
├────────────────────────────────────────────────────────────────────┤
│  session：inferior 状态机、线程表、stop_event 分发、配置            │
├────────────────────────────────────────────────────────────────────┤
│  breakpoints  │  unwinder  │  value/expr  │  symbol/type            │
├────────────────────────────────────────────────────────────────────┤
│  target（ptrace）  │  address_space（module 列表）  │  debug_info   │
├────────────────────────────────────────────────────────────────────┤
│  ELF/DWARF 后端（libdw）  │  disassembler（Capstone）  │  OS 接口    │
└────────────────────────────────────────────────────────────────────┘
```

依赖方向只能自上而下：

- `target` 不知道断点、不知道 UI；
- `address_space` 不知道命令；
- 命令层不直接调用 `ptrace`；
- 第三方类型（`dwarf::die`、`Dwarf_Die`）**不允许出现在公共头文件里**，全部藏在 `symtab/` 内部。

### 3.1 目录布局

```
minidbg/
├── CMakeLists.txt
├── docs/
│   ├── REFACTOR.md
│   └── adr/                     # 架构决策记录，每个选型一篇
├── include/minidbg/             # 公共头文件（可选，先与 src 同目录也行）
├── src/
│   ├── main.cpp                 # 只负责解析 --args/-ex/--batch 并启动 session
│   ├── cli/                     # repl、补全、帮助、颜色、配置
│   ├── core/                    # session、inferior、thread、stop_event、信号策略
│   ├── target/                  # target 接口、ptrace_target、寄存器/内存、区域
│   ├── symtab/                  # module、address_space、elf_image、debug_info、type、demangle
│   ├── unwind/                  # frame_id、frame_info、cfi_unwinder、prologue_unwinder
│   ├── value/                   # type、value、expr 词法/语法/求值、pretty printer
│   ├── breakpoints/             # breakpoint、location、manager、watchpoint
│   ├── commands/                # run/break/step/info/print/x/stack/...
│   ├── ui/                      # 源码列表、反汇编视图、telescope、context
│   └── script/                  # 后期：pybind11 绑定
├── tests/
│   ├── unit/                    # 纯函数测试
│   ├── integration/             # 脚本化会话 + golden 输出
│   └── programs/                # 测试目标：O0/O2、PIE/non-PIE、线程、fork、崩溃...
└── ext/                         # 只放确实要 vendor 的东西，不提交 .o/.so
```

---

## 4. 六个核心模型的接口草案

以下代码是设计草案（C++17；建议直接把标准升到 17，`optional`/`string_view` 会省很多事）。

### 4.1 target：所有 ptrace 的唯一入口

```cpp
namespace minidbg {

enum class resume_mode { cont, step_insn };

struct signal_delivery {
    int signo = 0;      // 0 表示不投递
    bool pass = false;  // true = 把原信号还给 inferior
};

struct stop_event {
    enum class kind {
        breakpoint, step, signal, exited, signalled,
        fork, vfork, clone, exec, syscall, unknown
    };
    kind type = kind::unknown;
    pid_t tid = 0;
    int signal = 0;             // 停止信号
    uintptr_t pc = 0;
    uintptr_t fault_addr = 0;   // SIGSEGV/SIGBUS 的 si_addr
    int exit_code = -1;
    int term_signal = 0;
    bool group_stop = false;    // 全停止模式
};

class target {
public:
    virtual ~target() = default;

    virtual result<std::vector<memory_region>> regions() = 0;

    virtual result<size_t> read_memory(uintptr_t addr, void *buf, size_t len) = 0;
    virtual result<size_t> write_memory(uintptr_t addr, const void *buf, size_t len) = 0;

    virtual result<uint64_t> read_register(reg_id id, thread_id tid) = 0;
    virtual result<void>     write_register(reg_id id, uint64_t value, thread_id tid) = 0;

    virtual result<void> resume(thread_id tid, resume_mode mode, signal_delivery sig) = 0;
    virtual result<stop_event> wait() = 0;
    virtual result<void> interrupt() = 0;

    virtual result<void> detach() = 0;
    virtual result<void> kill() = 0;
};

} // namespace minidbg
```

要点：

- `ptrace` 只允许出现在 `target/ptrace_target.cpp`，用 `grep -r ptrace src/` 应该只有这一个文件命中。
- 内存读写返回 `result`，**绝不把 `-1` 当数据**。`PEEKDATA` 前先 `errno = 0`。
- 用 `PTRACE_GETREGSET`（`NT_PRSTATUS`）而不是 `GETREGS`，为多架构留路。
- `PTRACE_SETOPTIONS`：至少 `PTRACE_O_EXITKILL`；后续加 `TRACECLONE/TRACEFORK/TRACEEXEC`。
- `wait()` 内部处理 `WIFEXITED/WIFSIGNALED/WIFSTOPPED`，把 `PTRACE_EVENT_*` 映射成 `stop_event`。**退出是事件，不是异常。**

### 4.2 address_space：模块与 load bias

```cpp
struct module {
    std::string path;          // /proc/pid/maps 里的真实路径
    uintptr_t   load_bias = 0; // ET_DYN: maps.start - file_offset；ET_EXEC: 0
    std::unique_ptr<elf_image>  elf;
    std::unique_ptr<debug_info> dwarf;   // 懒加载

    bool contains(uintptr_t runtime_addr) const;
    uintptr_t relocate(uint64_t link_addr) const { return load_bias + link_addr; }
    uint64_t  unrelocate(uintptr_t runtime_addr) const { return runtime_addr - load_bias; }
};

class address_space {
public:
    void refresh();                          // 重新读 /proc/pid/maps
    module *find(uintptr_t addr);
    module *find_by_name(std::string_view name);
    const std::vector<std::unique_ptr<module>> &modules() const;

    result<symbol> lookup_symbol(std::string_view name);      // 跨模块
    result<line_entry> lookup_line(uintptr_t addr);           // 地址 → 文件:行
};
```

关键算法（替换现在 [debugger.cpp](../src/debugger.cpp) 里"取 maps 第一行"的做法）：

```text
load_bias = (elf.type == ET_DYN) ? (mapping.start - mapping.file_offset) : 0;
```

用 **路径匹配** 找程序自身的 mapping，而不是第一行。这样 PIE、非 PIE、静态链接、ASLR 全部正确，README 里"请用 setarch -R"就可以删掉。

断点位置建议存 `{module*, link_addr}`，插入时算 `relocate()`。这样重启、ASLR、dlopen 都不会让断点漂移。

### 4.3 breakpoint / location：断点是被管理的资源

```cpp
struct bp_location {
    uintptr_t addr = 0;   // 运行时地址
    uint8_t   saved = 0;  // 原始字节
    bool      inserted = false;
};

struct breakpoint {
    int  number = 0;
    bool enabled = true;
    bool internal = false;      // step_over / finish 的临时断点
    int  ignore_count = 0;
    int  hit_count = 0;
    std::string condition;      // 先用表达式 AST，后期再解析

    std::vector<bp_location> locations;
    std::vector<command>     commands;   // silent / printf / continue
};

class breakpoint_manager {
public:
    breakpoint &create(std::vector<uintptr_t> addrs, bool internal = false);
    void remove(int number);
    void enable(int number, bool);

    void insert_all(target &);   // resume 前
    void remove_all(target &);   // stop 后

    struct hit { breakpoint *bp; bp_location *loc; };
    std::optional<hit> check_stop(target &, const stop_event &);

    void print_info() const;     // info breakpoints
};
```

这个模型一次解决四件事：

1. 重复地址：创建时先查已有 location，不再重复写 0xcc。
2. `step_over` / `finish`：用 `internal` 断点，不再到处 `set_breakpoint_at_address(..., true)`。
3. `ignore` / `condition` / `commands`：字段天然存在。
4. `info`/`delete`/`disable`：管理器持有全部状态。

**核心不变量：resume 前 `insert_all()`，stop 后 `remove_all()`。** 目标进程运行期间，内存里不应该残留调试器插入的 0xcc（除非用户显式要求）。

### 4.4 frame / unwinder：不再假设 rbp

```cpp
struct frame_id {
    uintptr_t sp = 0;
    uintptr_t pc = 0;
    bool operator==(const frame_id &) const;
};

struct frame_info {
    frame_id id;
    uintptr_t cfa = 0;
    uintptr_t caller_sp = 0;
    uintptr_t return_addr = 0;

    const symbol *func = nullptr;
    bool inlined = false;
    std::vector<inline_frame> inline_chain;

    result<value> evaluate(const std::string &expr);  // 后期
};

class unwinder {
public:
    virtual ~unwinder() = default;
    virtual bool applies(const frame_id &) const = 0;
    virtual result<frame_info> next(const frame_id &, target &, address_space &) = 0;
};

std::vector<frame_info> backtrace(target &, address_space &, thread_id);
```

展开策略（按优先级）：

1. **DWARF CFI（`.eh_frame`）** —— `-O2`、`-fomit-frame-pointer` 唯一可靠的路。
2. **prologue 分析** —— 没有 FDE 时猜测 push/mov rbp。
3. **rbp 链** —— 最后的兜底，保留现有逻辑。

实现捷径：先用 **libunwind**（MIT）通过自定义 `accessors` 展开被 ptrace 停住的进程，把 `bt`/`finish` 跑通；再决定是否自己写 CFI。libunwind 不负责 inline 帧，inline 仍要读 DWARF（后期）。

同时修掉一个耦合点：`DW_AT_frame_base = DW_OP_call_frame_cfa` 时，变量地址依赖 CFI 算出的 CFA。**unwinder 不做好，`variables` 就不可能对**。

### 4.5 type / value / expression：pwndbg 的一切都建在这上面

```cpp
enum class type_kind { base, pointer, reference, array, struct_, union_, enum_, typedef_, function_ };

struct type {
    type_kind kind;
    std::string name;          // demangle 后
    size_t size = 0;
    std::vector<field> fields; // struct/union
    type *target = nullptr;    // pointer/array/typedef
    uint64_t count = 0;        // array
};

struct value {
    type *ty = nullptr;
    enum class location { memory, reg, immediate, optimized_out } loc;
    uintptr_t addr = 0;
    reg_id reg = reg_id::invalid;
    std::vector<uint8_t> bytes;
    bool lvalue = false;
};

result<value> evaluate(expr_ast &, frame_info &, target &, address_space &);
```

实现顺序：

1. 读 `DW_AT_type` 链，建立类型图（typedef → pointer → base/struct）。
2. 用 libdw 的 `dwarf_getlocation_addr` 取位置表达式（它已经处理 location list 和 PC 选择）。
3. 自己实现表达式求值栈（`DW_OP_fbreg`、`breg*`、`deref`、`const`、`piece`、`call_frame_cfa`）。
4. 写一个 Pratt parser 处理 C 风格表达式：字面量、标识符、`+ - * /`、`[]`、`.`、`->`、`*`、`&`、cast。
5. 最后才是 pretty printer（STL、链表、glibc 结构）。

这一步做完，`variables`、`frames` 的 locals、`print`、`watch` 的表达式、断点条件全部复用同一套代码。

### 4.6 command registry / session / events

```cpp
struct command_context {
    session &s;
    std::vector<std::string> args;
};

using command_fn = std::function<result<void>(command_context &)>;

struct command_spec {
    std::string name;
    std::vector<std::string> aliases;   // 显式别名，不做前缀猜测
    std::string usage;
    std::string help;
};

class command_registry {
public:
    void add(command_spec spec, command_fn fn);
    result<void> dispatch(std::string_view line);
    std::vector<std::string> complete(std::string_view prefix, size_t cursor);
};
```

`session` 持有 `target`、`inferior`、`address_space`、`breakpoint_manager`、`frame_cache`、配置，并负责：

```cpp
result<void> session::resume(thread_id, resume_mode);
void session::on_stop(const stop_event &);   // 分发事件 → context 渲染 / 用户命令
```

事件钩子（`on_stop` / `on_continue` / `on_exit`）是 context 显示、日志、Python 脚本的共同入口。pwndbg 的"停下来自动打印一堆东西"就是挂在这里。

---

## 5. 技术选型（含理由与许可证）

| 领域 | 候选 | 建议 | 理由 |
|------|------|------|------|
| ELF / DWARF | libelfin（现状） | **淘汰** | 不支持 DWARF5，已停更，懒解析异常还会穿透 |
| | **elfutils libdw** | **首选** | DWARF5 + CFI + location list + inline + 行表 + `dwfl` 模块/调试文件查找，功能最全；libs 为 GPLv2+/LGPLv3+ |
| | libdwarf | 备选 | DWARF5 完整，LGPL-2.1，许可证比 libdw 宽松；C API 稍繁琐 |
| | LLVM DebugInfoDWARF | 不推荐 | Apache-2.0 很好，但要把 LLVM 拖进来，体积/ABI 成本高 |
| | 自研解析器 | 学习项目可选 | 完全可控、无许可证问题，但 DWARF5 + CFI + 类型系统是数月工作量，会挤占调试器本身 |
| 栈展开 | libunwind | 过渡首选 | MIT，可通过自定义 accessor 展开被调试进程，快速把 CFI 跑通 |
| 反汇编 | Capstone | 首选 | BSD-3，API 简单，x86-64 足够 |
| 行编辑 | linenoise（现状）/ replxx | replxx 或保留 linenoise | 需要补全/UTF-8；readline 是 GPLv3，谨慎 |
| 测试 | Catch2 / GoogleTest + Python | Catch2 + Python harness | 集成测试比单元测试更重要 |
| 构建 | CMake + pkg-config/FetchContent | 保留 CMake | 不 vendor 预编译 `.so`；`find_package` 或 `pkg_check_modules` |
| Python | pybind11 | 后期 | pwndbg 的扩展性来自 Python；但 API 设计比绑定本身更难 |
| C++ 标准 | C++17 | 升级 | `optional`/`string_view`/`variant` 直接减少样板 |
| 错误模型 | `result<T>` + 命令边界兜底 | 必备 | 用户输入和 ptrace 失败都不能变成 `terminate` |

> **许可证提醒**：如果这个项目打算用 MIT 发布并静态分发二进制，LGPLv3 的 libdw 需要谨慎（动态链接 + 允许重链接通常可接受）。libdwarf 的 LGPL-2.1 更宽松。建议在 `docs/adr/0001-dwarf-backend.md` 里把选择写清楚。
>
> 当前已落地的依赖策略（Capstone、libdw/libdwarf 计划、构建开关、许可证）见 [DEPENDENCIES.md](DEPENDENCIES.md)。

---

## 6. 迁移路线：九个阶段

原则：**每个阶段都能独立合并、都有测试、都不破坏现有命令。** 不搞长期分支，不做一次性的 big-bang rewrite。代码量只有 ~2.5k 行，可以"保留 CLI 外观 + 重写内核"，但一定要让旧二进制和新二进制并行到功能对齐。

### Phase 0：稳定化与测试骨架（3–5 天）

- 修上次 review 的 P0：空行越界、重复断点、退出状态、ptrace 检查、DWARF5 兜底、load bias、输入解析、Ctrl-C。
- 新增 `--batch -ex CMD ... -- ./prog`（gdb 同款），这是所有自动化测试的基础。
- `tests/programs/` + `tests/integration/`（Python 驱动 `subprocess`，断言输出）。
- CMake 加 `-Wall -Wextra`（自己的代码 `-Werror`）、ASan/UBSan 选项。
- GitHub Actions：build + ctest + sanitizer 矩阵。

**DoD**：对任意乱输入不崩溃；`--batch` 可跑通 break/step/bt；CI 绿。

### Phase 1：target + session + 生命周期（1 周）✅ 已完成

- 新建 `target/`，把 ptrace 全部收进去；`stop_event` 替换 `wait_for_signal`。
- `inferior` 状态机（running/stopped/exited）；`run/start/attach/detach/kill/quit`。
- 正确传递信号（`signal_delivery`），实现 `handle SIGSEGV stop print pass` 的雏形。
- Ctrl-C：SIGINT handler → `kill(pid, SIGSTOP)` → 回到提示符；可选转发给 inferior。
- `PTRACE_O_EXITKILL`，调试器退出时清理 inferior。

**DoD**：程序退出后所有命令都有清晰提示；attach/detach 正常；ASan 无未初始化读。

> 实际完成情况：`target` / `stop_event` / `ptrace_target` 已落地；`--attach` / `detach` / `signal` 已实现；35 个集成测试覆盖 spawn、attach、信号、退出和 pwn 命令。
>
> **pwn essentials（已完成）**：`x` 内存查看、`search`、`got` / `plt`、`checksec`、Capstone `nearpc` / `disassemble` / `x/i`。剩余属于后续里程碑：heap / bins、attach 命令化（运行时切换 target）。ROP/gadget、checksec 扩展不内置。
>
> 依赖策略见 [DEPENDENCIES.md](DEPENDENCIES.md)：Capstone 已接入（系统库优先 + FetchContent 固定版本 + 无库降级），libelfin 将在 Phase 2 替换为 libdw / libdwarf。

### Phase 2：address_space + DWARF5（1–2 周）✅ 已完成

**Phase 2A 已完成**：`module` / `address_space`、每模块 load bias、跨模块 `symbolize` / `lookup_symbol` / `break <func>`；`bt` 已能显示 libc 符号。
**Phase 2B 已完成**：`debug_info` 接口 + libdw 后端，替换 libelfin。

- `module` / `address_space`，按"路径 + offset"算 load bias，刷新 maps。
- 用 `debug_info` 接口替换 libelfin；先接 libdw，支持 DWARF5、懒解析、独立 debug 文件（`.gnu_debuglink` / build-id）。
- 符号查找分两层：ELF minimal symbols（stripped/libc 也能用）+ DWARF full symbols。
- `info sharedlibrary`、`info line`、`list`、`symbol`、C++ demangle。

**DoD**：默认 gcc 编译（DWARF5）目标全功能可用；ASLR 开启时 `break main` 不需要 `setarch -R`；`bt` 能显示 libc 帧（至少符号级）。

### Phase 3：breakpoint manager（1 周）✅ 已完成

- 断点/位置模型、insert/remove 不变量、重复地址保护。
- `info breakpoints`、`delete`、`disable/enable`、`ignore`、`condition`、`commands`（`silent`/`printf`/`continue`）。
- `step_over` / `finish` 改用 internal 断点；过滤 `end_sequence` / `!is_stmt`。
- 可选：硬件断点 / watchpoint（DR0–DR3、DR7、`PTRACE_POKEUSER`）。

**DoD**：重复 `break main` 安全；`next` 不再报"命中断点"；条件断点可用；watchpoint 能抓写越界。

### Phase 4：CFI 展开（2–3 周）✅ 已完成

- `unwinder` 接口 + frame cache；先接 libunwind，再视需要自写 `.eh_frame`。
- `bt` / `finish` / `step_over` / `frames` 全部改用它；删除 rbp 假设。
- inline 帧：读 `DW_TAG_inlined_subroutine`，`bt` 里显示 `inline_func in caller`。
- 用 `DW_AT_frame_base` 计算变量地址，替换硬编码 `rbp+16`。

**DoD**：`-O2 -fomit-frame-pointer` 下 `bt` 与 gdb 逐帧一致（20 个测试程序的语料对比）；`finish` 在任意帧可用。

### Phase 5：类型、值与表达式（2–4 周）✅ 已完成

- 类型图 + `value` + DWARF 位置求值 + 表达式 parser。
- `print`、`ptype`、`x/<n><fmt><size>`、`set var`。
- 重写 `variables` / `frames` 的 locals；支持 `<optimized out>`、作用域过滤、location list。
- 初期不做 inferior function call（`call` 需要 dummy frame 和 ABI 处理，单独里程碑）。

**DoD**：能打印 int/指针/数组/结构体/链表；`p ((struct task*)p)->next->val` 可用；`-O2` 下变量缺失时显示 `<optimized out>` 而不是乱值。

### Phase 6：命令层与上下文（1–2 周）✅ 已完成

- 命令注册表、显式别名、子命令、`help`、补全（命令/符号/文件）。
- `set` / `show`、初始化文件 `~/.scdbginit`（兼容 `~/.minidbginit`）、历史持久化。
- 停止时自动 context：源码、寄存器、反汇编、栈、bt；可配置 section 开关与颜色。
- 提示符显示状态（`(minidbg) [stopped]`），日志（`set logging`）。

**DoD**：20 个场景用最少输入完成；context 可开关；`help` 覆盖所有命令。

### Phase 7：pwndbg 风格命令 + Python（3–6 周）🟡 pwn 与 glibc 堆已完成，Python 待做

先做不依赖 glibc 内部结构的：

- `vmmap`、`telescope`、`nearpc`、`hexdump/search`、`got`、`plt`、`canary`、`errno`。
- `checksec` 已有最小实现，不再扩展；ROP/gadget 不内置。

再做 Python：

```python
# 目标 API 草图
class Inferior:  pid, threads, memory, registers, modules
class Memory:    read(addr, n), write(addr, data), string(addr), u64(addr)
class Value:     cast(type), dereference(), field(name), index(i)
class Command:   name, aliases, help, handler
dbg.commands.register(Command(...))
dbg.events.stop += on_stop
```

最后做堆（glibc 版本敏感，留到最后）：

- `heap`、`bins`、`vis_heap_chunks`、`tcache`、`arena`。
- 依赖 libc 调试符号 + 版本探测 + 硬编码 offset 兜底（pwndbg 也是这么干的）。

**DoD**：能对一个 pwn 题完成断 malloc → 看堆布局 → 查看 tcache/bins → 用外部工具（checksec/ROPgadget/ropper）完成剩余流程。

### Phase 8：进阶（长期，按兴趣挑）

- 多线程 all-stop / non-stop、`info threads`。
- `follow-fork-mode`、`catch syscall/fork/exec`。
- 独立 inferior TTY（`set inferior-tty`）、作业控制（`tcsetpgrp`）。
- core dump（`core_target`，读 `NT_PRSTATUS` / `NT_FILE`）——也是很好的离线测试入口。
- remote gdb protocol（RSP）——能让你用 gdb 前端连自己的 stub。
- ARM64 支持（target + register 描述 + 断点指令）。

---

## 7. 测试与工程质量

调试器的测试比一般项目难，因为行为依赖进程状态。分层做：

**单元测试**：`split`/参数解析、LEB128、行表查找、地址重定位、类型解析、表达式 parser。纯函数，最快。

**集成测试**：`--batch` + 脚本化会话 + golden 输出。

```bash
./build/minidbg --batch \
  -ex 'break main' -ex 'run' -ex 'bt' -ex 'p argc' \
  -- ./tests/programs/hello
```

断言关键行，而不是整段输出（地址随机）。配合 `set disable-randomization on` 或按 `0x[0-9a-f]+` 正则归一化。

**差分测试**：同一程序分别用 gdb 和 minidbg 跑 `bt` / `info registers` / `x/8gx $rsp`，比较语义。这是查展开和寄存器错误最有效的方法。

**模糊测试**：对 DWARF/ELF 读取器跑 libFuzzer（喂损坏的 `.debug_info`），确保不会崩。你现在解析器是手写的，更需要。

**CI 矩阵**：

```
gcc × clang × Debug/Release
DWARF4 × DWARF5
-O0 × -O2 × -O2 -fomit-frame-pointer
PIE × non-PIE × static
ASLR on × off
ASan/UBSan × 普通
```

**工程规约**（写进 CONTRIBUTING）：

1. `ptrace` 只出现在 `target/ptrace_target.cpp`。
2. 任何系统调用/target 操作都必须检查返回值。
3. 命令层禁止裸 `std::stoi/stol`，统一 `parse_number`。
4. 所有地址输出带 `0x`，统一 `hex()`。
5. 每个命令必须有 usage，错误以 `error:` 开头并给提示。
6. 不允许异常穿透 REPL；命令边界统一兜底。
7. 不允许未初始化成员；能用 `{}` 就用。
8. 公共头文件不暴露 libdw/libelfin 类型。

---

## 8. 风险与取舍

| 风险 | 应对 |
|------|------|
| **范围失控**（gdb 是近 40 年工程） | 用第 1 节的 20 个场景卡住范围；L2 完成就停 |
| **DWARF 后端选型锁死** | `debug_info` 接口隔离；ADR 记录理由；libdw/libdwarf 可替换 |
| **LGPL 与发布方式冲突** | 动态链接 + 声明；或换 libdwarf；或自研 |
| **优化代码**（inline、tail call、信号帧） | CFI + inline 帧 + `<optimized out>`；先保证不崩，再求全对 |
| **多线程/fork 语义复杂** | 先单线程 all-stop；`thread_id` 从第一天就进接口 |
| **TTY/信号/作业控制** | 单独里程碑；用交互式程序（vim/less）做验收 |
| **Python API 设计过大** | 先只暴露 `inferior/memory/registers/value/commands/events` 六个对象 |
| **glibc 堆随版本变化** | 版本探测 + 调试符号优先 + offset 兜底；单独模块，不污染核心 |
| **单人时间** | L1 约 1–2 个月（每天 2–3 小时），L2 约 3–6 个月；按阶段交付，不追求一次到位 |

---

## 9. 第一批 10 个 PR（建议顺序）

1. `test: add --batch/-ex harness + CTest + CI + sanitizer`
2. `fix: P0 stability batch（空行/重复断点/退出/ptrace 检查/DWARF5 兜底）`
3. `refactor: extract target interface and ptrace_target`
4. `feat: stop_event + inferior state machine + run/start/attach/quit`
5. `refactor: module + address_space + load bias（修复非 PIE）`
6. `refactor: replace libelfin with debug_info interface + libdw backend（DWARF5）`
7. `feat: breakpoint manager + info/delete/condition + step_over via internal bps`
8. `feat: CFI unwinder + rewrite bt/finish/frames`
9. `feat: type/value/expression + print/ptype/x`
10. `refactor: command registry + context display + completion`

每个 PR 都附带至少一个集成测试。PR 3/4、5/6 可以合并，但不要超过两周不合并——长期分支是重构最大的敌人。

---

## 10. 参考资料

- GDB Internals：<https://sourceware.org/gdb/wiki/Internals>
- GDB Internals Manual：<https://sourceware.org/gdb/current/onlinedocs/gdb.html/Internals.html>
- pwndbg：<https://github.com/pwndbg/pwndbg>
- elfutils / libdw：<https://sourceware.org/elfutils/>
- libdwarf：<https://www.prevanders.net/dwarf.html>
- DWARF5 标准：<https://dwarfstd.org/doc/DWARF5.pdf>
- Capstone：<https://www.capstone-engine.org/>
- libunwind：<https://github.com/libunwind/libunwind>
- Writing a Linux Debugger（本项目的起点）：<https://blog.tartanllama.xyz/writing-a-linux-debugger-setup/>

---

## 附：现有文件处置表

| 现有文件 | 处置 |
|----------|------|
| `src/main.cpp` | 重写为 CLI 入口（`--args` / `--batch` / `-ex` / attach） |
| `src/debugger.cpp` | 拆分：session、命令、断点、源码视图；大部分重写 |
| `src/breakpoint.cpp` | 保留 INT3 读写逻辑，纳入 breakpoint manager |
| `src/registers.cpp` | 保留寄存器描述表，访问改走 target |
| `src/vmmap.cpp` | 保留 maps 解析，迁到 target/address_space |
| `src/symbol.cpp` | 迁到 symtab，补 demangle |
| `src/dwarf_util.cpp` | 保留 LEB128，补单元测试 |
| `src/variables.cpp` | 基于 value/type/expression 重写 |
| `src/stack.cpp` | 拆成 UI（telescope）与 unwind（frames）两部分 |
| `src/utils.cpp` | 拆成 parse/string 工具，补测试 |
| `ext/libelfin` | 通过 `debug_info` 接口替换；保留作参考，不再参与构建 |
| `ext/linenoise` | 可保留；需要补全/UTF-8 时换 replxx |
| `examples/` | 移到 `tests/programs/`，补 O2/线程/崩溃等语料 |
| `.clang-format` | 恢复；CI 加格式检查 |
