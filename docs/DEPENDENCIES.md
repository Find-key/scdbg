# 外部依赖策略

> 状态：2026-11
>
> 目标：依赖可替换、可离线构建、许可证清晰，不让某个库的短板锁死架构。

## 原则

1. **系统库优先**：先 `find_path` / `find_library`；找不到再用 `FetchContent` 下载**固定 tag**；最后才走内置降级路径。
2. **不在仓库提交编译产物**：`.a` / `.so` / `.o` 不进 git，`ext/` 只放确实需要 vendor 的源码。
3. **每个依赖记录**：用途、版本、许可证、替换计划。
4. **第三方类型不越过接口**：`target`、`symtab`/`debug_info` 的内部类型不暴露给命令层。
5. **可选依赖必须有降级**：没有 Capstone 也能构建，只是 `x/i` / `nearpc` 退化为原始字节。

## 当前依赖

| 依赖 | 版本 | 许可证 | 用途 | 策略 |
|------|------|--------|------|------|
| [libelfin](https://github.com/TartanLlama/libelfin) | vendored（旧版） | MIT | 仅 ELF | 保留 ELF reader；旧 DWARF reader 不再构建/链接 |
| [linenoise](https://github.com/antirez/linenoise) | vendored（1.x） | BSD-2 | 行编辑、历史 | 保留；需要 UTF-8/补全时换 replxx（BSD-3） |
| [Capstone](https://www.capstone-engine.org/) | 4.x / 5.x | BSD-3 | x86-64 反汇编 | **已接入**；系统库优先，否则 FetchContent 固定 5.0.3；可关闭 |
| elfutils libdw / libdwfl | 系统（0.190+，如 Ubuntu 24.04 为 0.190） | LGPLv3+ / GPLv2+ 双许可 | DWARF2–5 / 独立调试文件 | 必需，通过 pkg-config libdw 动态链接 |
| Python 3 | 系统 | PSF | 集成测试 | 仅测试需要，可跳过 |

## 计划替换 / 新增

| 方向 | 候选 | 说明 |
|------|------|------|
| DWARF5 / CFI / inline | **elfutils libdw**（GPLv2+ / LGPLv3+） | Phase 2B 已完成 DWARF 后端接入；Phase 4 已接入 `.eh_frame`/`.debug_frame`、信号帧和 inline 链 |
| 栈展开过渡 | **libunwind**（MIT） | Phase 4 已直接使用 libdwfl 完成 CFI 展开，不再需要 libunwind |
| 脚本扩展 | **pybind11**（BSD-3） | Phase 7 左右；先设计稳定 API，不急着绑定 |
| 行编辑升级 | **replxx**（BSD-3） | 需要 UTF-8 / 更好的补全时替换 linenoise |
| 测试框架 | Catch2（BSL-1.0）/ GoogleTest（BSD-3） | 当前自带轻量 harness 够用；引入参数化/夹具时再换 |

## 为什么不继续用 libelfin

- 只支持 DWARF ≤ 4；gcc 11+ 默认 DWARF5，解析会直接抛 `format_error`。
- 上游长期不更新，懒解析导致的异常很难在构造函数里兜住。
- 已覆盖 CFI、location list、inline frame；类型图和通用表达式仍由项目自身实现。

Phase 2A 用它完成 module/address_space 与共享库符号解析；Phase 2B 已通过 `debug_info` 接口将 DWARF 部分替换为 libdw，ELF reader 保留。

## 为什么选 Capstone

- BSD-3，许可证友好；x86-64 覆盖完整；C API 简单；仍在维护。
- 备选：
  - Zydis（MIT）：更现代，但 API/构建更重。
  - LLVM MC：需要拖入 LLVM，体积和 ABI 成本高。
  - libopcodes（binutils）：GPL，且没有稳定公共头。
  - udis86：停止维护。

## 构建开关

```bash
# 默认：系统 Capstone -> FetchContent 5.0.3
cmake -B build

# 完全离线 / 不要 Capstone（走原始字节降级）
cmake -B build -DMINIDBG_WITH_CAPSTONE=OFF

# 只用系统库，不允许联网
cmake -B build -DMINIDBG_FETCH_CAPSTONE=OFF

# 指定非标准前缀
cmake -B build \
  -DCAPSTONE_INCLUDE_DIR=/path/to/include \
  -DCAPSTONE_LIBRARY=/path/to/libcapstone.a
```

## 许可证注意事项

- **Capstone**：BSD-3-Clause；分发二进制时保留版权与许可声明。CI 使用 Ubuntu 的 `libcapstone-dev`（4.x），本地/FetchContent 使用 5.0.x；`cs_*` API 在两者间兼容。
- **libdw**：库为 GPLv2+ / LGPLv3+；动态链接通常可接受，静态分发要谨慎。
- **libdwarf**：LGPL-2.1；比 libdw 更适合宽松分发。
- **libelfin / linenoise**：MIT / BSD-2，均已随仓库提供许可证。
- 项目本身目前没有 `LICENSE`；发布前建议确定一个（MIT / Apache-2.0），并补 `THIRD_PARTY_NOTICES`。

Phase 2B 已选择 libdw，Phase 4 的 CFI 也直接使用 libdwfl；细节见 [ADR 0001](adr/0001-dwarf-backend.md)。安装：`sudo apt-get install libdw-dev libelf-dev pkg-config`。不通过 FetchContent 构建 libdw；缺少开发包时 CMake 给出依赖错误。集成测试额外安装 `gdb`（CFI 对照）与 binutils（`nm`/`objcopy`/`strip`），它们不是运行时依赖。
