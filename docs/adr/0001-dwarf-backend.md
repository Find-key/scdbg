# ADR 0001：libdw 作为 DWARF 后端

状态：已实施（2026-11-29）。

采用系统 elfutils libdw / libdwfl，通过 pkg-config 动态链接。其 DWARF2–5、行表、位置列表及标准独立调试文件查找覆盖本阶段需求，也为后续 CFI 提供接口。libelfin 只保留 ELF reader，旧 DWARF reader 不再编译或链接。

`debug_info` 采用 PIMPL，公开 source_line/function_info/debug_variable 等纯数据。命令与变量显示层不接触 libdw 类型；今后可替换为 libdwarf 后端。

elfutils 库声明 LGPLv3+ / GPLv2+ 双许可；本项目使用系统动态库，不将该依赖改称 MIT。分发仍需遵守所选许可；当前不新增项目整体许可证。

本阶段不实现完整 CFI、类型图或 C 表达式。变量不支持的位置明确报告不可用，不把失败的数据当成有效值。无调试信息的 ELF 保留原有符号与地址模式。
