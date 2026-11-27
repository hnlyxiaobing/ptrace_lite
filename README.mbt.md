# hnlyxiaobing/ptrace_lite

提供进程 attach、内存读写与 `/proc` 解析的中性接口。默认构建使用桌面 stub；真实 libc 转发源码已入库，但 Linux 编译与设备链路尚未实测。

本包是独立发布单元。完整说明（能力边界、公开 API、依赖、验证、风险与未决）见本仓库 `README.md`；公开签名以 `pkg.generated.mbti` 为准。

许可：Apache-2.0。
