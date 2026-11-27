// W2 / L4：CLI 输出黄金（逐字节锁定格式；退出码矩阵见 cli_wbtest.mbt）。
// 格式化函数为纯函数，CLI 打印与测试共用同一实现，避免「测试断言与真实输出漂移」。

///|
/// 内部：黄金本行（与 stub 的 4 个模拟区间一一对应）。
fn golden_maps_lines() -> Array[String] {
  [
    "0x10000-0x11000 rw-p offset=0x0 dev=00:00 inode=0 path=[heap]", "0x20000-0x20100 r-xp offset=0x1000 dev=08:01 inode=8888 path=/sim/lib/libtracee.so",
    "0x30000-0x31000 r--s offset=0x0 dev=08:01 inode=8888 path=/sim/lib/libtracee.so",
    "0x7ffd4a5b0000-0x7ffd4a5b1000 rw-p offset=0x0 dev=00:00 inode=0 path=[stack]",
  ]
}

///|
/// L4 黄金：maps 逐行输出逐字节一致（字段顺序、hex 渲染、空缺 path 规则）。
test "w2 cli golden: maps lines byte-exact" {
  let t = @ptrace_lite.Target::attach(4242)
  let regions = t.maps()
  t.detach()
  let expected = golden_maps_lines()
  assert_eq(regions.length(), expected.length())
  for i in 0..<regions.length() {
    assert_eq(format_maps_line(regions[i]), expected[i])
  }
  assert_eq(
    format_maps_header(4242, regions.length()),
    "maps pid=4242 regions=4",
  )
}

///|
/// L4 黄金：attach / detach / read / write / step 输出行逐字节一致。
test "w2 cli golden: command output lines byte-exact" {
  assert_eq(
    format_attach(4242, @ptrace_lite.TargetState::Attached),
    "attach pid=4242 state=Attached",
  )
  assert_eq(format_detach(4242), "detach pid=4242")
  assert_eq(
    format_read(4242, 0x10000UL, b"ABCD"),
    "read pid=4242 address=0x10000 length=4 hex=41 42 43 44",
  )
  assert_eq(
    format_write(4242, 0x10010UL, b"AB"),
    "write pid=4242 address=0x10010 bytes=2 hex=41 42",
  )
  assert_eq(
    format_step(4242, @ptrace_lite.TargetState::Stepping),
    "step pid=4242 state=Stepping",
  )
}

///|
/// L4 黄金：帮助文本逐字节冻结（变更即破坏契约，须同步更新本黄金与测试文档 §7）。
test "w2 cli golden: help text byte-exact" {
  let expected = join_lines([
    "ptrace-cli —— ptrace_lite 轻量进程控制 CLI（桌面 stub 后端）",
    "", "用法:", "  ptrace-cli <command> <pid> [args]", "  ptrace-cli --help",
    "", "命令:", "  attach <pid>               attach 并打印状态，随后 detach",
    "  maps <pid>                 attach 后打印 /proc/<pid>/maps 区间，随后 detach",
    "  read <pid> <addr> <len>    attach 后读取内存（addr 十六进制，len 十进制），随后 detach",
    "  write <pid> <addr> <hex>   attach 后写入十六进制字节（如 4142 / 41 42），随后 detach",
    "  step <pid>                 attach 后单步一次并打印状态，随后 detach",
    "", "退出码: 0=成功 1=运行失败（PtraceError） 2=用法错误", "平台: 桌面 stub 后端仅模拟 pid 4242；真实 libc ptrace / process_vm_* / waitpid",
    "      转发与 Linux/Android 设备实测留待非 Windows 平台 [仍需实测]（E5）",
  ])
  assert_eq(usage_text(), expected)
}
