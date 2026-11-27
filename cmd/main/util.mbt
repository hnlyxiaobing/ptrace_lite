///|
/// ptrace-cli 内部辅助：帮助文本拼接、十六进制渲染、权限位渲染。
/// 只依赖 `moonbitlang/core` 与 `ptrace_lite` 公开 API。

///|
/// 文本行拼接（`\n` 分隔，帮助文本用）。
fn join_lines(lines : Array[String]) -> String {
  let mut s = ""
  let mut first = true
  for line in lines {
    if first {
      first = false
    } else {
      s = s + "\n"
    }
    s = s + line
  }
  s
}

///|
/// `Bytes` 渲染为小写十六进制（空格分隔），供 `read` 输出。
fn bytes_hex(data : Bytes) -> String {
  let mut s = ""
  for i in 0..<data.length() {
    if i > 0 {
      s = s + " "
    }
    s = s + data[i].to_hex()
  }
  s
}

///|
/// maps 权限位渲染为 `rwxp` / `r--s` 形式（与 `/proc/<pid>/maps` 同构）。
fn protection_string(p : @ptrace_lite.MemoryProtection) -> String {
  let r = if p.read { "r" } else { "-" }
  let w = if p.write { "w" } else { "-" }
  let x = if p.execute { "x" } else { "-" }
  let s = if p.private { "p" } else { "s" }
  r + w + x + s
}

///|
/// 状态机文本名（CLI 输出用）。
fn state_name(s : @ptrace_lite.TargetState) -> String {
  match s {
    @ptrace_lite.TargetState::Detached => "Detached"
    @ptrace_lite.TargetState::Attached => "Attached"
    @ptrace_lite.TargetState::Stepping => "Stepping"
    @ptrace_lite.TargetState::Failed => "Failed"
  }
}

///|
/// 输出行格式化（纯函数，供 CLI 打印与黄金测试共用；格式冻结，变更即破坏契约）。
fn format_attach(
  pid : @ptrace_lite.Pid,
  state : @ptrace_lite.TargetState,
) -> String {
  "attach pid=\{pid} state=\{state_name(state)}"
}

///|
fn format_detach(pid : @ptrace_lite.Pid) -> String {
  "detach pid=\{pid}"
}

///|
fn format_maps_header(pid : @ptrace_lite.Pid, count : Int32) -> String {
  "maps pid=\{pid} regions=\{count}"
}

///|
fn format_maps_line(r : @ptrace_lite.MemoryRegion) -> String {
  let path = match r.path {
    Some(p) => p
    None => ""
  }
  "0x\{r.start.to_string(radix=16)}-0x\{r.end.to_string(radix=16)} \{protection_string(r.protection)} offset=0x\{r.offset.to_string(radix=16)} dev=\{r.device} inode=\{r.inode} path=\{path}"
}

///|
fn format_read(
  pid : @ptrace_lite.Pid,
  address : @ptrace_lite.Address,
  bytes : Bytes,
) -> String {
  "read pid=\{pid} address=0x\{address.to_string(radix=16)} length=\{bytes.length()} hex=\{bytes_hex(bytes)}"
}

///|
fn format_write(
  pid : @ptrace_lite.Pid,
  address : @ptrace_lite.Address,
  data : Bytes,
) -> String {
  "write pid=\{pid} address=0x\{address.to_string(radix=16)} bytes=\{data.length()} hex=\{bytes_hex(data)}"
}

///|
fn format_step(
  pid : @ptrace_lite.Pid,
  state : @ptrace_lite.TargetState,
) -> String {
  "step pid=\{pid} state=\{state_name(state)}"
}
