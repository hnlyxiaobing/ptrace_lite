// W2 / L2：确定性黄金语料与可复用性质 harness（纯逻辑，桌面 stub 可跑）。
//
// 语料 provenance：全部为测试内嵌字面量（程序化构造，无磁盘文件），
// 登记见 docs/2026-11-17-test-system-design.md §3。
// 新语料只需在 golden_maps_corpus() 追加一行；后续工作包（W6 有界入口）
// 复用同一注册点，保证「能力 + 对应测试 + 一行注册」同批落地。

///|
/// 内部：maps 黄金语料（名称、正文、期望区间数）。单一注册点。
fn golden_maps_corpus() -> Array[(String, String, Int32)] {
  let cases : Array[(String, String, Int32)] = [
    (
      "regular",
      "00010000-00011000 rw-p 00000000 00:00 0 [heap]\n" +
      "00020000-00020100 r-xp 00001000 08:01 8888 /sim/lib/libtracee.so\n" +
      "00030000-00031000 r--s 00000000 08:01 8888 /sim/lib/libtracee.so\n" +
      "7ffd4a5b0000-7ffd4a5b1000 rw-p 00000000 00:00 0 [stack]\n",
      4,
    ),
    (
      "spaces-in-path", "00010000-00011000 rw-p 00000000 00:00 0 /tmp/with space/file.so\n",
      1,
    ),
    (
      "crlf",
      "00010000-00011000 rw-p 00000000 00:00 0 [heap]\r\n" +
      "00020000-00020100 r-xp 00001000 08:01 8888 /sim/code.so\r\n",
      2,
    ),
    (
      "unsorted",
      "00020000-00020100 r-xp 00001000 08:01 8888 /sim/code.so\n" +
      "00010000-00011000 rw-p 00000000 00:00 0 [heap]\n",
      2,
    ),
    (
      "android-dev", "00100000-00102000 rw-p 00000000 103:0c 4096 /dev/ashmem/dalvik-heap\n",
      1,
    ),
    ("no-trailing-newline", "00010000-00011000 rw-p 00000000 00:00 0", 1),
    ("anonymous", "00010000-00011000 rw-p 00000000 00:00 0\n", 1),
  ]
  cases
}

///|
/// 内部：区间列表的稳定签名（用于幂等/等价断言，不依赖 Debug 输出格式）。
fn maps_signature(regions : Array[MemoryRegion]) -> String {
  let mut s = ""
  for i in 0..<regions.length() {
    let r = regions[i]
    if i > 0 {
      s = s + "|"
    }
    let path = match r.path {
      Some(p) => p
      None => "<anon>"
    }
    s = s +
      "\{r.start}:\{r.end}:\{r.protection.read}:\{r.protection.write}:\{r.protection.execute}:\{r.protection.private}:\{r.offset}:\{r.device}:\{r.inode}:\{path}"
  }
  s
}

///|
/// L2 黄金：语料逐条解析 → 区间数符合预期、幂等、升序、字段自洽。
test "w2 golden: maps corpus parses deterministically" {
  for case in golden_maps_corpus() {
    let (_, text, expected_count) = case
    let first = parse_maps(text)
    let second = parse_maps(text)
    assert_eq(first.length(), expected_count)
    assert_eq(maps_signature(first), maps_signature(second))
    let mut prev_start = 0UL
    for r in first {
      assert_true(r.start < r.end)
      assert_true(r.start >= prev_start)
      prev_start = r.start
    }
  }
}

///|
/// L2 黄金：关键字段保真（空格路径 / CRLF / 排序 / Android 设备号 / 匿名映射）。
test "w2 golden: key field fidelity" {
  let cases = golden_maps_corpus()
  // 空格路径不被截断
  let spaced = parse_maps(cases[1].1)
  assert_eq(spaced[0].path, Some("/tmp/with space/file.so"))
  // CRLF 行尾被裁剪，不进入 path
  let crlf = parse_maps(cases[2].1)
  assert_eq(crlf[0].path, Some("[heap]"))
  assert_eq(crlf[1].path, Some("/sim/code.so"))
  assert_eq(crlf[1].device, "08:01")
  // 乱序输入按 (start,end) 升序输出
  let unsorted = parse_maps(cases[3].1)
  assert_eq(unsorted[0].start, 0x10000UL)
  assert_eq(unsorted[1].start, 0x20000UL)
  // Android dev 原文保留（hex:hex）
  let android = parse_maps(cases[4].1)
  assert_eq(android[0].device, "103:0c")
  assert_eq(android[0].inode, 4096)
  // 匿名映射 path = None
  let anon = parse_maps(cases[6].1)
  assert_true(anon[0].path is None)
}

///|
/// L1 截断扫描：每个语料的全部前缀只允许 `MapsParseFailed`，不得 panic / 挂起。
test "w2 property: prefix scan only yields declared errors" {
  for case in golden_maps_corpus() {
    let text = case.1
    for cut in 0..<=text.length() {
      let prefix = text[0:cut].to_owned()
      try {
        let _ = parse_maps(prefix)
      } catch {
        e =>
          if !(e is PtraceError::MapsParseFailed(_, _)) {
            fail("prefix scan raised non-declared error")
          }
      }
    }
  }
}

///|
/// L1 变异扫描：固定种子随机替换字符（1000 变异体），只允许声明错误。
test "w2 property: mutation scan stays fail-closed" {
  let seeds = golden_maps_corpus()
  let alphabet : Array[String] = ["X", "0", " ", "\n", "-", "z", ":"]
  let mut pseudo = 12345
  let mut checks = 0
  for round in 0..<1000 {
    let (_, text, _) = seeds[round % seeds.length()]
    if text.length() == 0 {
      continue
    }
    pseudo = (pseudo * 31 + 7) % 1000003
    let pos = pseudo % text.length()
    let replacement = alphabet[pseudo % alphabet.length()]
    let mutant = (text[0:pos] + replacement + text[pos + 1:]).to_owned()
    try {
      let _ = parse_maps(mutant)
    } catch {
      e =>
        if !(e is PtraceError::MapsParseFailed(_, _)) {
          fail("mutation scan raised non-declared error")
        }
    }
    checks = checks + 1
  }
  assert_eq(checks, 1000)
}

///|
/// L1 分段恒等式：跨页/对齐/零长度/上限边界，覆盖且不跨页。
test "w2 property: access plan identities" {
  let requests : Array[(Address, Int32)] = [
    (0x1000UL, 1),
    (0x1FFFUL, 1),
    (0x1FFEUL, 2),
    (0x1000UL, 0x1000),
    (0x1FFFUL, 0x1005),
    (0UL, 0x2000),
    (0x10FF8UL, 0x18),
  ]
  for req in requests {
    let (address, length) = req
    let plan = plan_access(AccessKind::Read, address, length, 4096)
    assert_plan_covers(plan, address, length, 4096)
    // 写方向计划与读方向逐段一致（方向只影响错误构造）
    let wplan = plan_access(AccessKind::Write, address, length, 4096)
    assert_eq(plan.segments.length(), wplan.segments.length())
    for i in 0..<plan.segments.length() {
      assert_eq(plan.segments[i].address, wplan.segments[i].address)
      assert_eq(plan.segments[i].length, wplan.segments[i].length)
      assert_eq(plan.segments[i].offset, wplan.segments[i].offset)
    }
  }
}

///|
/// 内部：经 `MemoryView` trait 读取（验证双入口一致）。
fn[T : MemoryView] read_via_memory_view(
  v : T,
  address : Address,
  length : Int32,
) -> Bytes raise PtraceError {
  v.read_bytes(address, length)
}

///|
/// L1 双入口一致：`Target::read_bytes` 与其 `MemoryView` 实现逐字节相等。
test "w2 property: MemoryView and Target read agree" {
  let t = Target::attach(4242)
  let direct = t.read_bytes(0x10000UL, 8)
  let via_trait = read_via_memory_view(t, 0x10000UL, 8)
  assert_eq(direct, via_trait)
  assert_eq(direct, b"ABCDEFGH")
  t.detach()
}

///|
/// L1 状态律：step ⇒ Stepping；detach ⇒ Detached；Detached 下读写/单步拒绝。
test "w2 property: state transition laws" {
  let t = Target::attach(4242)
  t.step()
  assert_true(t.state() is TargetState::Stepping)
  t.detach()
  assert_true(t.state() is TargetState::Detached)
  assert_true(
    expect_ptrace_error(() => ignore(t.read_bytes(0x10000UL, 1)))
    is PtraceError::NotAttached(4242),
  )
  assert_true(
    expect_ptrace_error(() => t.write_bytes(0x10000UL, b"A"))
    is PtraceError::NotAttached(4242),
  )
  assert_true(
    expect_ptrace_error(() => t.step()) is PtraceError::NotAttached(4242),
  )
  assert_true(
    expect_ptrace_error(() => t.detach()) is PtraceError::NotAttached(4242),
  )
}
