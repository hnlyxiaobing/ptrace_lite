// W6 / L0+L1：`parse_maps_limited` 有界入口（纯加法 API，复用黄金语料注册点）。
//
// 断言：非法上限、行数边界 ±1、行末换行不计数、与旧入口逐字节一致、
// 大文本 fail-closed 不部分返回。旧 `parse_maps` 语义冻结不变。

///|
/// 内部：三行合法 maps 文本（用于行数边界）。
fn three_line_maps() -> String {
  "00010000-00011000 rw-p 00000000 00:00 0 [a]\n" +
  "00020000-00021000 rw-p 00000000 00:00 0 [b]\n" +
  "00030000-00031000 rw-p 00000000 00:00 0 [c]\n"
}

///|
/// T-W6-1：非法上限（≤0）报 `MapsParseFailed(0, "invalid line limit")`。
test "w6: limited parser rejects non-positive limit" {
  let zero = expect_ptrace_error(() => {
    ignore(parse_maps_limited(three_line_maps(), 0))
  })
  assert_true(zero is PtraceError::MapsParseFailed(0, _))
  let neg = expect_ptrace_error(() => {
    ignore(parse_maps_limited(three_line_maps(), -1))
  })
  assert_true(neg is PtraceError::MapsParseFailed(0, _))
}

///|
/// T-W6-1：边界行数 ±1 —— 等于行数通过，少一行在 limit+1 行报错，多一仍通过。
test "w6: limited parser boundary lines" {
  let text = three_line_maps()
  let exact = parse_maps_limited(text, 3)
  assert_eq(exact.length(), 3)
  let loose = parse_maps_limited(text, 4)
  assert_eq(loose.length(), 3)
  let over = expect_ptrace_error(() => ignore(parse_maps_limited(text, 2)))
  assert_true(over is PtraceError::MapsParseFailed(3, _))
  // 行末换行产生的末尾空段不计入行数
  let with_newline = parse_maps_limited(text, 3)
  assert_eq(maps_signature(with_newline), maps_signature(exact))
}

///|
/// T-W6-2：与旧 `parse_maps` 在既有黄金语料上输出逐字节一致（防火墙律）。
test "w6: limited parser matches legacy parser on corpus" {
  for case in golden_maps_corpus() {
    let text = case.1
    let legacy = parse_maps(text)
    let limited = parse_maps_limited(text, 1000)
    assert_eq(maps_signature(legacy), maps_signature(limited))
  }
}

///|
/// T-W6-4：大文本超限 fail-closed —— 在 `limit+1` 行报错且不返回部分结果。
test "w6: limited parser fail-closed on large input" {
  let mut text = ""
  for i in 0..<2000 {
    let base = 0x10000 + i * 0x1000
    let end = base + 0x1000
    text = text +
      "\{base.to_string(radix=16)}-\{end.to_string(radix=16)} rw-p 00000000 00:00 0 [bulk]\n"
  }
  let e = expect_ptrace_error(() => ignore(parse_maps_limited(text, 100)))
  assert_true(e is PtraceError::MapsParseFailed(101, _))
  // 无上限时同一文本可解析（证明拒绝来自上限而非文本畸形）
  let all = parse_maps_limited(text, 2000)
  assert_eq(all.length(), 2000)
}
