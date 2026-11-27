// W2 / L2+L5：errno × 操作矩阵与 12 变体触发簿记（纯逻辑，桌面可跑）。
//
// 矩阵把 `classify_errno` 在 7 类操作 × 12 个 errno 值上的映射逐格锁定；
// 簿记用例保证 12 个错误变体每个都有至少一条直接变体断言（缺一即红）。

///|
/// 内部：错误变体标签（12 变体全覆盖）。
fn ptrace_error_tag(e : PtraceError) -> String {
  match e {
    PtraceError::AttachDenied(_, _) => "AttachDenied"
    PtraceError::DetachFailed(_, _) => "DetachFailed"
    PtraceError::NotAttached(_) => "NotAttached"
    PtraceError::AlreadyAttached(_) => "AlreadyAttached"
    PtraceError::ProcessNotFound(_) => "ProcessNotFound"
    PtraceError::MapsParseFailed(_, _) => "MapsParseFailed"
    PtraceError::ReadFailed(_, _, _) => "ReadFailed"
    PtraceError::WriteFailed(_, _, _) => "WriteFailed"
    PtraceError::StepFailed(_, _) => "StepFailed"
    PtraceError::ThreadEnumerateFailed(_, _) => "ThreadEnumerateFailed"
    PtraceError::UnsupportedKernel(_) => "UnsupportedKernel"
    PtraceError::SelinuxDenied(_) => "SelinuxDenied"
  }
}

///|
/// 内部：矩阵期望标签。op_code：0 attach / 1 detach / 2 step / 3 proc /
/// 4 thread / 5 read / 6 write。
fn expected_errno_tag(op_code : Int32, errno : Int32) -> String {
  let gone = errno == ERRNO_SRCH || errno == ERRNO_NOENT
  match op_code {
    0 =>
      if gone || errno == ERRNO_CHLD {
        "ProcessNotFound"
      } else if errno == ERRNO_PERM || errno == ERRNO_ACCES {
        "AttachDenied"
      } else if errno == ERRNO_BUSY {
        "AlreadyAttached"
      } else if errno == ERRNO_NOSYS {
        "UnsupportedKernel"
      } else {
        "AttachDenied"
      }
    1 =>
      if gone || errno == ERRNO_CHLD {
        "ProcessNotFound"
      } else {
        "DetachFailed"
      }
    2 =>
      if gone || errno == ERRNO_CHLD {
        "ProcessNotFound"
      } else if errno == ERRNO_NOSYS {
        "UnsupportedKernel"
      } else {
        "StepFailed"
      }
    3 =>
      if gone {
        "ProcessNotFound"
      } else if errno == ERRNO_PERM || errno == ERRNO_ACCES {
        "AttachDenied"
      } else if errno == ERRNO_IO || errno == ERRNO_NOSYS {
        "UnsupportedKernel"
      } else {
        "AttachDenied"
      }
    4 =>
      if gone {
        "ProcessNotFound"
      } else if errno == ERRNO_PERM || errno == ERRNO_ACCES {
        "ThreadEnumerateFailed"
      } else if errno == ERRNO_IO || errno == ERRNO_NOSYS {
        "UnsupportedKernel"
      } else {
        "ThreadEnumerateFailed"
      }
    5 => if gone { "ProcessNotFound" } else { "ReadFailed" }
    6 => if gone { "ProcessNotFound" } else { "WriteFailed" }
    _ => "unreachable"
  }
}

///|
/// L2 矩阵：7 类操作 × 12 个 errno 值，逐格断言变体分类。
test "w2 matrix: errno by operation" {
  let ops : Array[(Int32, SyscallOp)] = [
    (0, SyscallOp::Attach),
    (1, SyscallOp::Detach),
    (2, SyscallOp::Step),
    (3, SyscallOp::ProcText),
    (4, SyscallOp::ThreadEnum),
    (5, SyscallOp::ReadMem(0x1000UL, 4)),
    (6, SyscallOp::WriteMem(0x2000UL, 8)),
  ]
  let errnos : Array[Int32] = [
    ERRNO_PERM,
    ERRNO_NOENT,
    ERRNO_SRCH,
    ERRNO_INTR,
    ERRNO_IO,
    ERRNO_CHLD,
    ERRNO_ACCES,
    ERRNO_FAULT,
    ERRNO_BUSY,
    ERRNO_INVAL,
    ERRNO_NOSYS,
    999,
  ]
  let mut checked = 0
  for entry in ops {
    let (op_code, op) = entry
    for errno in errnos {
      let actual = ptrace_error_tag(classify_errno(op, errno, 42, "matrix"))
      assert_eq(actual, expected_errno_tag(op_code, errno))
      checked = checked + 1
    }
  }
  assert_eq(checked, 84)
}

///|
/// L5 簿记：12 个错误变体各至少一条直接断言（缺一即红，不靠间接覆盖）。
test "w2 ledger: all 12 error variants are directly triggered" {
  let tags : Array[String] = []
  // AttachDenied / SelinuxDenied / UnsupportedKernel / ProcessNotFound / AlreadyAttached
  let e1 = expect_ptrace_error(() => ignore(Target::attach(7003)))
  tags.push(ptrace_error_tag(e1))
  let e2 = expect_ptrace_error(() => ignore(Target::attach(7001)))
  tags.push(ptrace_error_tag(e2))
  let e3 = expect_ptrace_error(() => ignore(Target::attach(7002)))
  tags.push(ptrace_error_tag(e3))
  let e4 = expect_ptrace_error(() => ignore(Target::attach(999999)))
  tags.push(ptrace_error_tag(e4))
  let t = Target::attach(4242)
  let e5 = expect_ptrace_error(() => ignore(Target::attach(4242)))
  tags.push(ptrace_error_tag(e5))
  // NotAttached（释放后读写）+ DetachFailed（释放失败分类）
  t.detach()
  let e6 = expect_ptrace_error(() => ignore(t.read_bytes(0x10000UL, 1)))
  tags.push(ptrace_error_tag(e6))
  tags.push(ptrace_error_tag(detach_error_from_status(42, -1005, "detach")))
  // MapsParseFailed
  let e8 = expect_ptrace_error(() => ignore(parse_maps("bogus line")))
  tags.push(ptrace_error_tag(e8))
  // ReadFailed / WriteFailed
  let t2 = Target::attach(4242)
  let e9 = expect_ptrace_error(() => ignore(t2.read_bytes(0x500000UL, 4)))
  tags.push(ptrace_error_tag(e9))
  let e10 = expect_ptrace_error(() => t2.write_bytes(0x20000UL, b"A"))
  tags.push(ptrace_error_tag(e10))
  t2.detach()
  // StepFailed
  tags.push(ptrace_error_tag(step_error_from_status(42, -1001, "step")))
  // ThreadEnumerateFailed
  tags.push(
    ptrace_error_tag(
      classify_errno(SyscallOp::ThreadEnum, ERRNO_ACCES, 42, "thread"),
    ),
  )
  let expected : Array[String] = [
    "AttachDenied", "SelinuxDenied", "UnsupportedKernel", "ProcessNotFound", "AlreadyAttached",
    "NotAttached", "DetachFailed", "MapsParseFailed", "ReadFailed", "WriteFailed",
    "StepFailed", "ThreadEnumerateFailed",
  ]
  assert_eq(tags.length(), 12)
  for want in expected {
    assert_true(tags.contains(want))
  }
}
