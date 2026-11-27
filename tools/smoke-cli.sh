#!/usr/bin/env bash
# W4 / L4：CLI 场景冒烟（仓库自包含）。
#
# 断言：退出码 0/1/2 契约 + stdout 逐字节黄金。
# 计数纪律：PASS/FAIL/SKIPPED 分列；缺少 native 构建产物时整体 SKIPPED（退出码 78），
# 绝不把 SKIPPED 计入通过。
#
# 用法：bash tools/smoke-cli.sh

set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

if ! command -v moon >/dev/null 2>&1 && [ -z "${CLI_BIN:-}" ]; then
  echo "SKIPPED: moon toolchain not found (exit 78)"
  exit 78
fi

BIN=""
if [ -n "${CLI_BIN:-}" ]; then
  # 本地等价入口：直接指定已构建的 CLI 二进制（不经过 moon，避免构建日志干扰）。
  if [ -x "$CLI_BIN" ]; then BIN="$CLI_BIN"; fi
else
  echo "[smoke] moon build --target native"
  if ! moon build --target native >/dev/null 2>&1; then
    echo "FAIL: moon build --target native"
    exit 1
  fi
  for cand in \
    "_build/native/debug/build/cmd/main/main.exe" \
    "_build/native/debug/build/cmd/main/main"; do
    if [ -x "$cand" ]; then BIN="$cand"; break; fi
  done
fi
if [ -z "$BIN" ]; then
  echo "SKIPPED: native CLI binary not found (exit 78)"
  exit 78
fi

pass=0
fail=0
TMP="$(mktemp -d)" || exit 1
trap 'rm -rf "$TMP"' EXIT

# check <名称> <期望退出码> <期望 stdout> <参数...>
check() {
  name="$1"; want_code="$2"; want_out="$3"; shift 3
  # Windows 控制台输出 CRLF；先落盘再统一去掉 \r（Linux CI 上为恒等变换），
  # 保证退出码取的是 CLI 自身而非管道末端。
  "$BIN" "$@" >"$TMP/out" 2>"$TMP/err"
  code=$?
  out="$(tr -d '\r' <"$TMP/out")"
  if [ "$code" -ne "$want_code" ]; then
    echo "FAIL [$name]: exit=$code want=$want_code"
    sed 's/^/  stderr| /' "$TMP/err"
    fail=$((fail + 1))
    return
  fi
  if [ "$out" != "$want_out" ]; then
    echo "FAIL [$name]: stdout mismatch"
    printf '%s\n' "$out" | sed 's/^/  actual| /'
    printf '%s\n' "$want_out" | sed 's/^/  want  | /'
    fail=$((fail + 1))
    return
  fi
  pass=$((pass + 1))
}

HELP='ptrace-cli —— ptrace_lite 轻量进程控制 CLI（桌面 stub 后端）

用法:
  ptrace-cli <command> <pid> [args]
  ptrace-cli --help

命令:
  attach <pid>               attach 并打印状态，随后 detach
  maps <pid>                 attach 后打印 /proc/<pid>/maps 区间，随后 detach
  read <pid> <addr> <len>    attach 后读取内存（addr 十六进制，len 十进制），随后 detach
  write <pid> <addr> <hex>   attach 后写入十六进制字节（如 4142 / 41 42），随后 detach
  step <pid>                 attach 后单步一次并打印状态，随后 detach

退出码: 0=成功 1=运行失败（PtraceError） 2=用法错误
平台: 桌面 stub 后端仅模拟 pid 4242；真实 libc ptrace / process_vm_* / waitpid
      转发与 Linux/Android 设备实测留待非 Windows 平台 [仍需实测]（E5）'

MAPS='maps pid=4242 regions=4
0x10000-0x11000 rw-p offset=0x0 dev=00:00 inode=0 path=[heap]
0x20000-0x20100 r-xp offset=0x1000 dev=08:01 inode=8888 path=/sim/lib/libtracee.so
0x30000-0x31000 r--s offset=0x0 dev=08:01 inode=8888 path=/sim/lib/libtracee.so
0x7ffd4a5b0000-0x7ffd4a5b1000 rw-p offset=0x0 dev=00:00 inode=0 path=[stack]'

# 成功路径（0）
check "help" 0 "$HELP" --help
check "attach" 0 'attach pid=4242 state=Attached
detach pid=4242' attach 4242
check "maps" 0 "$MAPS" maps 4242
check "read" 0 'read pid=4242 address=0x10000 length=4 hex=41 42 43 44' read 4242 0x10000 4
check "write" 0 'write pid=4242 address=0x10010 bytes=2 hex=41 42' write 4242 0x10010 4142
check "step" 0 'step pid=4242 state=Stepping' step 4242

# 用法错误（2）
check "missing-command" 2 '' 
check "unknown-command" 2 '' bogus
check "missing-arg" 2 '' attach
check "bad-pid" 2 '' attach abc

# 运行失败（1）
check "attach-missing-pid" 1 '' attach 999999
check "maps-missing-pid" 1 '' maps 999999
check "read-out-of-range" 1 '' read 4242 0x500000 4
check "write-readonly" 1 '' write 4242 0x20000 41

# 失败后恢复：无句柄泄漏
check "recover-after-failures" 0 'attach pid=4242 state=Attached
detach pid=4242' attach 4242

echo "[smoke] passed=$pass failed=$fail skipped=0"
if [ "$fail" -ne 0 ]; then
  exit 1
fi
exit 0
