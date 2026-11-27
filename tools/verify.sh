#!/usr/bin/env bash
# W2 / L5：仓库自验入口（五门禁 + 引用实存性扫描 + CLI 冒烟）。
#
# 用法：bash tools/verify.sh
# 说明：快照门禁按「已提交」口径检查（gate 5d）；本地未提交的加法快照
#       应先用 `git diff --numstat -- <snapshots>` 做纯加法审阅后再提交。
# 退出码：0 = 全绿；1 = 有门禁失败；78 = 工具链缺失（SKIPPED，不计通过）。

set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

if ! command -v moon >/dev/null 2>&1; then
  echo "SKIPPED: moon toolchain not found (exit 78)"
  exit 78
fi

fail=0
step() {
  echo "[verify] $1"
  shift
  if "$@" >/dev/null 2>&1; then
    echo "  PASS"
  else
    echo "  FAIL"
    fail=$((fail + 1))
  fi
}

step "gate 1/5 moon check --deny-warn" moon check --deny-warn
step "gate 2/5 moon build" moon build
step "gate 3/5 moon test" moon test
step "gate 4/5 moon fmt --check" moon fmt --check

echo "[verify] gate 5/5 moon info + snapshot landed"
moon info >/dev/null 2>&1
snapshots="$(git ls-files '*.generated.mbti')"
if [ -z "$snapshots" ]; then
  echo "  FAIL: no generated snapshot tracked"
  fail=$((fail + 1))
elif git diff --quiet -- $snapshots; then
  echo "  PASS"
else
  echo "  FAIL: regenerated snapshot not committed (run moon info and commit it with the change)"
  fail=$((fail + 1))
fi

echo "[verify] reference existence scan"
missing=0
for ref in $(grep -rhoE 'docs/[A-Za-z0-9_./-]+\.md' \
  --include='*.mbt' --include='*.c' --include='*.h' --include='*.yml' \
  --include='*.sh' --include='*.md' . 2>/dev/null | sort -u); do
  if [ ! -f "$ref" ]; then
    echo "  FAIL: dangling reference $ref"
    missing=$((missing + 1))
  fi
done
if [ "$missing" -eq 0 ]; then
  echo "  PASS"
else
  fail=$((fail + missing))
fi

echo "[verify] CLI smoke"
if bash "$ROOT/tools/smoke-cli.sh"; then
  echo "  PASS"
else
  code=$?
  if [ "$code" -eq 78 ]; then
    echo "  SKIPPED (78)"
  else
    echo "  FAIL"
    fail=$((fail + 1))
  fi
fi

if [ "$fail" -ne 0 ]; then
  echo "[verify] FAILED ($fail)"
  exit 1
fi
echo "[verify] OK"
exit 0
