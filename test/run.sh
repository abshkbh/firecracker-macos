#!/bin/bash
# Runs every test in its own process, four at a time. With arguments, only the tests that match one.
cd "$(dirname "$0")"
mkdir -p ../build/tests
tests=$(grep -Ho '    def test_[a-z0-9_]*' test_*.py | sed 's/\.py:    def /./; s/test_firecracker\./&FirecrackerTest./; s/test_network\./&NetworkTest./')
[ $# = 0 ] || tests=$(echo "$tests" | grep -E "$(IFS='|'; echo "$*")")
echo "$tests" | xargs -P 4 -n 1 bash -c '
  log=../build/tests/$1
  python3 -m unittest $1 > $log 2>&1 && echo "ok   $1" && { grep "^  " $log; true; } && exit
  echo "FAIL $1"; tail -c 2500 $log; exit 1' _
