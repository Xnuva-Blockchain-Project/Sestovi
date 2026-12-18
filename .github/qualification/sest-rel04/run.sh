#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
ulimit -c 0
LAB=$1
BIN=$2
EVID=$3
ORCH=$4
cd "$LAB"
test "$(ip -o link show | wc -l)" -eq 1
test -z "$(ip route show)"
test -z "$(ip -6 route show)"
test "$(id -u)" -ne 0
printf '%s\n' 'PASS: disposable unprivileged process; only loopback interface; no IPv4 or IPv6 route' | tee "$EVID/isolation.txt"
(cd "$BIN" && sha256sum -c "$EVID/binaries.sha256")
failed=0
printf '%s\n' 'Carried forward: prior 50306646719 wallet tool startup, Shield RPC dispatch, stake gate, mainnet gate, Zeus retry, header sync and RandomX parity; historical replay/migration/Shield remain accepted. Not rerun.' > "$EVID/carried-forward.txt"
: > "$EVID/regressions.tsv"
for case in \
 native_cpu_mining_tests/opt_in_and_continuous_transition \
 native_cpu_mining_tests/fatal_template_error_stops_session \
 rpc_tests/sestovi_coinstake_rpc_value_accounting
do
 name="${case//\//_}"
 echo "=== $case ==="
 if timeout 900 "$BIN/test_bitcoin" --run_test="$case" --report_level=detailed --log_level=test_suite > "$EVID/$name.log" 2>&1
 then
   printf 'PASS\t%s\n' "$case" | tee -a "$EVID/regressions.tsv"
 else
   rc=$?
   printf 'FAIL(%s)\t%s\n' "$rc" "$case" | tee -a "$EVID/regressions.tsv"
   failed=1
 fi
 tail -n 12 "$EVID/$name.log"
done
if timeout --signal=TERM --kill-after=30s 2400 env PYTHONPATH="${BIN%/build/bin}/sestovi-core/test/functional" python3 -u "$ORCH/regtest.py" "$LAB" "$BIN" "$EVID"
then
 echo "PASS: targeted synthetic regtest campaign"
else
 failed=1
 echo "FAIL: targeted synthetic regtest campaign"
fi
exit "$failed"
