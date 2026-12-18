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
mkdir -p "$LAB/tool/regtest/wallets"
# Sestovi deliberately exposes -chain=regtest, not Bitcoin's -regtest alias.
# Record the standalone utility separately; its failure must not suppress
# independent regression and daemon qualification in an already isolated lab.
if "$BIN/sestovi-wallet" -version > "$EVID/wallet-tool-version.txt" 2>&1 &&
   "$BIN/sestovi-wallet" -chain=regtest "-datadir=$LAB/tool" -wallet=tool-only create > "$EVID/wallet-tool-create.txt" 2>&1 &&
   "$BIN/sestovi-wallet" -chain=regtest "-datadir=$LAB/tool" -wallet=tool-only info > "$EVID/wallet-tool-info.txt" 2>&1
then
 echo "PASS: standalone wallet utility startup, synthetic create and info" | tee "$EVID/wallet-tool-result.txt"
else
 echo "FAIL: standalone wallet utility; see individual logs" | tee "$EVID/wallet-tool-result.txt"
 failed=1
fi
: > "$EVID/regressions.tsv"
for case in \
 native_cpu_mining_tests/opt_in_and_continuous_transition \
 native_cpu_mining_tests/fatal_template_error_stops_session \
 native_cpu_mining_tests/stake_qualification_policy \
 native_mainnet_mining_gate_tests/default_disabled_and_unsynchronised_rejected \
 asveru_wire_tests/zeus_provisional_headers_retry \
 headers_sync_chainwork_tests \
 native_cpu_mining_tests/accelerated_harder_target_reference_parity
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
if timeout --signal=TERM --kill-after=30s 1800 python3 -u "$ORCH/regtest.py" "$LAB" "$BIN" "$EVID"
then
 echo "PASS: targeted synthetic regtest campaign"
else
 failed=1
 echo "FAIL: targeted synthetic regtest campaign"
fi
exit "$failed"
