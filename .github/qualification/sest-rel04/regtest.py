#!/usr/bin/env python3
"""SEST-REL-04 regtest-only synthetic staking and harmless Shield RPC dispatch."""
import hashlib
import json
import os
import secrets
import signal
import stat
import subprocess
import sys
import time
from decimal import Decimal
from pathlib import Path

lab, binary, evidence = map(Path, sys.argv[1:])
data = lab / "data"
reg = data / "regtest"
reg.mkdir(parents=True)
(reg / "SESTOVI_LOCAL_QUALIFICATION_ONLY").touch()
conf = data / "sestovi.conf"
conf.touch()
port = 18443
genesis = "00000197072768a59596da0ad6579421bc820ad3a2a8056647705812f3bb4fb0"
results = []
daemon = None

def check(label, condition):
    if not condition:
        print("FAIL:", label, flush=True)
        raise AssertionError(label)
    print("PASS:", label, flush=True)
    results.append(label)

class RPCError(RuntimeError):
    pass

def rpc(method, *args, wallet=None, timeout=900, expected_error=None):
    cmd = [str(binary / "sestovi-cli"), "-chain=regtest", f"-datadir={data}",
           f"-conf={conf}", "-rpcconnect=127.0.0.1", f"-rpcport={port}"]
    if wallet:
        cmd.append("-rpcwallet=" + wallet)
    cmd += [method] + [arg if isinstance(arg, str) else json.dumps(arg, separators=(",", ":")) for arg in args]
    proc = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
    if expected_error is not None:
        check(f"{method} dispatched and safely refused", proc.returncode != 0 and expected_error in proc.stderr)
        return None
    if proc.returncode != 0:
        # Never emit descriptor/key-bearing RPC arguments or error payloads.
        if method not in {"importdescriptors", "getdescriptorinfo", "deriveaddresses"}:
            print(f"{method} RPC error:", proc.stderr.strip()[:300], flush=True)
        raise RPCError(method)
    raw = proc.stdout.strip()
    if not raw:
        return None
    try:
        return json.loads(raw, parse_float=Decimal)
    except json.JSONDecodeError:
        return raw

def wait_for(predicate, seconds, label):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(0.25)
    raise AssertionError(label)

def base58check(payload):
    raw = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    n = int.from_bytes(raw, "big")
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    out = ""
    while n:
        n, rem = divmod(n, 58)
        out = alphabet[rem] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + out

def mine(n, address):
    start = rpc("getblockcount")
    hashes = rpc("generatetoaddress", n, address, 10000000)
    check(f"mined {n} synthetic PoW blocks", len(hashes) == n and rpc("getblockcount") == start + n)
    return hashes

def terminate(_signum, _frame):
    raise KeyboardInterrupt("qualification interrupted")

signal.signal(signal.SIGTERM, terminate)
try:
    # Refuse to launch unless the namespace is already loopback only.
    links = subprocess.check_output(["ip", "-o", "link", "show"], text=True).splitlines()
    check("OS namespace contains loopback only", len(links) == 1 and ": lo:" in links[0])
    check("no IPv4/IPv6 route", not subprocess.check_output(["ip", "route", "show"], text=True).strip()
          and not subprocess.check_output(["ip", "-6", "route", "show"], text=True).strip())
    opts = ["-chain=regtest", f"-datadir={data}", f"-conf={conf}", "-server=1",
            "-networkactive=0", "-listen=0", "-listenonion=0", "-dnsseed=0",
            "-fixedseeds=0", "-discover=0", "-natpmp=0", "-i2pacceptincoming=0",
            "-privatebroadcast=0", "-enablemainnetmining=0", "-recoverstalemainnettip=0",
            "-disablewallet=0", "-maxconnections=0", "-assumevalid=0",
            "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", f"-rpcport={port}",
            "-printtoconsole=1"]
    with (lab / "daemon-console.log").open("w") as log:
        daemon = subprocess.Popen([str(binary / "sestovid"), *opts], stdout=log, stderr=log)
    def ready():
        if daemon.poll() is not None:
            raise RuntimeError(f"daemon exited {daemon.returncode}")
        try:
            return rpc("getblockchaininfo", timeout=10).get("chain") == "regtest"
        except RPCError:
            return False
    wait_for(ready, 120, "daemon RPC startup")
    check("pinned regtest genesis and empty synthetic chain",
          rpc("getblockhash", 0) == genesis and rpc("getblockcount") == 0)
    network = rpc("getnetworkinfo")
    check("P2P disabled; no peers", not network["networkactive"] and network["connections"] == 0 and rpc("getpeerinfo") == [])
    cookie = reg / ".cookie"
    check("cookie authentication; no credential exposed", cookie.is_file() and stat.S_IMODE(cookie.stat().st_mode) == 0o600)
    sockets = subprocess.check_output(["ss", "-H", "-lnt"], text=True).splitlines()
    check("only IPv4 loopback RPC listener", bool(sockets) and all(x.split()[3] == f"127.0.0.1:{port}" for x in sockets))
    rpc("createwallet", "stake-lab", False, True)
    rpc("createwallet", "work-lab")
    for method in ("getquantumshieldaddress", "previewquantumshieldspend", "submitquantumshieldspend"):
        check("registered local Shield RPC: " + method, method in rpc("help", method, wallet="stake-lab"))
    rpc("getquantumshieldaddress", str(lab / "unused-backup.dat"), wallet="stake-lab",
        expected_error="Protected receiving unavailable")
    # Sestovi's pinned regtest secret-key prefix is 208, not Bitcoin's 239.
    # Use a fresh synthetic key only; combine P2PKH input and P2PK reward ownership.
    order = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    wif = base58check(bytes([208]) + (secrets.randbelow(order - 1) + 1).to_bytes(32, "big") + b"\x01")
    desc = "combo(" + wif + ")"
    checksum = rpc("getdescriptorinfo", desc)["checksum"]
    imported = rpc("importdescriptors", [{"desc": desc + "#" + checksum, "timestamp": "now", "active": False}], wallet="stake-lab")
    check("synthetic combo descriptor imported", len(imported) == 1 and imported[0]["success"])
    pkh = rpc("getdescriptorinfo", "pkh(" + wif + ")")["descriptor"]
    stake_address = rpc("deriveaddresses", pkh)[0]
    work_address = rpc("getnewaddress", "", "legacy", wallet="work-lab")
    del wif, desc
    check("staking source is wallet-owned legacy address", rpc("getaddressinfo", stake_address, wallet="stake-lab")["ismine"])
    rpc("setmocktime", int(time.time()))
    stake_funding_block = mine(1, stake_address)[0]
    funding = rpc("getblock", stake_funding_block, 2)["tx"][0]
    principal = funding["vout"][0]["value"]
    funding_id = funding["txid"]
    check("exact 40-coin synthetic principal", principal == Decimal("40"))
    check("immature principal is unavailable", rpc("getbalances", wallet="stake-lab")["mine"]["immature"] == principal
          and rpc("getbalance", wallet="stake-lab") == 0)
    check("selected wallet requested submission", rpc("startsestovistaking", wallet="stake-lab") == "submission-requested")
    rpc("mockscheduler", 16)
    wait_for(lambda: rpc("getsestovistakecheck", wallet="stake-lab") == "waiting-for-eligible-output",
             25, "ineligible stake status")
    check("immature wallet cannot submit a stake block", rpc("getblockcount") == 1)
    rpc("stopsestovistakecheck", wallet="stake-lab")
    mine(10, work_address)
    check("mature principal available", rpc("getbalance", wallet="stake-lab") == principal and not rpc("getblockchaininfo")["initialblockdownload"])
    check("selected wallet staking submission started", rpc("startsestovistaking", wallet="stake-lab") == "submission-requested")
    parent = rpc("getbestblockhash")
    start_height = rpc("getblockcount")
    now = max(int(time.time()), rpc("getblockheader", parent)["time"])
    accepted_status = None
    # Advance mocktime and scheduler only. NO block-generation RPC is called
    # while this producer is enabled. The only eligible principal is 40 coins.
    for slot in range(1, 65):
        rpc("setmocktime", ((now // 16) + slot + 1) * 16)
        rpc("mockscheduler", 16)
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline:
            accepted_status = rpc("getsestovistakecheck", wallet="stake-lab")
            if rpc("getblockcount") > start_height:
                break
            time.sleep(0.15)
        if rpc("getblockcount") > start_height:
            break
    rpc("stopsestovistakecheck", wallet="stake-lab")
    check("selected wallet submitted exactly one active stake block without generation RPC",
          rpc("getblockcount") == start_height + 1)
    block_hash = rpc("getbestblockhash")
    block = rpc("getblock", block_hash, 2)
    check("active stake block extends observed parent", block["previousblockhash"] == parent and len(block["tx"]) == 2)
    stake = block["tx"][1]
    check("stake consumes exact wallet principal", len(stake["vin"]) == 1 and
          stake["vin"][0]["txid"] == funding_id and stake["vin"][0]["vout"] == 0)
    check("zero coinstake marker and owned 54-coin reward output",
          len(stake["vout"]) == 2 and stake["vout"][0]["value"] == 0 and
          stake["vout"][1]["value"] == principal + Decimal("14"))
    stake_id = stake["txid"]
    value = stake["vout"][1]["value"]
    wallet_tx = rpc("gettransaction", stake_id, wallet="stake-lab")
    check("wallet records generated active coinstake", wallet_tx.get("coinstake") is True and
          wallet_tx.get("generated") is True and wallet_tx["blockhash"] == block_hash)
    check("principal consumed and reward UTXO recorded",
          rpc("gettxout", funding_id, 0) is None and rpc("gettxout", stake_id, 1)["value"] == value)
    check("principal plus reward immature after acceptance", rpc("getbalance", wallet="stake-lab") == 0
          and rpc("getbalances", wallet="stake-lab")["mine"]["immature"] == value)
    # Verify actual spendability without broadcasting or spending any output.
    raw = rpc("createrawtransaction", [{"txid": stake_id, "vout": 1}], {work_address: 53.99})
    signed = rpc("signrawtransactionwithwallet", raw, wallet="stake-lab")
    check("selected wallet can sign exact reward output", signed["complete"])
    check("immature reward spend refused", not rpc("testmempoolaccept", [signed["hex"]], 0)[0]["allowed"])
    mine(10, work_address)
    wallet_tx = rpc("gettransaction", stake_id, wallet="stake-lab")
    spendable = rpc("listunspent", 1, wallet="stake-lab")
    check("reward spendable after native ten-block maturity", wallet_tx["confirmations"] == 11
          and rpc("getbalance", wallet="stake-lab") == value
          and any(u["txid"] == stake_id and u["vout"] == 1 and u["amount"] == value and u["solvable"] for u in spendable))
    check("mature reward spend accepted by mempool dry run",
          rpc("testmempoolaccept", [signed["hex"]], 0)[0]["allowed"])
    check("isolation preserved after qualification", rpc("getpeerinfo") == [] and not rpc("getnetworkinfo")["networkactive"])
    (evidence / "synthetic-stake-summary.json").write_text(json.dumps({
        "scope": "synthetic isolated regtest; no production activation or live peers",
        "genesis": genesis, "stake_height": start_height + 1, "producer_status_observed": accepted_status,
        "principal_coins": str(principal), "reward_coins": str(value-principal),
        "mature_credit_coins": str(value), "confirmations": wallet_tx["confirmations"],
        "checks": results}, indent=2) + "\n")
finally:
    (evidence / "regtest-checks.txt").write_text("\n".join("PASS: " + x for x in results) + "\n")
    if daemon is not None and daemon.poll() is None:
        try:
            rpc("stop", timeout=10)
            daemon.wait(timeout=60)
        except Exception:
            daemon.terminate()
            try:
                daemon.wait(timeout=20)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait()
