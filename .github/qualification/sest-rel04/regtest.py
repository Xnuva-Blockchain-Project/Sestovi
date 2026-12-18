#!/usr/bin/env python3
"""SEST-REL-04B: isolated synthetic PoS display, maturity and fee statistics."""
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
from test_framework.key import ECKey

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
    # Sestovi's pinned regtest secret-key prefix is 208, not Bitcoin's 239.
    # Use a fresh synthetic key only; combine P2PKH input and P2PK reward ownership.
    order = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    secret = (secrets.randbelow(order - 1) + 1).to_bytes(32, "big")
    fixture_key = ECKey()
    fixture_key.set(secret, True)
    wif = base58check(bytes([208]) + secret + b"\x01")
    del secret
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
    work_fund_block = mine(11, work_address)[0]
    # An independent mature work-wallet output funds a fee-paying ordinary
    # transaction. Sign it but do not put it in the native stake campaign.
    work_fund = rpc("getblock", work_fund_block, 2)["tx"][0]
    check("independent mature 40-coin fee fixture funding", work_fund["vout"][0]["value"] == Decimal("40"))
    fee_raw = rpc("createrawtransaction", [{"txid": work_fund["txid"], "vout": 0}], {work_address: 39.99})
    fee_signed = rpc("signrawtransactionwithwallet", fee_raw, wallet="work-lab")
    check("ordinary synthetic fee transaction signed", fee_signed["complete"])
    fee_hex = fee_signed["hex"]
    fee_tx = rpc("decoderawtransaction", fee_hex)
    ordinary_fee = Decimal("0.01")
    fee_units = int(ordinary_fee * 100000000)
    check("ordinary fee transaction eligible before staking", rpc("testmempoolaccept", [fee_hex], 0)[0]["allowed"])
    check("mature principal available", rpc("getbalance", wallet="stake-lab") == principal and not rpc("getblockchaininfo")["initialblockdownload"])
    check("selected wallet staking submission started", rpc("startsestovistaking", wallet="stake-lab") == "submission-requested")
    parent = rpc("getbestblockhash")
    start_height = rpc("getblockcount")
    now = max(int(time.time()), rpc("getblockheader", parent)["time"])
    accepted_status = None
    # Advance mocktime and scheduler only. NO block-generation RPC is called
    # while this producer is enabled. The only eligible principal is 40 coins.
    for slot in range(1, 129):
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
    (evidence / "native-stake-identity.json").write_text(json.dumps({"block_hash": block_hash, "height": start_height + 1, "parent": parent, "producer_status_observed": accepted_status}, indent=2) + "\n")
    block = rpc("getblock", block_hash, 2)
    block3 = rpc("getblock", block_hash, 3)
    check("active stake block extends observed parent", block["previousblockhash"] == parent and len(block["tx"]) == 2)
    stake = block["tx"][1]
    check("stake consumes exact wallet principal", len(stake["vin"]) == 1 and
          stake["vin"][0]["txid"] == funding_id and stake["vin"][0]["vout"] == 0)
    check("zero coinstake marker and owned 54-coin reward output",
          len(stake["vout"]) == 2 and stake["vout"][0]["value"] == 0 and
          stake["vout"][1]["value"] == principal + Decimal("14"))
    stake_id = stake["txid"]
    value = stake["vout"][1]["value"]
    stake3 = block3["tx"][1]
    check("native PoS getblock v2 omits coinstake fee", "fee" not in stake)
    check("native PoS getblock v3 omits coinstake fee and preserves principal prevout",
          "fee" not in stake3 and stake3["txid"] == stake_id and stake3["vin"][0]["prevout"]["value"] == principal
          and stake3["vin"][0]["txid"] == funding_id and stake3["vout"] == stake["vout"])
    stats = rpc("getblockstats", block_hash)
    check("native no-fee PoS stats report 14-coin subsidy and zero ordinary fees",
          stats["subsidy"] == 1400000000 and stats["txs"] == 2 and stats["total_out"] == 0
          and all(stats[k] == 0 for k in ("totalfee", "avgfee", "medianfee", "minfee", "maxfee", "avgfeerate", "minfeerate", "maxfeerate"))
          and stats["feerate_percentiles"] == [0] * 5)
    native_header = bytes.fromhex(rpc("getblock", block_hash, 0))[:80]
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
    immature = rpc("testmempoolaccept", [signed["hex"]], 0)[0]
    check("immature reward spend refused for reward maturity", not immature["allowed"] and
          "premature-spend" in immature.get("reject-reason", ""))
    mine(8, work_address)
    near_maturity = rpc("testmempoolaccept", [signed["hex"]], 0)[0]
    check("reward still unavailable just before next-block maturity", not near_maturity["allowed"] and
          "premature-spend" in near_maturity.get("reject-reason", "") and rpc("getbalance", wallet="stake-lab") == 0)
    mine(2, work_address)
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
        "genesis": genesis, "stake_height": start_height + 1, "stake_block_hash": block_hash,
        "stake_txid": stake_id, "producer_status_observed": accepted_status,
        "principal_coins": str(principal), "reward_coins": str(value-principal),
        "mature_credit_coins": str(value), "confirmations": wallet_tx["confirmations"],
        "immature_reject_reason": immature.get("reject-reason"),
        "near_maturity_reject_reason": near_maturity.get("reject-reason"),
        "checks": results}, indent=2) + "\n")

    # Only the following independent fixture uses submitblock. Native staking
    # and its maturity checks above have already completed without that RPC.
    # Rewind this disposable chain to the native parent, then change the
    # merkle root and re-sign an alternate block carrying one ordinary fee.
    # The producer intentionally leaves mempool transactions out of candidates;
    # the alternate block tests full validator/RPC behavior, not fee selection.
    def hash256(payload):
        return hashlib.sha256(hashlib.sha256(payload).digest()).digest()

    def header_hash(header):
        version = int.from_bytes(header[:4], "little", signed=True)
        return hash256(header) if version > 6 else hashlib.scrypt(header, salt=header, n=1024, r=1, p=1, dklen=32)

    def merkle(txids):
        hashes = [bytes.fromhex(txid)[::-1] for txid in txids]
        while len(hashes) > 1:
            if len(hashes) % 2:
                hashes.append(hashes[-1])
            hashes = [hash256(hashes[i] + hashes[i+1]) for i in range(0, len(hashes), 2)]
        return hashes[0]

    check("native block serialization and merkle root independently verified",
          len(native_header) == 80 and header_hash(native_header)[::-1].hex() == block_hash
          and native_header[36:68] == merkle([tx["txid"] for tx in block["tx"]]))
    check("fee fixture uses non-witness legacy transactions only",
          all(tx["hash"] == tx["txid"] for tx in block["tx"]) and fee_tx["hash"] == fee_tx["txid"]
          and len(block["tx"][0]["vout"]) == 1)
    new_root = merkle([tx["txid"] for tx in block["tx"]] + [fee_tx["txid"]])
    new_header = native_header[:36] + new_root + native_header[68:]
    digest = header_hash(new_header)
    alternate_hash = digest[::-1].hex()
    signature = fixture_key.sign_ecdsa(digest, rfc6979=True)
    check("alternate synthetic header signature independently verified", fixture_key.get_pubkey().verify_ecdsa(signature, digest))
    del fixture_key
    assert len(signature) < 253
    serialized = (new_header + b"\x03" + b"".join(bytes.fromhex(tx["hex"]) for tx in block["tx"])
                  + bytes.fromhex(fee_hex) + bytes([len(signature)]) + signature)
    rpc("invalidateblock", block_hash)
    check("disposable native branch rolled back to exact common parent",
          rpc("getbestblockhash") == parent and rpc("getblockcount") == start_height)
    check("ordinary fee transaction still valid at common parent", rpc("testmempoolaccept", [fee_hex], 0)[0]["allowed"])
    submission = rpc("submitblock", serialized.hex())
    check("independent signed fee-bearing PoS block accepted",
          submission is None and rpc("getbestblockhash") == alternate_hash and rpc("getblockcount") == start_height + 1)
    alternate2 = rpc("getblock", alternate_hash, 2)
    alternate3 = rpc("getblock", alternate_hash, 3)
    check("fee-bearing PoS block reports coinstake principal and reward without a fee",
          len(alternate2["tx"]) == 3 and alternate2["tx"][1]["txid"] == stake_id
          and "fee" not in alternate2["tx"][1] and "fee" not in alternate3["tx"][1]
          and alternate3["tx"][1]["vin"][0]["prevout"]["value"] == principal
          and alternate2["tx"][1]["vout"][1]["value"] == value)
    ordinary = alternate2["tx"][2]
    ordinary3 = alternate3["tx"][2]
    check("ordinary transaction fee and prevout preserved at both verbosity levels",
          ordinary["txid"] == fee_tx["txid"] and ordinary["fee"] == ordinary_fee
          and ordinary3["fee"] == ordinary_fee and ordinary3["vin"][0]["prevout"]["value"] == Decimal("40"))
    stats = rpc("getblockstats", alternate_hash)
    fee_rate = fee_units * 4 // ordinary["weight"]
    check("fee-bearing PoS block stats separate subsidy, ordinary fee and fee rate",
          stats["subsidy"] == 1400000000 and stats["txs"] == 3 and stats["total_out"] == 3999000000
          and all(stats[k] == fee_units for k in ("totalfee", "avgfee", "medianfee", "minfee", "maxfee"))
          and all(stats[k] == fee_rate for k in ("avgfeerate", "minfeerate", "maxfeerate"))
          and stats["feerate_percentiles"] == [fee_rate] * 5)
    check("selected getblockstats fields return the same fee accounting",
          rpc("getblockstats", alternate_hash, ["subsidy", "totalfee", "avgfee", "avgfeerate"]) ==
          {k: stats[k] for k in ("subsidy", "totalfee", "avgfee", "avgfeerate")})
    check("loopback isolation preserved throughout both PoS checks",
          rpc("getpeerinfo") == [] and not rpc("getnetworkinfo")["networkactive"])
    (evidence / "fee-bearing-stake-summary.json").write_text(json.dumps({
        "scope": "separately signed synthetic alternative; not producer fee-selection qualification",
        "native_stake_hash": block_hash, "fee_bearing_stake_hash": alternate_hash,
        "common_parent": parent, "height": start_height + 1, "ordinary_fee_txid": fee_tx["txid"],
        "principal_coins": str(principal), "reward_coins": str(value-principal),
        "ordinary_fee_coins": str(ordinary_fee), "unclaimed_fee_coins": str(ordinary_fee),
        "blockstats": stats, "checks": results}, indent=2) + "\n")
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
