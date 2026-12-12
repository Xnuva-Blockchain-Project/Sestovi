#!/usr/bin/env python3
"""Read-only Sestovi candidate-anchor evidence collector and comparator.

On each independently maintained node (use local CLI cookie/config):
  python3 contrib/sestovi-anchor-evidence.py capture --label node-a -- sestovi-cli > node-a.json
  python3 contrib/sestovi-anchor-evidence.py capture --label node-b -- sestovi-cli > node-b.json
Copy the JSON evidence securely to the same machine and run:
  python3 contrib/sestovi-anchor-evidence.py compare node-a.json node-b.json

CLI arguments may select a local datadir/config. Never include RPC passwords
in arguments or publish raw configuration. A PASS is anchor agreement only;
it does not prove independent operation, historical replay, or authorize
production block creation. Independently establish those prerequisites.
"""
import argparse
import datetime
import json
import re
import subprocess
import sys

ANCHORS = {
    0: "000007a830306520fa2efc02258706ec6bac5514f6396b9313df676ac498e8ee",
    1: "381e0b6ab223358f91579a4b60c661701741ae29fd53f0cc480006e6fdcfacb0",
    22339: "0d623eb2b5d8d66b6ba280a9828da566fe43edd607144151f02322db7cc4397b",
}
MIN_WORK = int("000000000000000000000000000000000000000000000000349818f2431d5788", 16)


def work(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{1,64}", value):
        raise ValueError("missing or malformed chainwork")
    return int(value, 16)


def rpc(cli, method, *args):
    result = subprocess.run([*cli, method, *map(str, args)],
                            capture_output=True, text=True, timeout=60)
    if result.returncode:
        raise ValueError("RPC failed: " + method)
    value = result.stdout.strip()
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        return value


def capture(label, cli):
    start = rpc(cli, "getblockchaininfo")
    tip = rpc(cli, "getbestblockhash")
    hashes = {str(h): rpc(cli, "getblockhash", h) for h in ANCHORS}
    anchor = hashes[str(max(ANCHORS))]
    try:
        header = rpc(cli, "getblockheader", anchor)
    except ValueError:
        header = rpc(cli, "getblock", anchor)
    end = rpc(cli, "getblockchaininfo")
    if (rpc(cli, "getbestblockhash") != tip or
            start.get("bestblockhash") != tip or end.get("bestblockhash") != tip or
            start.get("blocks") != end.get("blocks") or
            start.get("chain") != end.get("chain") or
            start.get("headers") != end.get("headers") or
            start.get("initialblockdownload") != end.get("initialblockdownload")):
        raise ValueError("chain state changed or tip metadata missing; recapture")
    if header.get("hash") != anchor or header.get("height") != max(ANCHORS):
        raise ValueError("anchor header identity mismatch")
    return {
        "schema": 1, "label": label,
        "captured_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "chain": end.get("chain"), "blocks": end.get("blocks"),
        "headers": end.get("headers"), "ibd": end.get("initialblockdownload"),
        "tip": tip, "tip_work": end.get("chainwork"),
        "anchors": hashes, "anchor_work": header.get("chainwork"),
        "connections": rpc(cli, "getconnectioncount"),
    }


def verify(e):
    if e.get("schema") != 1 or not isinstance(e.get("label"), str) or not e["label"].strip():
        raise ValueError("invalid evidence schema or label")
    if e.get("chain") != "main" or e.get("ibd") is not False:
        raise ValueError("mainnet or completed IBD not explicitly evidenced")
    height = e.get("blocks")
    if type(height) is not int or height < max(ANCHORS) or e.get("headers") != height:
        raise ValueError("node not caught up to its known headers or anchor")
    if type(e.get("connections")) is not int or e["connections"] < 1:
        raise ValueError("no connected peer evidence")
    if not isinstance(e.get("tip"), str) or not re.fullmatch(r"[0-9a-f]{64}", e["tip"]):
        raise ValueError("malformed tip hash")
    if e.get("anchors") != {str(h): v for h, v in ANCHORS.items()}:
        raise ValueError("historical anchor mismatch")
    aw = work(e.get("anchor_work"))
    if aw < MIN_WORK or work(e.get("tip_work")) < aw:
        raise ValueError("insufficient or inconsistent cumulative work")
    return aw


def compare(a, b):
    if a.get("label") == b.get("label"):
        raise ValueError("distinct node labels required")
    if verify(a) != verify(b):
        raise ValueError("anchor chainwork differs")
    if a["blocks"] == b["blocks"] and a["tip"] != b["tip"]:
        raise ValueError("equal-height tips differ; investigate competing branches")
    return {"result": "PASS_ANCHOR_AGREEMENT_ONLY",
            "labels": [a["label"], b["label"]],
            "anchor_height": max(ANCHORS),
            "independent_operation_and_historical_replay": "not established by this utility",
            "production_authorized": False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="mode", required=True)
    c = sub.add_parser("capture")
    c.add_argument("--label", required=True)
    c.add_argument("cli", nargs=argparse.REMAINDER)
    v = sub.add_parser("compare")
    v.add_argument("first")
    v.add_argument("second")
    args = p.parse_args()
    try:
        if args.mode == "capture":
            cli = args.cli[1:] if args.cli[:1] == ["--"] else args.cli
            if not cli:
                raise ValueError("supply the local CLI after --")
            data = capture(args.label, cli)
            print(json.dumps(data, indent=2, sort_keys=True))
            verify(data)
        else:
            with open(args.first, encoding="utf-8") as first, open(args.second, encoding="utf-8") as second:
                print(json.dumps(compare(json.load(first), json.load(second)), indent=2))
        return 0
    except (ValueError, TypeError, KeyError, AttributeError, OSError, subprocess.TimeoutExpired) as exc:
        print("EVIDENCE NOT ACCEPTED: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
