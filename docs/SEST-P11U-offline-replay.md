# SEST-P11U — isolated historical mainnet replay candidate

Branch-only proposal, not release or live deployment. Build with
`-DSESTOVI_OFFLINE_REPLAY_ONLY=ON -DSESTOVI_ENGINEERING_COMPILE_ONLY=OFF`
and the established dependency/feature profile. The existing compile-only
profile remains unchanged. The production configuration remains prohibited.
Do not deploy to any permanent node or point at any live data or wallets.

Use an OS-level offline sandbox as independent containment. Use a fresh
absolute data directory with an empty SESTOVI_OFFLINE_REPLAY_ONLY marker,
an explicitly empty configuration, and independently copied historical block
files (never the active live node's files or an old modern chainstate).
Supply -loadblock for each copied block file. The source requires mainnet,
full script checks, no wallet, no RPC, no external directories or peers.
It suppresses CConnman network startup and rejects network reactivation.
Example for an isolated shell, after compiling the separate profile:

```sh
work="$(mktemp -d)"
touch "$work/SESTOVI_OFFLINE_REPLAY_ONLY" "$work/sestovi.conf"
./build/bin/sestovid -chain=main -datadir="$work" -conf="$work/sestovi.conf" \
  -networkactive=0 -listen=0 -listenonion=0 -dnsseed=0 -fixedseeds=0 \
  -discover=0 -natpmp=0 -i2pacceptincoming=0 -server=0 -privatebroadcast=0 \
  -maxconnections=0 -disablewallet=1 -assumevalid=0 \
  -enablemainnetmining=0 -recoverstalemainnettip=0 \
  -loadblock=/absolute/path/to/independent-copy/blk00000.dat
```

Repeat the loadblock argument for all historical files in order. The command
is a proposed procedure, not executed evidence. Capture source SHA, raw block
file checksums, full debug log, replay progress, independently authenticated
anchor comparison and clean shutdown. Inspect runtime behaviour and review
network/lock/shutdown paths before use. No shared module retesting unless a
changed adapter or concrete failure justifies it. Do not infer chain replay
success from process startup alone. The candidate's canonical production
block policy remains closed; native staking and GUI runtime qualification
follow separately. No changes to the running network, consensus or emission.

## P11V follow-up
The compile failure at 4b811ab requires the complete SignalInterrupt header; applied here and to the alpha engineering branch. Replay inputs must be absolute existing regular files. A separate Ubuntu CI workflow compiles only the offline daemon and checks that unmarked startup fails. It does not replay real historical blocks; those must be supplied from independently copied existing chain data. No release artifacts are uploaded.

## P11X — ordered incremental hybrid replay correction (18 December 2026)

Operator compiled the exact P11W offline daemon and verified copied input SHA-256
`9fbf6da2d6922a3ee92e104a9c252ed4042814ae120d732250ab275a01bd4117`.
Startup in a separate network namespace, disabled wallet/P2P/RPC, and
`-assumevalid=0` was observed. Import nevertheless loaded only two blocks and
the active chain reached height 2. No replay checkpoint was accepted.

The ordinary bulk importer defers active-chain connection until the batch
finishes, but Sestovi's full hybrid proof admission requires the actual
parent UTXO view and proof/stake-modifier metadata. That is a concrete
incompatibility with offline bulk import, not permission to bypass
validation. Under the offline-only build flag, the importer now connects each
accepted block before admitting the next; it logs and stops on rejected
blocks, unknown parents, malformed block bodies, or failure to connect the
expected block. Production and ordinary network import are unchanged.

Use an independently verified parent-ordered canonical stream ending at the
corroborated target, preserving the raw capture and its checksum. Zeus block
identities use the Scrypt header hash through version 6 and double SHA-256
for version 7 and above; Scrypt PoW remains separate. Authenticate all
ordered ancestry against the legacy RPC anchors. A header inventory is not
a substitute for full native script and stake validation. This correction
has not yet been compiled or replayed; retain the separate offline sandbox
and all existing production admission interlocks.
