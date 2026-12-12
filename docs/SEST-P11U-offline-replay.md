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
