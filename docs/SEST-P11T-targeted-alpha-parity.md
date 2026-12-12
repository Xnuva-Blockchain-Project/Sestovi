# SEST-P11T — targeted alpha parity evidence

Source reviewed: `4b811abaee23ea660a88d3a4eb310efed16a8e4a`. Owner direction: inherit qualification for unchanged shared modules; verify Sestovi-specific differences only. This is a source-review register, not a runtime or release approval.

## Inherited scope
- SEST-P11F records the four identical Uminta Quantum Shield module trees; the current build checks their exact identities before building. Do not reopen shared cryptography qualification unless the pin changes or a demonstrated defect requires it.
- SEST-P11H records the shared PoS revision 7349e521f3692ac2b9abad4f5ab13d913dafb8f8. Inherit only evidence corresponding to the effective verified pin; Sestovi-specific adapters remain in scope.
- The current workflow uses pinned dependencies, shared localisation and the inherited cross-platform build pattern. Compilation is integration evidence, not repeated standalone module certification.

## Source parity with historical Zeus
Compared src/chainparams.cpp, src/chainparamsbase.cpp, src/amount.h and src/main.cpp against sestovi-core/src/kernel/chainparams.cpp, src/chainparamsbase.cpp, src/consensus/amount.h and src/consensus/sestovi_historical_rewards.h under sestovi-core.
- Mainnet genesis: 000007a830306520fa2efc02258706ec6bac5514f6396b9313df676ac498e8ee.
- Network magic 75 80 3c c0, P2P 22396, RPC 22395; 300-second target spacing, 3600-second timespan.
- Historical mainnet reward maturity 100; timestamp mask 15; reorg bound 500; PoW endpoint 1,000,000; protocol timestamps 1738936389/1738936390/1738936391/4102437600.
- Base58 public/script/secret prefixes 80/81/208; historical extended-key prefixes; COIN 100000000; signed 64-bit monetary range.
- Subsidies 40 COIN work, 14 COIN stake through endpoint, zero new stake issuance thereafter.
These constants agree in source. This does not establish historical replay, live tip identity, script equivalence or correct operation of every consumer.

## GUI resources
Read the eight provisional icon/splash files from GitHub at the reviewed source. PNG signature and dimensions: both app icons 128x128 (identical blob), splash 480x270; Windows ICO and macOS ICNS containers have expected signatures and embedded PNG signatures; network ICO variants share the same blob. This is a header-level structural inspection, not image decoding, visual acceptance or package validation. Resource filenames retain inherited Aurzola aliases intentionally. Final artwork remains deferred as directed.

## Remaining Sestovi-specific gates
1. Latest engineering compilation on Ubuntu, Windows, macOS: run 48914202523. Compile-only artifacts are not runnable release packages.
2. Independently corroborate candidate anchor using contrib/sestovi-anchor-evidence.py on existing nodes; authenticate replay with historical transaction/time/reward/signature compatibility, including the UTXO metadata migration described by P11G.
3. Review new P11R/P11S wallet-to-node admission integration (cancellation, lock ordering, peer checks, reward ownership, actual staking accounting). Existing dry-run RPC stays non-submitting. No activation of production policy from documentation or anchor comparison alone.
4. Explicit review of the engineering startup/build interlock before authorizing a runnable qualification candidate; keep release interlock until approved. No existing node changes.
5. GUI runtime and final branding, independent alpha review, then approved packaging. Do not repeat unchanged standalone module tests without specific justification.

No consensus, runtime, build configuration or artwork changes in this register. No claim of full alpha parity.
