# SEST-REL-02B — Native Quantum Shield source integration and Zeus identity

18 December 2026. Engineering-only corrective candidate. Parent 0f7b6c40ffbefd8f63a46750043edca572961b29.

## Operator-supplied historical corroboration

All three independently running legacy Zeus daemons (T620, Node01 and Contabo) reported mainnet, height and headers 31,319, and the same block hashes and cumulative chainwork:

| Height | Block hash | Chainwork |
| ---: | --- | --- |
| 0 | 000007a830306520fa2efc02258706ec6bac5514f6396b9313df676ac498e8ee | 0000000000000000000000000000000000000000000000000000000000100001 |
| 1 | 381e0b6ab223358f91579a4b60c661701741ae29fd53f0cc480006e6fdcfacb0 | 0000000000000000000000000000000000000000000000000000000000200002 |
| 22339 | 0d623eb2b5d8d66b6ba280a9828da566fe43edd607144151f02322db7cc4397b | 000000000000000000000000000000000000000000000000349818f2431d5788 |
| 31300 | 36c99dea48435306bc16f319feef1978f9a4a3431c20777a57e346664dbe384d | 0000000000000000000000000000000000000000000000003acf81653373ccb6 |
| 31319 | 0671547aa8e82cd03761f8f085553fa8fa2ac8d82de48d399700bcaad55c8a0e | 0000000000000000000000000000000000000000000000003adee817a35a3cbb |

The proposed 22339 anchor and work are thus corroborated by the supplied observations. This is not a successful modern full-script replay. Operator reported one 16 MiB raw block file on each node, not proof of byte identity. Capture a stable independent raw block copy and replay with the separate offline candidate; do not copy a live wallet or pre-metadata chainstate.

## Native source integration

Adapt the shared native integration from Asveru cb700e053d7219503171d78fd98c94da305694f6 and 2e7d22b84ca43b63610ecc1573b258d8a6554cf6 without importing Asveru activation heights or monetary settings:
- Native v2/32 provider checks in block and mempool paths, bounded candidate work, witness-specific rejection and local failure deferral; ordinary scripts still independently enforced.
- At a future explicit Shield/SegWit boundary, add witness flags to the existing Zeus historical flags and allow only an exact zero-value witness commitment extension to the historical stake coinbase. Candidate construction adds commitment before block signature. Historical timestamp-bearing versions are excluded from protected spends because the shared transcript lacks nTime.
- Native encrypted SQLite wallet custody, mandatory flag, ownership and recovery, backup-before-address-return, and explicit preview/sign/submit RPCs. Native protected outputs cannot use ordinary wallet signing. Require current validated tip and loaded/synced selected wallet.
- Explicit opt-in regtest-only boundary using -sestovishieldregtestheight=101 (permitted range 1..999), with a distinct test-only sezqrt witness namespace; default regtest and main/test remain unscheduled, main/test override rejected. Main/test Bech32 HRPs remain unassigned; existing Zeus Base58/CashAddr unchanged. Compile-only startup refusal still applies to every network, so this parameter is for test configuration and a separately reviewed later runnable profile.
- Add targeted parameter, address isolation and timestamp transcript regressions.

## Release limits

Source integration only. No native compilation, native runtime tests, confirmed protected receipts/spends, historical UTXO audit or wallet migration claimed. Mainnet producer admission, SegWit, Shield and RandomX remain disabled or unscheduled exactly as previously. Existing shared module qualification remains within its scope. Audit historical reserved outputs before any forward activation; independently qualify the actual boundary (including PoW, mature stake, protected receive/spend, rollback and recovery). Mainnet address namespace and activation height require separate owner review. No production or final distribution build, publication, node change or wallet change is authorized.
