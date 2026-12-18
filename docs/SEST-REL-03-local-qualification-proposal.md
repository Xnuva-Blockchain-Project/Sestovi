# SEST-REL-03 — Proposed local wallet and regtest qualification profile

18 December 2026. For independent engineering review, not production or distribution.

## Evidence available

The operator's full-script offline replay at exact source e21072550d972bac024afb6bb295a39c3e774c64, daemon SHA-256 893c381573fab7d314e9c372c1e327c2e90228df4d0dcdb8a7585b4b7da43c69, accepted the entire ordered canonical Zeus chain through 31,319 and exited cleanly. Genesis, block 1, 22,339 and 31,319 match the three legacy validators. Replay imported 31,319 non-genesis blocks in 42.664 seconds; final block hash is 0671547aa8e82cd03761f8f085553fa8fa2ac8d82de48d399700bcaad55c8a0e, with 53,219 cumulative transactions and 26,742 UTXOs in the final cache observation. Logged log2-work at 22,339 and 31,319 matches the corroborated legacy cumulative work when rounded to six decimal places; the log does not itself expose exact work. Full script checking and network isolation were evidenced.

The original independently copied raw block file and ordered canonical stream checksums passed. The operator obtained a consistent legacy RPC backup and private comparison files with matching checksums at legacy height 31,326, Berkeley DB B-tree version 10. Seven-block continuation and wallet migration/reconciliation remain pending at time of this proposal. Do not publish wallet amounts or identifiers.

Compared blob identities of coins.h, coins.cpp, chain.h, chain.cpp, undo.h, txdb.cpp, node/blockstorage.cpp and primitives/block.h and transaction.h between the offline replay source and the integration parent: all nine are identical. This is format compatibility evidence, not proof of successful reopen or accepted wallet migration. Always preserve the original replay and verify an independently copied checkpoint before first access.

## Proposed engineering-only runnable profile

Separate branch based on the consolidated Shield source f5243cf9974c19b6965132642c5169492e6398ca. Default production build remains prohibited. Existing compile-only startup refusal is unchanged; build option `SESTOVI_LOCAL_QUALIFICATION_ONLY` is mutually exclusive with compile-only. Separate historical replay branch is unchanged.

The proposed build permits only independently marked, absolute, disposable mainnet checkpoint copies (for wallet preservation) or regtest (for protected receipt/spend and regression qualification), with an explicitly empty configuration, full script checking, cookie-authenticated IPv4 loopback RPC and wallet enabled. Existing historical production producer admission and unscheduled mainnet Shield/SegWit/RandomX remain unchanged. Both P2P startup and network reactivation are suppressed using the same containment approach as the qualified replay branch. Reject external startup directories, peers, custom RPC credentials/cookie destinations, notification commands, loadblock and reindex. The process must additionally run as the operator inside a dedicated OS network namespace with only loopback enabled. No public RPC or real network continuation under this profile. RPC wallet operations must target only the private qualification wallet directory and disposable copies; a local operator with filesystem access must not point RPCs at unrelated wallet files.

## Wallet compatibility

Use Xnuva-Migration-Module MIG-003 exact qualified bridge source 8f52c119eea48044e52947f01b9d561c4dc582a9. Existing Asveru qualification applies only to opaque BDB v10-to-v9 normalization. Verify actual runtime DB 6.2.38 and 5.3.28 libraries, complete ordered record hashes and both DB checks, unchanged source backup SHA, then native descriptor SQLite migration at the exact common tip with comprehensive private reconciliation. Never copy the live legacy wallet or publish any private records.

## Decision requested

Approve targeted native compilation and disposable local execution only, for checkpoint reopen, legacy wallet normalization/migration/reconciliation and regtest Shield and producer tests. Run one consolidated engineering build. No production profile, activation, final distribution, public node handover or publication authority is requested. Mainnet P2P continuation, production producer qualification and actual forward boundary approval remain outstanding; independently audit historic reserved scripts and exact-source native smoke tests before final release. This profile is uncompiled and unexecuted.
