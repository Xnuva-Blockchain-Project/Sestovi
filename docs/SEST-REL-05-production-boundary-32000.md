# Sestovi v0.1.0-alpha — production candidate source review

**Status: prepared for review; not yet built, qualified, activated or deployed.**

Direct parent: `8a1a79ffecb723e3b90e8d1da156a497df114241`, accepted in SEST-REL-05. Carry forward [qualification run](https://github.com/Xnuva-Blockchain-Project/Sestovi/actions/runs/50313407511) and [evidence](https://github.com/Xnuva-Blockchain-Project/Sestovi/actions/runs/50313407511/artifacts/17235796440): full-script historical replay to 31,326; 8,212 BDB records preserved; SQLite reconciliation 16/16; no reserved Shield outputs through 31,326; isolated protected receipt/spend and invalid authorization rejection; native CPU and selected-wallet PoS production and maturity; standalone wallet linking. The signed ordinary-fee-bearing PoS fixture is not native stake producer fee selection qualification. Do not repeat accepted replay or migration.

## Owner decision and forward boundary

The owner selected **32,000** as the first height at which SegWit, RandomX PoW and Quantum Shield take effect together. Consensus parameters are independent of the runtime build profile. Historical ancestry, PoW/PoS accounting (40 PoW; 14 PoS through the existing endpoint, then zero new stake subsidy; fees separate), 100-block mainnet maturity, base58/cashaddr identity and existing money range are unchanged. No donor monetary rules. Proposed implementation details for review: 2,048-block RandomX seed epochs starting with the block 31,999 hash; new native witness/Shield HRP `sest`. Neither is a separately approved owner decision. Before finalizing the candidate, corroborate the current Zeus tip and common-height hash/work on existing nodes; **stop if the common chain is already at or beyond 32,000 or if ancestry cannot be corroborated.** Do not change this height without owner approval.

## Explicit runnable candidate

Use a separate archival data directory, never a live Zeus wallet directory or marked offline/qualification copy. Production build configuration:
```
-DSESTOVI_PRODUCTION_CANDIDATE=ON
-DSESTOVI_ENGINEERING_COMPILE_ONLY=OFF
-DSESTOVI_LOCAL_QUALIFICATION_ONLY=OFF
-DASVERU_PRODUCTION_QUALIFICATION=ON
-DBUILD_WALLET_TOOL=ON
```
Enable the GUI, wallet and required tests in the reviewed build. Mainnet startup requires explicit `-sestoviproductioncandidate=1 -chain=main -datadir=/absolute/review-path -assumevalid=0`. Loopback-only RPC, no local qualification/replay markers, no alternate wallet/block directory, pruning, reindex/import or stale-recovery switches. Preflight checks loaded history including known anchors, UTXO tip and proof metadata; P2P allowed normally after preflight. Existing compile-only and isolated qualification refusal rules remain. No automatic mainnet producer enrollment; `-enablemainnetmining=1` and `-enablemainnetstaking=1` are separate opt-ins, not instructions to deploy or start both. Producer readiness, connected peers, identity, selected wallet, exact current parent and full validation are required. No public RPC, compulsory peers or live wallet migration. For optional operator bootstrap, confirm the existing legacy peer endpoint before adding it through ordinary `addnode`; no assumed reachability.

## Focused qualification required by this delta

* Full production-profile native build from exact SHA, including GUI, daemon, CLI, wallet utility and focused test binary. Verify default/mixed profile refusal and production startup preflight (missing acknowledgement, unsafe paths, marked copies, public RPC, recovery options). Use disposable validated checkpoint for continuation and read-only identity checks, not historical replay.
* Build the existing isolated qualification profile separately. The new `-sestovihybridregtestheight=12` opt-in exercises the combined rules and preserves the existing Shield-only regtest profile. Test boundary Scrypt/RandomX work acceptance, seed/incorrect proof refusal, selected-wallet stake and reward accounting, witness and Shield gating before and after the boundary, protected spend authorization and restart. Use synthetic funds, loopback-only OS network namespace and cookie RPC. Test `chain_tests/sestovi_forward_boundary`, `chain_tests/sestovi_candidate_history_admission` and focused CPU/producer admission including lost readiness/parent. Test ordinary witness receiving/change/payment refusal prior to activation. No production mining/staking/payment in this lab.
* Confirm live Zeus identity and legacy peer continuation through the new preflight. Audit new history after the accepted 31,326 checkpoint for preactivation reserved witness/Shield outputs (including remaining UTXOs). Do not assume the current tip is 31,326 or assume fresh sync/relay is qualified. A common-height match and isolated qualification do not establish actual mainnet transition acceptance.
* After owner and independent review of the exact candidate and targeted results, coordinate upgraded mainnet nodes before the boundary. Confirm actual boundary acceptance, mature reward credits, protected receipt and spend before representing Shield as working on mainnet. Final exact-source Ubuntu, Windows and portable macOS packaging with checksums and native smoke tests; publish as `v0.1.0-alpha` only under the agreed release decision. Golden Standard sustained operation remains for official release.

No live infrastructure, production wallet, mining rotation, release tag or distribution asset is modified by this source proposal.
