# SEST-P11B historical consumer reconciliation

Historical legacy rules: 40 SEZQ PoW subsidy; 14 SEZQ PoS subsidy
through the configured historical PoW endpoint, then zero PoS
subsidy. No future tail emission or RandomX activation is selected.
The legacy amount sanity limit is signed int64 maximum, not an
issuance target. Preserve checked arithmetic.

The staging source now restores the historical amount range and
PoW subsidy consumer, replaces foreign timestamp constants in
hybrid validation, and guards contextual genesis against null
predecessor with identity, Merkle and no-witness checks.

Only the standalone monetary boundary helper is compiled here;
native integration and actual genesis regression remain unverified.
Existing legacy qualification evidence is preserved.

Blocking native integration: ordinary fee validation rejects positive
coinstake issuance; Coin lacks coinstake maturity metadata and uses
donor maturity 20. Port legacy reward/fee distinction and per-network
maturity to ConnectBlock, mempool, UTXO serialization and undo as a
single change. Audit script flags (legacy DERKEY differs from modern
STRICTENC), historical timestamps, locktime, donor wallet/miner/RPC
consumers and pinned PoS revision before removing the source guard.
No deployment, consensus activation, monetary-policy change or
production feature removal is authorised by this source staging.
