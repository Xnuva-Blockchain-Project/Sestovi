# SEST-P11A modern hybrid source staging

Legacy qualified baseline: ea62712d47f6947f1e6d41134dc7e5ce5d7146f2
Asveru donor: 70c41b2b604f3ef6723ea79f22e1472ab59a1c57
Imported tree: asveru-core -> sestovi-core.

Historical Sestovi genesis, timestamp rules, spacing, address prefixes,
network magic and ports are overlaid from the legacy source. This is
source-level evidence only, not executable genesis qualification.
The legacy tree and all existing module pins remain untouched.

Reuse the modern hybrid validation, RandomX, mining, wallet,
Quantum Shield, resilience and regression infrastructure. Do not
treat the inherited Asveru monetary, activation, seed, or branding
consumers as Sestovi policy. Donor internal symbols are temporary.

The imported core is deliberately not buildable until the staging
guard is removed in a reviewed integration commit. No production
feature has been disabled in the existing client. No deployment,
mining service change, or T620 testing is authorised.

Next gate: audit native historical subsidy and dev-fund consumers,
script flags and time rules, branch-specific stake provenance,
module pin differences (including shared PoS), and contextual genesis
handling. Preserve the Sestovi historical wallet and wire contract.
Resolve approved forward activation and canonical chain anchors before
production configuration; run only missing or materially changed
tests on the modern client.
