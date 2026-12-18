# SEST-REL-02A — Consolidated corrective candidate

18 December 2026. Engineering only; not a runnable production profile or release approval.

Parent: e6406bbcc3b3c25a97cab5b0fc55fda5576ffbb8 (approved Sestovi branding), descended from SEST-REL-01 baseline 6f05aa8cb32dc47926f9cafb4ec0e6b8348387d3. Main's README-only commits must be preserved during eventual promotion. The separate offline qualification branch f00f46623bae8c0faad0a7f7ebcc8fc28fa27f2c is not merged.

## Scope
- Correct native CPU mainnet and regtest identity to Sestovi genesis; inherit typed template-readiness wait/resume, verify scripts and time/peer/identity conditions, and select work template difficulty using the existing hybrid ancestry policy. Refuse work beyond the historical endpoint.
- Preserve selected-wallet signing and revocation; require fresh tips for production staking admission. Production admission is still disabled.
- Adapt the qualified legacy empty HEADERS-envelope parsing and authenticated header retry from Asveru; add Zeus wire fixture and hybrid-target regression coverage.
- Inherit the historical short-form DER private key import correction and adapt test-only address/WIF fixtures to Sestovi encodings.
- Adapt per-network desktop startup isolation and native application identifiers; keep approved branding.
- Relevant Asveru reference: 016829a254eaf9bb6c4545c2de891fd8c48fd727 and d2fc825f1a848997c24a0e897b959411259f8ed9. No foreign chain parameters or activation settings adopted.

## Limits
No native compilation, runtime qualification, historical replay, wallet migration, or network corroboration is claimed for this commit. Test additions are unexecuted. The existing compile-only startup refusal, production identity admission interlock, offline replay containment branch and unscheduled mainnet activation remain intact. Historical validation and issuance rules are unchanged. No accepted replay checkpoint or live bootstrap endpoint is asserted. Shield module tree qualification does not prove native enforcement, protected wallet operation or a safe activation boundary.

Next: independently corroborate Zeus identity/work, conduct isolated full-script replay and preservation reconciliation, then target native producer/peer/wallet tests and review a separate runnable profile including Shield integration, activation and exact-source native smoke tests. No final distribution build, publication or infrastructure change is authorised here.
