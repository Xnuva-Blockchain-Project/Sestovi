# SPDX-License-Identifier: MIT
# Sestovi Profundus candidate: reference pins from Denzuve; integration and qualification pending.
# The legacy portable constructor and raw-digest interface remain in use.
set(XNUVA_RANDOMX_REVISION "908a466710c252cc7f19563018d0924f24658d5c")

# Optional isolated regtest native mining and local readiness; no production recovery permission.
set(XNUVA_MINING_REVISION "57fbf4ad24149f08f6ff51f7052c195653aabc1f")
set(XNUVA_RESILIENCE_REVISION "082379b78a55634a85a5eb6d497cd4ed78207a97")

# Independent arithmetic packages, candidate qualification only.
set(XNUVA_POW_TRANSITION_REVISION "90a7e24085f518e76ca8c81a8f03dd4260b9423c")
set(XNUVA_RETARGET_REVISION "ff8eb84d0fd20b530e46a3ba3daa6b3e355231de")
set(XNUVA_TARGET_WORK_REVISION "c3b95fd4b83ca7753548ba9e4d702ae5d28c3cf2")

# D6b: independent commonality candidate packages.
set(XNUVA_AMOUNT_REVISION "9383bc0d15608cb4a787a8034db15928ae5be907")
set(XNUVA_FEE_RATIO_REVISION "92035486797f1a3a95850db610d45663dc877ee2")
set(XNUVA_ANCESTRY_REVISION "29d6f59c9948460068421066cd9802359dd5e3d3")
set(XNUVA_TX_STRUCTURE_REVISION "ffe41e3f192659cba361d9f80c8d5b73f87d85f8")
set(XNUVA_MERKLE_REVISION "1ca06017b4e6773e5cd6be22668e4781c8d82c14")

# Temporary reference source for the four staged Profundus crypto modules.
# The standalone QuantumShield repository is still research-only; do not
# track a moving branch or treat this Aurzola snapshot as Sestovi consensus.
set(XNUVA_QUANTUMSHIELD_REFERENCE_REVISION "ce208f007423e7e5b3361796c6b9f96e65bb29df")

# Shared PoS design reference only: this revision contains no native engine.
set(XNUVA_POS_DESIGN_REVISION "a9908110a2807980ac5326bd1c84efa04b6fe593")

# Native legacy serialization/timestamp and weighted-target candidate; independent CI and core replay pending.
set(XNUVA_POS_REVISION "734d514deed4969cbc415ec97a063781492510a6")
