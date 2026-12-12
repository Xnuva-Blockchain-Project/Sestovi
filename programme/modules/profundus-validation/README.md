# PRF-E3 — isolated native validation adapter candidate

This combines the E1 ML-DSA provider, E2 native transaction commitments, and
Aurzola's existing secp256k1 Schnorr implementation. Both signatures must
validate the identical D2 transcript, using a key commitment derived from
the supplied previous output script. It scans all supplied inputs, charges
a checked work budget before signature work, and precomputes the transaction
commitment once. It returns separate results for invalid signature/key,
malformed data, inactive rules, resource limit, and local operational error.

This is NOT production consensus integration. The synthetic 0xf0/0x20
fixture marker is deliberately not an assigned native witness version.
The activation flag is only a laboratory input, not a node setting.
The caller must supply authenticated, complete immutable prevouts and
transaction data; this adapter cannot verify UTXO provenance, amounts,
legacy scripts, actual block rules or deployment state. A successful
protected-input check is not a successful transaction validation. Never
fund the synthetic script. No default work costs or activation parameters.

    cmake -S programme/modules/profundus-validation -B /tmp/prf-e3 -DCMAKE_BUILD_TYPE=Release
    cmake --build /tmp/prf-e3
    ctest --test-dir /tmp/prf-e3 --output-on-failure --no-tests=error

Needs OpenSSL >=3.5, CMake >=3.22 and C/C++ toolchain. Expect E1 smoke,
E2 protected transaction and E3 validation candidate tests. The E3 test
creates disposable signatures and checks rejection for wrong keys,
signatures, chain, inputs/outputs, preactivation, missing provider and
budget overflow. These are not independent cryptographic vectors.
No tests run at publication. No daemon or real wallet changes.

Remaining before chain integration: independent vectors and provider fault
classification, historical collision inventory, reviewed wire/activation
specification, calibrated transaction/block limits, authoritative CCoinsView
adapter, full legacy validation, typed failure propagation through
synchronous and parallel checks, mempool/relay/mining integration and
isolated network tests. Never translate local_error into permanent block
invalidity or automatically halt nodes on attacker-controlled malformed data.
