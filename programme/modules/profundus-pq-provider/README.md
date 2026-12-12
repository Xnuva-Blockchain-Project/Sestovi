# PRF-E1 — reusable ML-DSA-65 verification provider candidate

Implementation candidate, not approved production crypto. No daemon linking,
consensus changes, wallet keys, or network activation. Uses OpenSSL >=3.5 with
a dedicated library context and explicit default-provider ML-DSA-65 message
verification; the provider and fetched algorithm are retained instead of
being reconstructed per call. No alternative signature algorithm or fallback.
The API separates malformed length/bound, invalid signature and operational
error. Import/init failures remain ambiguous and MUST NOT be connected to a
node shutdown or permanent block rejection until adversarial-input and
fault-injection qualification resolves their semantics. One instance per
worker until concurrency review. No secret-key interface.

Build in a fresh external directory:
    cmake -S programme/modules/profundus-pq-provider -B /tmp/prf-e1 -DCMAKE_BUILD_TYPE=Release
    cmake --build /tmp/prf-e1
    ctest --test-dir /tmp/prf-e1 --output-on-failure --no-tests=error

Expected smoke test: profundus.pq_provider_smoke. This generates disposable
keys and signatures using the same provider, so it is NOT independent KAT
evidence.

Independent vector executable:
    /tmp/prf-e1/profundus_pq_vectors reviewed-vectors.txt

Each data line: expected (valid or invalid), public-key hex, message hex
(or - for empty), signature hex. Only pure ML-DSA-65, empty context, raw message,
full-length keys and signatures, messages <=4096 bytes. Both expected-valid
and expected-invalid rows required. Malformed or operational-error results
cannot count as a passing invalid-signature vector. The file must be derived
from independently sourced, reviewed vectors with source commit, test IDs,
conversion script and original/converted checksums; no fixtures are bundled
or claimed verified yet. Do not silently omit unsupported vector groups.
Record exclusions explicitly and separately test other API boundaries.

References:
- https://csrc.nist.gov/pubs/fips/204/final
- https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/
- https://docs.openssl.org/3.5/man3/EVP_PKEY_verify/

Remaining E1 gates: approved dependency/provider pin and security review,
independent vectors, cross-provider/architecture results, hostile-key and
malformed-signature testing, operational fault injection, memory/concurrency
review and reproducible benchmarks. No tests executed at publication.
Existing D2 candidate remains unchanged. Do not treat API availability as
qualification or use this module for mainnet validation.
