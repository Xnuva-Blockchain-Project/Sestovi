# PRF-E4 — native protected key lifecycle candidate

Standalone research module; never use with real funds or wallet.dat.
Generates independent random classical secret and ML-DSA-65 seed using
OpenSSL's CSPRNG, derives both public keys using libsecp256k1 and OpenSSL 3.5,
binds them to E2's key commitment and encrypts both secrets together using
AES-256-GCM. The fixed laboratory envelope authenticates its version, chain,
key commitment and nonce. Decryption must authenticate before reconstructing
keys; recovered public commitment must match the independently expected one.
Signing reconstructs both keys, signs the same E3 synthetic transcript and
verifies both signatures before returning the E2 candidate witness.

The caller MUST supply a dedicated independently generated 256-bit wrapping
key per record, not a password, existing wallet master key or deterministic
legacy derivation. Keep it separately recoverable. Generate only one record
per wrapping key; backup means copying the encrypted record, not resealing
it repeatedly. No key management/KDF, wallet locking, durable DB, file I/O,
address creation, transaction approval, RPC, or network code implemented.
No real secret export API. Temporary explicit secret buffers and classical
keypair are cleansed, but locked memory, provider internals, compiler copies,
core dumps, swap, concurrency and crash behavior still require review.
No claim of complete secret erasure or production-ready encryption.

Build:
    cmake -S programme/modules/profundus-wallet-keys -B /tmp/prf-e4 -DCMAKE_BUILD_TYPE=Release
    cmake --build /tmp/prf-e4
    ctest --test-dir /tmp/prf-e4 --output-on-failure --no-tests=error

Expected E1/E2/E3/E4 CTest entries (four candidate tests). E4 includes
generation, reconstructed public pairs, wrong wrapping key, altered header,
nonce, ciphertext and tag, wrong chain/commitment, truncation and recovered
dual signing against E3. No tests executed at publication. These are not
independent cryptographic vectors, actual backup-to-disk/restore or network
qualification. No production consensus or wallet integration.

References:
- https://docs.openssl.org/3.5/man7/EVP_PKEY-ML-DSA/
- https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/
- https://docs.openssl.org/3.5/man3/EVP_EncryptInit/

Next: qualified cryptographic dependencies and independent vectors, real
wallet encrypted record/KDF integration, atomic durability and restore
tests, old-client refusal, wallet authorization and accounting, regtest
consensus adapter, and RPC/GUI. Do not use synthetic scripts or activate
mainnet. Preserve all existing wallets, treasury, Phoenix and chain rules.
