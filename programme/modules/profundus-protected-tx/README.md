# PRF-E2 — native protected transaction module candidate

Standalone C++20 implementation of the D3 laboratory encoding, key binding,
transaction/input commitments and checked work budget. Uses existing OpenSSL
SHA-256, not a new hash primitive. Exact byte fixtures independently calculated
from the Python D3 serialization. No signatures are verified by this module;
a matching key commitment is NOT spending authorization. No output version,
consensus constants, activation, address generation, or daemon linkage.

    cmake -S programme/modules/profundus-protected-tx -B /tmp/prf-e2
    cmake --build /tmp/prf-e2
    ctest --test-dir /tmp/prf-e2 --output-on-failure --no-tests=error

OpenSSL >=3.0 is required here for SHA-256; E1 PQ verification separately needs
>=3.5. No provider pin or production algorithm approval is implied. One
expected CTest entry, profundus.protected_tx. Tests are authored but not run
at publication. The fixed reference digests are serialization fixtures, not
independent ML-DSA or Schnorr signature vectors.

The future E3 adapter must derive all prevouts from authenticated chain state,
validate monetary amounts, transaction and witness semantics independently,
convert chain/txid byte order explicitly, authenticate the key commitment,
verify both signatures, enforce reviewed resource budgets and activation, and
distinguish local crypto faults from invalid peer input. Borrowed spans must
remain valid and immutable. Candidate limits and LAB domains are not final
wire rules. No historical output scan or independent wire review completed.
No changes to production core, wallet, Phoenix, RandomX or monetary policy.
