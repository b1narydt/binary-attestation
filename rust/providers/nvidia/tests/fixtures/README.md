# Synthetic Offline Test Fixtures

The files in this directory are **deterministic, synthetic, offline test
fixtures** generated solely from fixed test scalars (`[0x11; 48]` etc.) for
unit and integration testing of `binary-attestation-nvidia`.

- They are **not** real NVIDIA hardware captures or NVIDIA production roots.
- They must **never** be trusted outside automated tests.
- Released BCAP1 vectors live in `/vectors/` and are completely unchanged.
