# Public contract VM research

Base f5e6707. Builds and tests only in GitHub Actions. No consensus changes.

1. The first checkpoint adds the non-hiding Goldilocks AIR and forged trace tests, initially built under cfg(test). The development workflow runs just the relevant ARM64 jobs. Restore checks.yml before final validation.
2. Next connect the shared interpreter, compile narrow arithmetic to scalar rows and wide arithmetic to bounded carry rows. Authenticate the verifier's trie reads from a single state and registry witness. Bind public effects, program and both roots before proving.
3. Differential tests, real signed AMM and mixed-contract measurements, report, full checks.

Initial estimate for the public benchmark amounts: 33–36 executed instructions, six checked arithmetic operations (eight range rows including quotient, remainder and slack), six comparisons, 21 committed columns. The public verifier still processes control flow, BLAKE3, signatures and trie paths. These are design estimates, not measured costs. The composition is unreviewed math.

61cdc52 passed ARM64 job 50573774623, including altered traces. Checkpoint 2 adds symbolic arithmetic to the original interpreter with slot spills, exact wide carries, traps, comparison and division. Next attach the same engine to nested calls in ledger execution and collect one authenticated multiproof.

d42f5fa passed ARM64 run 50574062851. Checkpoint 3 connects the symbolic engine to real ledger transitions, including nested calls. It adds a stateless verifier and mixed signed block tests. Next measure, optimize and run full CI.

9620f45 proved and verified the real blocks in 50574385000, then strict clippy rejected visibility and iteration style. Fixed those and added one-core measurements in isolated processes. Reproduce via .github/workflows/provable.yml. All active work is on research/provable-vm.

Baseline 2c62aca passed run 50574755417. ARM64 58 calls took 48.833 ms to prove including 8.653 ms for the separately re-timed first commitment. The new checkpoint shares comparison results, packs comparison checks alongside already opened words and shares zero public columns. Compare the same four workloads, then finalize security notes and checks.
