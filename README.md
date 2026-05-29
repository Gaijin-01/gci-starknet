# GCI Starknet — Gaussian Coupling Inequality on Starknet

**Smart contract enforcing the Gaussian Coupling Inequality (GCI) on Starknet.**

Implements the mathematical theorem from papers:
- Paper #1: `sign(m₁ · m₂) > 0` guarantees ε-DP composition (GCI safe)
- Paper #4: Effective sensitivity correction — Δ_eff = Δ · ‖c‖₂

## Contract

`GCIAttestationGate` — enforces GCI theorem on-chain:

| Function | Description |
|---|---|
| `attest()` | Create attestation record. Panics if GCI violated. |
| `gate_attest()` | Non-reverting variant: returns (bool, reason). |

**Theorem enforcement:**
- `sign(m₁ · m₂) > 0` → GCI holds → attestation accepted
- `sign(m₁ · m₂) < 0` → GCI violated → reject / panic
- `sign(m₁ · m₂) = 0` → edge case → reject

**DP budget:**
- `rho_star(r)` — tight composition bound for Gaussian mechanism
- `eff_sens(δ, c)` — effective sensitivity correction (max 2.26× at full coupling)

## Build

```bash
scarb build
scarb test
```

## Architecture

```
src/lib.cairo      — GCIAttestationGate contract
Scarb.toml         — Cairo 2.18.0, snforge 0.60.0
```

## Papers

- Paper #4: [10.5281/zenodo.20434661](https://zenodo.org/records/20434661)
- Paper #1: [10.5281/zenodo.20078486](https://zenodo.org/records/20078486)