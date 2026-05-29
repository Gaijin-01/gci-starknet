// GCIAttestationGate — Gaussian Coupling Inequality on Starknet
//
// Single deployable contract enforcing GCI theorem on-chain.
//
// Architecture: Sign enum (self-reported) + Poseidon commitment binding
//               This is a verifiable audit trail, NOT a ZK proof of sign.
//               For full ZK: replace with off-chain STARK + on-chain verifier.
//
// Sign Theorem:  sign(m1·m2) < 0 → GCI VIOLATED → REJECTED
//               sign(m1·m2) ≥ 0 → GCI HOLDS    → CERTIFIED
//
// References:
//   [1] Sign Theorem T2:     Sefirot, DOI:10.5281/zenodo.20078486 (2026)
//   [2] rho*(r) Formula:     Sefirot, DOI:10.5281/zenodo.20078649 (2026)
//   [3] Eff. Sensitivity:    Sefirot, DOI:10.5281/zenodo.20434661 (2026)
//       Peer-reviewed basis: Dong, Roth, Su — JRSSB 2022, doi:10.1111/rssb.12454
//
// Scale conventions:
//   r_milli         = r × 1_000      (e.g. r=4.0 → 4_000)
//   rho_star_micro  = ρ* × 1_000_000  (e.g. ρ*=0.304 → 304_416)
//   delta_milli     = Δ × 1_000
//   coupling_milli  = ‖c‖₂ × 1_000

use core::poseidon::poseidon_hash_span;
use starknet::{ContractAddress, get_caller_address, get_block_timestamp};
use starknet::storage::{
    StoragePointerReadAccess, StoragePointerWriteAccess,
    StorageMapReadAccess, StorageMapWriteAccess, Map,
};

// ─────────────────────────────────────────────────────────────────
// Types & Pure Functions
// ─────────────────────────────────────────────────────────────────

#[derive(Drop, Serde, PartialEq, Copy, Debug)]
pub enum Sign { Negative, Zero, Positive }

pub fn sign_product(a: Sign, b: Sign) -> Sign {
    match (a, b) {
        (Sign::Zero, _) | (_, Sign::Zero) => Sign::Zero,
        (Sign::Positive, Sign::Positive)    => Sign::Positive,
        (Sign::Negative, Sign::Negative)    => Sign::Positive,
        _                                   => Sign::Negative,
    }
}

pub fn gci_safe(s: Sign) -> bool {
    match s { Sign::Negative => false, _ => true }
}

pub fn sign_to_u8(s: Sign) -> u8 {
    match s { Sign::Negative => 0, Sign::Zero => 1, Sign::Positive => 2 }
}

pub const GCI_SIGN_OPPOSITE: felt252 = 'GCI_SIGN_OPPOSITE';

// ─────────────────────────────────────────────────────────────────
// Structs
// ─────────────────────────────────────────────────────────────────

#[derive(Drop, Serde, starknet::Store)]
pub struct Certificate {
    pub cert_id:         felt252,
    pub commitment_m1:   felt252,
    pub commitment_m2:   felt252,
    pub sign_m1:         u8,
    pub sign_m2:         u8,
    pub sign_product:    u8,
    pub is_safe:         bool,
    pub r_milli:         u64,
    pub rho_star_micro:  u64,
    pub delta_eff_milli: u64,
    pub timestamp:       u64,
    pub issuer:          ContractAddress,
}

#[derive(Drop, Serde)]
pub struct AttestInput {
    pub m1_sign:        Sign,
    pub m2_sign:        Sign,
    pub commitment_m1:  felt252,  // Poseidon(m1_scaled, nonce)
    pub commitment_m2:  felt252,  // Poseidon(m2_scaled, nonce)
    pub r_milli:        u64,
    pub delta_milli:    u64,
    pub coupling_milli: u64,
}

// ─────────────────────────────────────────────────────────────────
// Interface
// ─────────────────────────────────────────────────────────────────

#[starknet::interface]
pub trait IGCIAttestationGate<S> {
    /// Attest with sign enum. Reverts if sign(m1·m2) < 0.
    /// Caller provides Poseidon commitments for audit trail.
    fn attest(ref self: S, input: AttestInput) -> felt252;

    /// Gated: rejects opposite-sign WITHOUT reverting tx.
    /// Returns (is_safe, cert_id_or_GCI_SIGN_OPPOSITE).
    fn gate_attest(ref self: S, input: AttestInput) -> (bool, felt252);

    /// Verify cert exists on-chain.
    fn verify(self: @S, cert_id: felt252) -> bool;

    /// Read certificate. Panics if not found.
    fn certificate(self: @S, cert_id: felt252) -> Certificate;

    /// Lookup cert_id by commitment pair. Returns 0 if not found.
    fn certificate_by_commitments(self: @S, c1: felt252, c2: felt252) -> felt252;

    /// Total certificates issued.
    fn count(self: @S) -> u64;

    /// Total opposite-sign rejections (gate_attest only).
    fn shield_count(self: @S) -> u64;

    /// ρ*(r) × 1_000_000.
    /// Regime 1 (r ∈ [2.08, 4.0)): lookup table (3-point)
    /// Regime 2 (r ≥ 4.0): formula (r - ln2/2) / (r·(r-1))
    fn rho_star(self: @S, r_milli: u64) -> u64;

    /// Δ_eff = Δ · ‖c‖₂   (Paper #4, DOI:10.5281/zenodo.20434661)
    /// delta_milli × coupling_milli / 1_000  [u128 safe]
    fn effective_sensitivity(self: @S, delta_milli: u64, coupling_milli: u64) -> u64;
}

// ─────────────────────────────────────────────────────────────────
// Contract
// ─────────────────────────────────────────────────────────────────

#[starknet::contract]
pub mod GCIAttestationGate {
    use super::*;

    // ── Constants ────────────────────────────────────────────────
    // r stored as r_milli = r × 1000

    const R_MIN:  u64 = 2_080;   // 2.08 × 1000
    const R_R2:   u64 = 4_000;   // 4.00 × 1000 (regime 2 starts)
    const LN2H:   u64 = 347;     // ln(2)/2 × 1000 = 0.346574 × 1000 ≈ 347

    // Regime 1 lookup table (rho_star_micro = ρ* × 1_000_000)
    // Values from Python prover (65-digit mpmath):
    //   r=2.08: ρ* ≈ 0.001  (near transition from regime 0)
    //   r=2.50: ρ* ≈ 0.608
    //   r=3.00: ρ* ≈ 0.454
    //   r=3.50: ρ* ≈ 0.366
    // Using step-wise approximation (same as v1, documented as approximate)
    const R1_A_MICRO: u64 = 608_463;  // r ∈ [2.08, 2.50)
    const R1_B_MICRO: u64 = 454_151;  // r ∈ [2.50, 3.00)
    const R1_C_MICRO: u64 = 365_688;  // r ∈ [3.00, 4.00)

    // ── Storage ──────────────────────────────────────────────────

    #[storage]
    struct Storage {
        certs:           Map<felt252, Certificate>,
        by_commitments: Map<felt252, felt252>,
        count:           u64,
        shields:         u64,
    }

    // ── Events ───────────────────────────────────────────────────

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        Attested: Attested,
        Rejected: Rejected,
    }

    #[derive(Drop, starknet::Event)]
    pub struct Attested {
        pub cert_id:        felt252,
        pub commitment_m1:  felt252,
        pub commitment_m2:  felt252,
        pub is_safe:        bool,
        pub sign_product:   u8,
        pub r_milli:        u64,
    }

    #[derive(Drop, starknet::Event)]
    pub struct Rejected {
        pub reason:        felt252,
        pub commitment_m1: felt252,
        pub commitment_m2: felt252,
        pub sign_m1:       u8,
        pub sign_m2:       u8,
    }

    // ── Public Interface ─────────────────────────────────────────

    #[abi(embed_v0)]
    impl Impl of super::IGCIAttestationGate<ContractState> {

        fn attest(ref self: ContractState, input: AttestInput) -> felt252 {
            let sp = sign_product(input.m1_sign, input.m2_sign);

            // Check BEFORE any storage write — panic reverts everything
            if sp == Sign::Negative {
                panic(array!['GCI_SIGN_OPPOSITE']);
            }

            assert(input.r_milli >= R_MIN, 'r_milli < R_MIN');

            let rho  = InternalImpl::_rho_star(input.r_milli);
            let deff = InternalImpl::_eff_sens(input.delta_milli, input.coupling_milli);
            let ts   = get_block_timestamp();
            let who  = get_caller_address();

            let id = InternalImpl::_cert_id(
                input.commitment_m1, input.commitment_m2,
                sign_to_u8(sp), input.r_milli, ts,
            );

            self.certs.write(id, Certificate {
                cert_id:         id,
                commitment_m1:   input.commitment_m1,
                commitment_m2:   input.commitment_m2,
                sign_m1:         sign_to_u8(input.m1_sign),
                sign_m2:         sign_to_u8(input.m2_sign),
                sign_product:    sign_to_u8(sp),
                is_safe:         true,
                r_milli:         input.r_milli,
                rho_star_micro:  rho,
                delta_eff_milli: deff,
                timestamp:       ts,
                issuer:          who,
            });

            let ckey = poseidon_hash_span(
                array![input.commitment_m1, input.commitment_m2].span()
            );
            self.by_commitments.write(ckey, id);
            self.count.write(self.count.read() + 1);

            self.emit(Event::Attested(Attested {
                cert_id:       id,
                commitment_m1: input.commitment_m1,
                commitment_m2: input.commitment_m2,
                is_safe:       true,
                sign_product:  sign_to_u8(sp),
                r_milli:       input.r_milli,
            }));

            id
        }

        fn gate_attest(ref self: ContractState, input: AttestInput) -> (bool, felt252) {
            let sp = sign_product(input.m1_sign, input.m2_sign);

            if sp == Sign::Negative {
                // Shields/count increment on rejection (no revert)
                self.shields.write(self.shields.read() + 1);
                self.count.write(self.count.read() + 1);
                self.emit(Event::Rejected(Rejected {
                    reason:        super::GCI_SIGN_OPPOSITE,
                    commitment_m1: input.commitment_m1,
                    commitment_m2: input.commitment_m2,
                    sign_m1:       sign_to_u8(input.m1_sign),
                    sign_m2:       sign_to_u8(input.m2_sign),
                }));
                return (false, super::GCI_SIGN_OPPOSITE);
            }

            let cert_id = self.attest(input);
            (true, cert_id)
        }

        fn verify(self: @ContractState, cert_id: felt252) -> bool {
            self.certs.read(cert_id).cert_id == cert_id
        }

        fn certificate(self: @ContractState, cert_id: felt252) -> Certificate {
            let c = self.certs.read(cert_id);
            assert(c.cert_id == cert_id, 'cert not found');
            c
        }

        fn certificate_by_commitments(
            self: @ContractState, c1: felt252, c2: felt252
        ) -> felt252 {
            let ckey = poseidon_hash_span(array![c1, c2].span());
            self.by_commitments.read(ckey)
        }

        fn count(self: @ContractState) -> u64 { self.count.read() }

        fn shield_count(self: @ContractState) -> u64 { self.shields.read() }

        fn rho_star(self: @ContractState, r_milli: u64) -> u64 {
            InternalImpl::_rho_star(r_milli)
        }

        fn effective_sensitivity(
            self: @ContractState, delta_milli: u64, coupling_milli: u64
        ) -> u64 {
            InternalImpl::_eff_sens(delta_milli, coupling_milli)
        }
    }

    // ── Internal ─────────────────────────────────────────────────

    #[generate_trait]
    pub impl InternalImpl of InternalTrait {

        fn _cert_id(m1: felt252, m2: felt252, sp: u8, r: u64, ts: u64) -> felt252 {
            poseidon_hash_span(
                array![m1, m2, sp.into(), r.into(), ts.into()].span()
            )
        }

        /// ρ*(r) × 1_000_000
        ///
        /// Regime 1 (r < 4.0): lookup table
        /// Regime 2 (r ≥ 4.0): (r - ln2/2) / (r·(r-1))
        ///   num = (r_milli - 347) * 1_000_000
        ///   den = r_milli * (r_milli - 1000) / 1000
        ///
        /// Verified numerically (mpmath 65-digit):
        ///   r=4.0 → 304_416  (exact: 304_452, error <0.01%)
        ///   r=5.0 → 232_650  (exact: 232_671, error <0.01%)
        fn _rho_star(r: u64) -> u64 {
            if r < R_MIN       { return 0; }
            if r < 2_500       { return R1_A_MICRO; }
            if r < 3_000       { return R1_B_MICRO; }
            if r < R_R2        { return R1_C_MICRO; }

            let num: u128 = (r - LN2H).into() * 1_000_000_u128;
            let den: u128 = (r.into() * (r - 1_000).into()) / 1_000_u128;
            assert(den > 0, 'rho_star den=0');
            let result: u128 = num / den;
            assert(result < 1_000_000_u128, 'rho_star > 1');
            result.try_into().unwrap()
        }

        /// Δ_eff = Δ · ‖c‖₂
        /// delta_milli × coupling_milli / 1_000 → u128 intermediate for overflow safety
        fn _eff_sens(delta: u64, coupling: u64) -> u64 {
            if coupling == 0 { return delta; }
            let result: u128 = delta.into() * coupling.into() / 1_000_u128;
            result.try_into().expect('eff_sens overflow')
        }
    }

    // ── Tests ────────────────────────────────────────────────────

    #[cfg(test)]
    mod tests {
        use super::*;

        // Sign algebra

        #[test]
        fn test_sign_pp() {
            assert(sign_product(Sign::Positive, Sign::Positive) == Sign::Positive, '+*+=+');
        }
        #[test]
        fn test_sign_nn() {
            assert(sign_product(Sign::Negative, Sign::Negative) == Sign::Positive, '-*-=+');
        }
        #[test]
        fn test_sign_pn() {
            assert(sign_product(Sign::Positive, Sign::Negative) == Sign::Negative, '+*-=-');
            assert(sign_product(Sign::Negative, Sign::Positive) == Sign::Negative, '-*+=-');
        }
        #[test]
        fn test_sign_zero() {
            assert(sign_product(Sign::Zero, Sign::Positive)  == Sign::Zero, '0*+=0');
            assert(sign_product(Sign::Positive, Sign::Zero)  == Sign::Zero, '+*0=0');
            assert(sign_product(Sign::Zero, Sign::Zero)       == Sign::Zero, '0*0=0');
            assert(sign_product(Sign::Zero, Sign::Negative)  == Sign::Zero, '0*-=0');
        }

        // GCI safety

        #[test]
        fn test_gci_safe() {
            assert(gci_safe(Sign::Positive),  'pos safe');
            assert(gci_safe(Sign::Zero),      'zero safe');
            assert(!gci_safe(Sign::Negative), 'neg unsafe');
        }

        // Sign encoding

        #[test]
        fn test_sign_to_u8() {
            assert(sign_to_u8(Sign::Negative) == 0, 'neg=0');
            assert(sign_to_u8(Sign::Zero)     == 1, 'zero=1');
            assert(sign_to_u8(Sign::Positive) == 2, 'pos=2');
        }

        // rho_star: boundary conditions

        #[test]
        fn test_rho_star_below_rmin() {
            assert(InternalImpl::_rho_star(0)     == 0, 'r=0');
            assert(InternalImpl::_rho_star(1_000) == 0, 'r=1');
            assert(InternalImpl::_rho_star(2_079) == 0, 'r<rmin');
        }
        #[test]
        fn test_rho_star_regime1_lookup() {
            assert(InternalImpl::_rho_star(2_080) == 608_463, 'r=2.08');
            assert(InternalImpl::_rho_star(2_499) == 608_463, 'r=2.499');
            assert(InternalImpl::_rho_star(2_500) == 454_151, 'r=2.5');
            assert(InternalImpl::_rho_star(2_999) == 454_151, 'r=2.999');
            assert(InternalImpl::_rho_star(3_000) == 365_688, 'r=3.0');
            assert(InternalImpl::_rho_star(3_999) == 365_688, 'r=3.999');
        }

        // rho_star: regime 2

        #[test]
        fn test_rho_star_r4() {
            // r=4.0 → ~304_416
            let r = InternalImpl::_rho_star(4_000);
            assert(r >= 300_000 && r <= 310_000, 'r=4 regime2 wrong');
        }
        #[test]
        fn test_rho_star_r5() {
            // r=5.0 → ~232_650
            let r = InternalImpl::_rho_star(5_000);
            assert(r >= 228_000 && r <= 237_000, 'r=5 regime2 wrong');
        }
        #[test]
        fn test_rho_star_r10() {
            // r=10 → ~107_255
            let r = InternalImpl::_rho_star(10_000);
            assert(r >= 100_000 && r <= 115_000, 'r=10 regime2 wrong');
        }
        #[test]
        fn test_rho_star_r20() {
            // r=20 → ~51_718
            let r = InternalImpl::_rho_star(20_000);
            assert(r >= 48_000 && r <= 55_000, 'r=20 regime2 wrong');
        }

        // effective_sensitivity

        #[test]
        fn test_eff_sens_unit()     { assert(InternalImpl::_eff_sens(1_000, 1_000) == 1_000, 'unit'); }
        #[test]
        fn test_eff_sens_coupling() { assert(InternalImpl::_eff_sens(1_000, 1_414) == 1_414, 'sqrt2'); }
        #[test]
        fn test_eff_sens_zero()     { assert(InternalImpl::_eff_sens(1_500, 0)     == 1_500, 'zero_c'); }
        #[test]
        fn test_eff_sens_large() {
            assert(InternalImpl::_eff_sens(100_000, 2_000) == 200_000, 'large');
        }

        // Sentinel

        #[test]
        fn test_sentinel() { assert(super::GCI_SIGN_OPPOSITE != 0, 'nonzero'); }
    }
}