//! Settings of the STARK, and the functions prove, encode, parse and verify.

use crate::statement::{Digest, F, PUBLIC, Statement, WORDS};
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::QuinticTrinomialExtensionField;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_keccak::Keccak256Hash;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use p3_uni_stark::StarkConfig;
use rand::{
    SeedableRng,
    rngs::{StdRng, SysRng},
};

/// Random challenges come from a field of 5 * 31 = 155 bits.
const DEGREE: usize = 5;
pub type EF = QuinticTrinomialExtensionField<F>;

// Settings of FRI. With them, the security estimate of Plonky3 is 128 bits, not
// only with the usual conjecture, but also with the proven bounds (127 bits for
// the largest tables). The test in tests.rs calculates this.
const LOG_BLOWUP: usize = 4; // the polynomials are evaluated at 16 times more points
const QUERIES: usize = 60; // positions that the verifier checks
const MAX_LOG_ARITY: usize = 3; // one folding step makes a polynomial up to 8 times shorter
const BATCH_GRINDING: usize = 10; // proof of work in bits, at three places
const COMMIT_GRINDING: usize = 10;
const QUERY_GRINDING: usize = 16;

// Commitments are Merkle trees with Keccak-256. Every leaf gets five random
// numbers (salt), so that the tree does not say anything about unopened leaves.
const SALT: usize = 5;
type LeafHash = SerializingHasher<Keccak256Hash>;
type NodeHash = CompressionFunctionFromHasher<Keccak256Hash, 2, 32>;
type Tree = MerkleTreeHidingMmcs<F, u8, LeafHash, NodeHash, StdRng, 2, 32, SALT>;
type FriTree = ExtensionMmcs<F, EF, Tree>;
/// The hiding variant of FRI adds random rows and columns to the table. This is
/// what makes the proof zero-knowledge.
type Pcs = HidingFriPcs<F, Radix2DitParallel<F>, Tree, FriTree, StdRng>;
type Challenger = SerializingChallenger32<F, HashChallenger<u8, Keccak256Hash, 32>>;
pub type Config = StarkConfig<Pcs, EF, Challenger>;
pub type Proof = p3_uni_stark::Proof<Config>;

/// The smallest table in which the secret can be hidden: 2 * (queries + degree
/// * opened points), rounded up to a power of two.
pub const MIN_ROWS: usize = (2 * (QUERIES + DEGREE * 2)).next_power_of_two();

/// Longer inputs are rejected without reading them. Real proofs have about
/// 180 kB for m = 1 and grow slowly.
const MAX_BYTES: usize = 1 << 20;

pub fn statement(m: usize, weak: bool) -> Statement {
    Statement::new(m, (m + 1).next_power_of_two().max(MIN_ROWS), weak)
}

fn fri_parameters<T>(tree: T) -> FriParameters<T> {
    FriParameters {
        log_blowup: LOG_BLOWUP,
        log_final_poly_len: 0,
        max_log_arity: MAX_LOG_ARITY,
        num_queries: QUERIES,
        batch_proof_of_work_bits: BATCH_GRINDING,
        commit_proof_of_work_bits: COMMIT_GRINDING,
        query_proof_of_work_bits: QUERY_GRINDING,
        mmcs: tree,
    }
}

fn config(s: &Statement) -> Config {
    // New random numbers from the operating system for every proof.
    let random = || StdRng::try_from_rng(&mut SysRng).expect("no random numbers from the system");
    let hash = Keccak256Hash {};
    let tree = Tree::new(LeafHash::new(hash), NodeHash::new(hash), 0, random());
    let fri = fri_parameters(FriTree::new(tree.clone()));
    let pcs = Pcs::new(Radix2DitParallel::default(), tree, fri, DEGREE, random());
    // The label binds every challenge to this statement and to m.
    let label = format!("zkpauth stark v1, m = {}, weak = {}", s.m, s.weak);
    Config::new(pcs, Challenger::from_hasher(label.into_bytes(), hash))
}

/// Creates a proof. Plonky3 does not check the table itself, so this is done
/// here first. An attacker would leave out the check (`unchecked`).
pub fn prove(s: &Statement, k: &Digest, public: &[F; PUBLIC], unchecked: bool) -> Option<Proof> {
    let nonce = public[WORDS..2 * WORDS].try_into().unwrap();
    let table = s.table(k, &nonce);
    if !unchecked && !s.check(&table, public) {
        return None;
    }
    p3_uni_stark::prove(&config(s), s, table, public).ok()
}

pub fn verify(s: &Statement, public: &[F; PUBLIC], proof: &Proof) -> bool {
    // The size of the table is fixed by m. The proof may not choose it.
    proof.degree_bits == s.rows.ilog2() as usize + 1
        && p3_uni_stark::verify(&config(s), s, proof, public).is_ok()
}

pub fn encode(proof: &Proof) -> Vec<u8> {
    postcard::to_allocvec(proof).expect("a proof can always be encoded")
}

/// Accepts exactly one encoding for each proof.
pub fn parse(b: &[u8]) -> Option<Proof> {
    if b.len() > MAX_BYTES {
        return None;
    }
    let proof = postcard::from_bytes(b).ok()?;
    (encode(&proof) == b).then_some(proof)
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
