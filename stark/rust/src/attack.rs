//! Tools of the attacker for security test T3: changes one part of a proof.

use crate::proof::{EF, encode, parse};
use crate::statement::F;
use p3_symmetric::MerkleCap;
use rand::{
    RngExt, SeedableRng,
    rngs::{StdRng, SysRng},
};

pub const PARTS: [&str; 19] = [
    "commitment of the table",
    "commitment of the quotient",
    "commitment of the random polynomial",
    "table value at zeta",
    "table value at the next point",
    "quotient value at zeta",
    "random polynomial at zeta",
    "value of a random column",
    "opened table cell",
    "salt of an opened row",
    "hash in a Merkle path",
    "FRI commitment",
    "FRI value",
    "FRI hash in a Merkle path",
    "FRI final value",
    "proof of work (batch)",
    "proof of work (folding)",
    "proof of work (queries)",
    "size of the table",
];

/// Replaces part number `part` by a random value of the same kind.
pub fn replace(b: &[u8], part: usize) -> Option<Vec<u8>> {
    let mut p = parse(b)?;
    let mut rng = StdRng::try_from_rng(&mut SysRng).ok()?;
    let hash: [u8; 32] = rng.random();
    let (x, y): (F, EF) = (rng.random(), rng.random());
    let table = 1; // place of the table among the commitments
    let (hidden, fri) = &mut p.opening_proof;
    match part {
        0 => p.commitments.trace = MerkleCap::new(vec![hash]),
        1 => p.commitments.quotient_chunks = MerkleCap::new(vec![hash]),
        2 => p.commitments.random = Some(MerkleCap::new(vec![hash])),
        3 => p.opened_values.trace_local[0] = y,
        4 => p.opened_values.trace_next.as_mut()?[0] = y,
        5 => p.opened_values.quotient_chunks[0][0] = y,
        6 => p.opened_values.random.as_mut()?[0] = y,
        7 => hidden[table][0][0][0] = y,
        8 => fri.input_openings[table].opened_values[0][0][0] = x,
        9 => fri.input_openings[table].opening_proof.0[0][0][0] = x,
        10 => fri.input_openings[table].opening_proof.1.sibling_hashes[0] = hash,
        11 => fri.commit_phase_commits[0] = MerkleCap::new(vec![hash]),
        12 => fri.commit_phase_openings[0].sibling_values[0][0] = y,
        13 => fri.commit_phase_openings[0].opening_proof.1.sibling_hashes[0] = hash,
        14 => fri.final_poly[0] = y,
        15 => fri.batch_pow_witness = x,
        16 => fri.commit_pow_witnesses[0] = x,
        17 => fri.query_pow_witness = x,
        18 => p.degree_bits += 1,
        _ => return None,
    }
    Some(encode(&p))
}
