//! The statement: the hash H, and the conditions that a valid proof must satisfy.
//!
//!     c = H(0, k)      repeated m times
//!     t = H(1, k, n)
//!
//! It has the same meaning as the circuit of Groth16 and PLONK. The numbers are
//! different, because a STARK works in a small field: every value of 32 bytes is
//! a list of eight numbers of 31 bits.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::{
    GenericPoseidon2LinearLayersKoalaBear, KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS as HALF_FULL,
    KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_24 as PARTIAL, KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL,
    KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_24_INTERNAL, KoalaBear,
    default_koalabear_poseidon2_24,
};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2_air::{Poseidon2Air, RoundConstants, generate_trace_rows, num_cols};
use p3_symmetric::Permutation;
use p3_uni_stark::SubAirBuilder;

pub type F = KoalaBear;

/// Poseidon2 works on 24 numbers. The first 16 take the input. The last 8 are
/// reserved (about 248 bits); the first of them holds the label 0 or 1.
const WIDTH: usize = 24;
const NONCE_AT: usize = 8;
const LABEL_AT: usize = 16;

/// Length of k, c and t in field elements (about 248 bits).
pub const WORDS: usize = 8;
pub type Digest = [F; WORDS];

/// Public values: c, n, t.
pub const PUBLIC: usize = 3 * WORDS;

type Hash = Poseidon2Air<F, GenericPoseidon2LinearLayersKoalaBear, WIDTH, 3, 0, HALF_FULL, PARTIAL>;
const HASH_COLUMNS: usize = num_cols::<WIDTH, 3, 0, HALF_FULL, PARTIAL>();
/// Number of equations per row.
pub const CONSTRAINTS: usize = 275;
/// The columns of the last round hold the output of the permutation.
const OUTPUT_AT: usize = HASH_COLUMNS - WIDTH;
/// Two more columns: the number of the row, and a helper to find row m.
const ROW_AT: usize = HASH_COLUMNS;
const INVERSE_AT: usize = HASH_COLUMNS + 1;
pub const COLUMNS: usize = HASH_COLUMNS + 2;

/// Reads eight numbers. Only values below the field size are accepted, so that
/// every value has exactly one encoding.
pub fn decode(b: &[u8]) -> Option<Digest> {
    if b.len() != 4 * WORDS {
        return None;
    }
    let mut out = [F::ZERO; WORDS];
    for (x, word) in out.iter_mut().zip(b.chunks_exact(4)) {
        let v = u32::from_le_bytes(word.try_into().unwrap());
        if v >= F::ORDER_U32 {
            return None;
        }
        *x = F::from_u32(v);
    }
    Some(out)
}

pub fn encode(d: &Digest) -> [u8; 4 * WORDS] {
    let mut out = [0; 4 * WORDS];
    for (word, x) in out.chunks_exact_mut(4).zip(d) {
        word.copy_from_slice(&x.as_canonical_u32().to_le_bytes());
    }
    out
}

/// Splits the 16 bytes of the nonce into eight numbers of 16 bits.
pub fn nonce(b: &[u8; 16]) -> Digest {
    std::array::from_fn(|i| F::from_u16(u16::from_le_bytes([b[2 * i], b[2 * i + 1]])))
}

fn state(label: u8, k: &Digest, n: &Digest) -> [F; WIDTH] {
    let mut s = [F::ZERO; WIDTH];
    s[..WORDS].copy_from_slice(k);
    s[NONCE_AT..NONCE_AT + WORDS].copy_from_slice(n);
    s[LABEL_AT] = F::from_u8(label);
    s
}

fn hash(label: u8, k: &Digest, n: &Digest) -> Digest {
    let out = default_koalabear_poseidon2_24().permute(state(label, k, n));
    out[..WORDS].try_into().unwrap()
}

/// c = H(0, k), repeated m times.
pub fn commit(k: &Digest, m: usize) -> Digest {
    (0..m).fold(*k, |u, _| hash(0, &u, &[F::ZERO; WORDS]))
}

/// t = H(1, k, n).
pub fn tag(k: &Digest, n: &Digest) -> Digest {
    hash(1, k, n)
}

/// The conditions as polynomial equations over a table (AIR). Every row
/// computes one hash:
///
///     row 0        t = H(1, k, n)
///     row 1        H(0, k)
///     row i + 1    H(0, output of row i)
///
/// So c is the output of row m. The rows after it only continue the chain. They
/// are needed because hiding the secret requires a table of a minimum size.
pub struct Statement {
    pub m: usize,
    pub rows: usize,
    hash: Hash,
    /// Wrong on purpose, only for security test T4: ignores the nonce.
    pub weak: bool,
}

impl Statement {
    pub fn new(m: usize, rows: usize, weak: bool) -> Self {
        assert!(m >= 1 && m < rows && rows.is_power_of_two());
        Self { m, rows, hash: Hash::new(constants()), weak }
    }

    /// Fills the table for one secret and one nonce.
    pub fn table(&self, k: &Digest, n: &Digest) -> RowMajorMatrix<F> {
        let zero = [F::ZERO; WORDS];
        let mut inputs = vec![state(1, k, n)];
        let mut u = *k;
        while inputs.len() < self.rows {
            inputs.push(state(0, &u, &zero));
            u = hash(0, &u, &zero);
        }
        let hashes =
            generate_trace_rows::<_, GenericPoseidon2LinearLayersKoalaBear, WIDTH, 3, 0, HALF_FULL, PARTIAL>(
                inputs,
                &constants(),
                0,
            );
        let mut values = Vec::with_capacity(self.rows * COLUMNS);
        for (i, row) in hashes.values.chunks_exact(HASH_COLUMNS).enumerate() {
            let distance = F::from_usize(i) - F::from_usize(self.m);
            values.extend_from_slice(row);
            values.push(F::from_usize(i));
            values.push(distance.try_inverse().unwrap_or(F::ZERO));
        }
        RowMajorMatrix::new(values, COLUMNS)
    }

    /// Checks a table against the public values. The prover calls this before
    /// it starts, because Plonky3 itself does not check it.
    pub fn check(&self, table: &RowMajorMatrix<F>, public: &[F; PUBLIC]) -> bool {
        let output = |row: usize| &table.values[row * COLUMNS + OUTPUT_AT..][..WORDS];
        output(self.m) == &public[..WORDS]
            && output(0) == &public[2 * WORDS..]
            && (self.weak || table.values[NONCE_AT..NONCE_AT + WORDS] == public[WORDS..2 * WORDS])
    }
}

fn constants() -> RoundConstants<F, WIDTH, HALF_FULL, PARTIAL> {
    RoundConstants::new(
        KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL,
        KOALABEAR_POSEIDON2_RC_24_INTERNAL,
        KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL,
    )
}

impl BaseAir<F> for Statement {
    fn width(&self) -> usize {
        COLUMNS
    }
    fn num_public_values(&self) -> usize {
        PUBLIC
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for Statement {
    fn eval(&self, b: &mut AB) {
        // Every row is a correct Poseidon2 computation.
        self.hash.eval(&mut SubAirBuilder::<AB, Hash, AB::Var>::new(b, 0..HASH_COLUMNS));

        let main = b.main();
        let (row, next) = (main.current_slice(), main.next_slice());
        let public: Vec<AB::Expr> = b.public_values().iter().map(|&x| x.into()).collect();
        let (c, rest) = public.split_at(WORDS);
        let (n, t) = rest.split_at(WORDS);

        // The label is 1 in the first row and 0 in all others.
        let first = row[LABEL_AT];
        let later = AB::Expr::ONE - first;
        b.when_first_row().assert_one(first);
        b.when_transition().assert_zero(next[LABEL_AT]);
        for i in LABEL_AT + 1..WIDTH {
            b.assert_zero(row[i]);
        }

        // The rows are counted from 0. is_m is 1 in row m and 0 in all others:
        // if the distance is not 0, only its inverse makes the equation true,
        // and if the distance is 0, is_m is 1 for every inverse.
        b.when_first_row().assert_zero(row[ROW_AT]);
        b.when_transition().assert_eq(next[ROW_AT], row[ROW_AT] + AB::Expr::ONE);
        let distance = row[ROW_AT] - AB::Expr::from_usize(self.m);
        let is_m = AB::Expr::ONE - distance.clone() * row[INVERSE_AT];
        b.assert_zero(distance * is_m.clone());

        for i in 0..WORDS {
            let (input, output) = (row[i], row[OUTPUT_AT + i]);
            let nonce = row[NONCE_AT + i];
            if !self.weak {
                b.when_first_row().assert_eq(nonce, n[i].clone());
            }
            b.when(later.clone()).assert_zero(nonce);
            // t is the output of the first row, c is the output of row m.
            b.when_first_row().assert_eq(output, t[i].clone());
            b.when(is_m.clone()).assert_eq(output, c[i].clone());
            // Row 1 starts with the same k as row 0. Then the chain continues.
            b.when_first_row().assert_eq(next[i], input);
            b.when_transition().when(later.clone()).assert_eq(next[i], output);
        }
    }
}
