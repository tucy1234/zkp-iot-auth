use super::*;
use crate::attack::{PARTS, replace};
use crate::statement::{COLUMNS, CONSTRAINTS, commit, encode as bytes, nonce, tag};
use p3_air::symbolic::{AirLayout, get_max_constraint_degree, get_symbolic_constraints};
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::{Field, PrimeCharacteristicRing};
use p3_uni_stark::{ConjecturedSecurity, OpeningShape, ProvenSecurity, StarkSecurityParams};
use rand::RngExt;

fn random() -> Digest {
    StdRng::try_from_rng(&mut SysRng).unwrap().random()
}

fn public(k: &Digest, m: usize) -> [F; PUBLIC] {
    let n = nonce(&[7; 16]);
    [commit(k, m), n, tag(k, &n)].concat().try_into().unwrap()
}

#[test]
fn chain_lengths() {
    for (m, rows) in [(1, 256), (4, 256), (255, 256), (256, 512)] {
        let (s, k) = (statement(m, false), random());
        assert_eq!(s.rows, rows);
        let x = public(&k, m);
        let proof = prove(&s, &k, &x, false).unwrap();
        assert!(verify(&s, &x, &parse(&encode(&proof)).unwrap()), "m = {m}");
        // c of a shorter or longer chain must not be accepted.
        for other in [m - 1, m + 1] {
            let mut wrong = x;
            wrong[..WORDS].copy_from_slice(&commit(&k, other));
            assert!(prove(&s, &k, &wrong, false).is_none());
            let forged = prove(&s, &k, &wrong, true).unwrap();
            assert!(!verify(&s, &wrong, &forged), "m = {m}, other = {other}");
        }
    }
}

/// Every single public value must be bound by the proof.
#[test]
fn public_values() {
    let (s, k) = (statement(1, false), random());
    let x = public(&k, 1);
    let proof = prove(&s, &k, &x, false).unwrap();
    for i in 0..PUBLIC {
        let mut wrong = x;
        wrong[i] += F::ONE;
        assert!(!verify(&s, &wrong, &proof), "public value {i}, honest proof");
        assert!(prove(&s, &k, &wrong, false).is_none() || (WORDS..2 * WORDS).contains(&i));
        // The table is honest, but one public value is wrong. For the nonce,
        // prove() uses the changed value, so t is what does not match.
        let forged = prove(&s, &k, &wrong, true).unwrap();
        assert!(!verify(&s, &wrong, &forged), "public value {i}, forged proof");
    }
}

/// A changed cell in any column of the table must break an equation.
#[test]
fn every_column_is_used() {
    let (s, k) = (statement(1, false), random());
    let x = public(&k, 1);
    let table = s.table(&k, &nonce(&[7; 16]));
    let ok = |t: &_| p3_air::check_all_constraints(&s, t, &x, Some(1)).is_ok();
    assert!(ok(&table));
    for row in [0, 1, 2, s.rows - 1] {
        for column in 0..COLUMNS {
            if row == 1 && column == COLUMNS - 1 {
                continue; // in row m, the inverse may have any value
            }
            let mut t = table.clone();
            t.values[row * COLUMNS + column] += F::ONE;
            assert!(!ok(&t), "row {row}, column {column}");
        }
    }
}

#[test]
fn changed_proofs() {
    let (s, k) = (statement(1, false), random());
    let x = public(&k, 1);
    let b = encode(&prove(&s, &k, &x, false).unwrap());
    for (i, name) in PARTS.iter().enumerate() {
        let changed = replace(&b, i).unwrap();
        assert_ne!(changed, b, "{name}");
        assert!(!verify(&s, &x, &parse(&changed).unwrap()), "{name}");
    }
    assert!(!verify(&statement(2, false), &x, &parse(&b).unwrap()));
    assert!(parse(&b[..b.len() - 1]).is_none());
    assert!(parse(&[&b[..], &[0]].concat()).is_none());
}

/// Two proofs of the same statement must not have the same commitments.
#[test]
fn proofs_are_hidden() {
    let (s, k) = (statement(1, false), random());
    let x = public(&k, 1);
    let a = prove(&s, &k, &x, false).unwrap();
    let b = prove(&s, &k, &x, false).unwrap();
    assert!(a.commitments.trace != b.commitments.trace);
    assert!(a.commitments.quotient_chunks != b.commitments.quotient_chunks);
    assert!(a.commitments.random.is_some());
    assert!(a.opened_values.trace_local.iter().zip(&b.opened_values.trace_local).all(|(x, y)| x != y));
    // The secret must not appear as it is in the bytes of the proof.
    let secret = bytes(&k);
    assert!(!encode(&a).windows(8).any(|w| w == &secret[..8]));
}

#[test]
fn encodings() {
    let k = random();
    assert_eq!(crate::statement::decode(&bytes(&k)), Some(k));
    assert!(crate::statement::decode(&[0xff; 32]).is_none());
    assert_eq!(MIN_ROWS, 256);
}

/// The numbers that are fixed in the code, compared with what Plonky3 computes.
#[test]
fn numbers_and_security() {
    for (m, proven) in [(1, 128), (1024, 127)] {
        let s = statement(m, false);
        let layout = AirLayout { main_width: COLUMNS, num_public_values: PUBLIC, ..Default::default() };
        assert_eq!(get_symbolic_constraints(&s, layout).len(), CONSTRAINTS);
        assert_eq!(get_max_constraint_degree(&s, layout, s.rows), 3);

        let fri = fri_parameters(());
        let log_rows = s.rows.ilog2() as usize;
        let p = StarkSecurityParams::from_air::<F, EF, _>(
            fri.security_regime(),
            &s,
            layout,
            TwoAdicMultiplicativeCoset::new(F::ONE, log_rows).unwrap(),
            EF::bits(),
            128, // collision resistance of Keccak-256
            2,
            OpeningShape::hiding(DEGREE),
            fri.grinding_sites(),
        );
        assert_eq!(ConjecturedSecurity::compute_from_params(&p, log_rows + 1).security_bits, 128);
        assert_eq!(ProvenSecurity::compute_from_proof(log_rows + 1, &p).security_bits(), proven);
    }
}
