//! C interface for Go (../stark.go). All values are byte arrays of fixed length:
//! k, c and t have 32 bytes, the nonce has 16.

use crate::attack;
use crate::proof::{self, Proof};
use crate::statement::{self, COLUMNS, CONSTRAINTS, F, PUBLIC};
use rand::{TryRng, rngs::SysRng};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::slice::from_raw_parts;

const OK: i32 = 0;
const REJECTED: i32 = 1;
const PANIC: i32 = 2;

type In32 = *const [u8; 32];
type Out32 = *mut [u8; 32];
type Nonce = *const [u8; 16];

/// Runs f. A panic must not cross the border to Go, so it becomes a code.
fn guard(f: impl FnOnce() -> Option<()>) -> i32 {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Some(())) => OK,
        Ok(None) => REJECTED,
        Err(_) => PANIC,
    }
}

unsafe fn public(c: In32, n: Nonce, t: In32) -> Option<[F; PUBLIC]> {
    let (c, n, t) = unsafe { (&*c, &*n, &*t) };
    let parts = [statement::decode(c)?, statement::nonce(n), statement::decode(t)?];
    parts.concat().try_into().ok()
}

/// Draws a uniformly random secret.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stark_new_secret(k: Out32) -> i32 {
    guard(|| {
        let mut b = [0u8; 32];
        for word in b.chunks_exact_mut(4) {
            loop {
                // 31 random bits, again if they are not below the field size
                let x = SysRng.try_next_u32().ok()? >> 1;
                word.copy_from_slice(&x.to_le_bytes());
                if x < <F as p3_field::PrimeField32>::ORDER_U32 {
                    break;
                }
            }
        }
        unsafe { *k = b };
        Some(())
    })
}

/// Returns OK if v is the encoding of a value.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stark_check_value(v: In32) -> i32 {
    guard(|| statement::decode(unsafe { &*v }).map(|_| ()))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stark_commit(k: In32, m: usize, c: Out32) -> i32 {
    guard(|| {
        let k = statement::decode(unsafe { &*k })?;
        unsafe { *c = statement::encode(&statement::commit(&k, m)) };
        Some(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stark_tag(k: In32, n: Nonce, t: Out32) -> i32 {
    guard(|| {
        let k = statement::decode(unsafe { &*k })?;
        unsafe { *t = statement::encode(&statement::tag(&k, &statement::nonce(&*n))) };
        Some(())
    })
}

/// Fills the table and throws it away. Only to measure how long it takes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stark_solve(k: In32, n: Nonce, m: usize, weak: bool) -> i32 {
    guard(|| {
        let k = statement::decode(unsafe { &*k })?;
        let n = statement::nonce(unsafe { &*n });
        std::hint::black_box(proof::statement(m, weak).table(&k, &n));
        Some(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stark_prove(
    k: In32,
    c: In32,
    n: Nonce,
    t: In32,
    m: usize,
    weak: bool,
    unchecked: bool,
    out: *mut *mut Proof,
) -> i32 {
    guard(|| {
        let k = statement::decode(unsafe { &*k })?;
        let x = unsafe { public(c, n, t) }?;
        let p = proof::prove(&proof::statement(m, weak), &k, &x, unchecked)?;
        unsafe { *out = Box::into_raw(Box::new(p)) };
        Some(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stark_verify(
    c: In32,
    n: Nonce,
    t: In32,
    m: usize,
    weak: bool,
    p: *const Proof,
) -> i32 {
    guard(|| {
        let x = unsafe { public(c, n, t) }?;
        proof::verify(&proof::statement(m, weak), &x, unsafe { &*p }).then_some(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stark_parse(b: *const u8, len: usize, out: *mut *mut Proof) -> i32 {
    guard(|| {
        let p = proof::parse(unsafe { bytes(b, len) })?;
        unsafe { *out = Box::into_raw(Box::new(p)) };
        Some(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stark_encode(p: *const Proof, out: *mut Bytes) -> i32 {
    guard(|| {
        unsafe { *out = Bytes::new(proof::encode(&*p)) };
        Some(())
    })
}

/// Size of the problem: rows and columns of the table, equations per row.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stark_size(m: usize, out: *mut [usize; 3]) -> i32 {
    guard(|| {
        unsafe { *out = [proof::statement(m, false).rows, COLUMNS, CONSTRAINTS] };
        Some(())
    })
}

/// Security test T3: replaces one part of an encoded proof.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stark_attack_replace(b: *const u8, len: usize, part: usize, out: *mut Bytes) -> i32 {
    guard(|| {
        let changed = attack::replace(unsafe { bytes(b, len) }, part)?;
        unsafe { *out = Bytes::new(changed) };
        Some(())
    })
}

/// Name of part number `part`, or REJECTED if there is no such part.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stark_attack_part(part: usize, out: *mut Bytes) -> i32 {
    guard(|| {
        unsafe { *out = Bytes::new(attack::PARTS.get(part)?.as_bytes().to_vec()) };
        Some(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stark_free_proof(p: *mut Proof) {
    if !p.is_null() {
        drop(unsafe { Box::from_raw(p) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stark_free_bytes(b: Bytes) {
    if !b.data.is_null() {
        drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(b.data, b.len)) });
    }
}

/// Bytes that Rust owns until stark_free_bytes.
#[repr(C)]
pub struct Bytes {
    data: *mut u8,
    len: usize,
}

impl Bytes {
    fn new(v: Vec<u8>) -> Self {
        let len = v.len();
        Self { data: Box::into_raw(v.into_boxed_slice()).cast(), len }
    }
}

unsafe fn bytes<'a>(b: *const u8, len: usize) -> &'a [u8] {
    if len == 0 { &[] } else { unsafe { from_raw_parts(b, len) } }
}
