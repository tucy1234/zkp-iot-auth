//! The zk-STARK of the experiment, made with Plonky3. This library has a C
//! interface (ffi.rs), so that the Go programs can call it.

mod attack;
mod ffi;
mod proof;
mod statement;
