//! Public proofs for a bounded contract execution domain.
pub mod compile;
pub mod model;
pub mod native;
pub mod prover;
pub mod registry;
pub mod verifier;

#[cfg(test)]
thread_local! {static ENTERED:std::cell::Cell<usize>=const { std::cell::Cell::new(0) };}
#[cfg(test)]
mod tests;
