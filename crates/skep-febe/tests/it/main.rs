//! The crate's one integration-test target: every suite below is a module of
//! this binary, not a target of its own, so the gate links these tests once
//! instead of once per file. Nothing but module declarations belongs here.

mod attestation;
mod common;
mod concurrency;
mod coordinates;
mod heap;
mod idempotency;
mod issued;
mod lifecycle;
mod list_cost;
mod publication;
mod read_door;
mod reexports;
mod successor;
mod tidy;
mod write_door;
