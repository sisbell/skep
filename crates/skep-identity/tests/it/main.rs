//! The crate's one integration-test target: every suite below is a module of
//! this binary, not a target of its own, so the gate links these tests once
//! instead of once per file. Nothing but module declarations belongs here.

mod admission;
mod checkpoint;
mod common;
mod entry;
mod entry_frames;
mod fold;
mod grammar;
mod keyset;
mod landing;
mod landing_any;
mod props;
mod read;
mod surface;
mod table;
mod tidy;
mod write_types;
