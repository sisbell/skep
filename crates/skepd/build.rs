//! Tells the daemon which commit it is built from, by the one rule that `skep` is told
//! by, so that two programs of one build name one commit (CLIENT-2273, OPS-1421).

#[path = "../skep-cli/build.rs"]
mod skeps;

fn main() {
    skeps::main();
}
