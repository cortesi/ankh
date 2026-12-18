//! Exercise the operator side of the local quiescence rehearsal.
//! Run the product checks before invoking resume.

mod support;

use std::{env, result};

use ankh_db::quiescence;

/// The caller supplies the original generation and operation on every retry.
#[tokio::main(flavor = "current_thread")]
async fn main() -> support::Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let mut client = support::connect().await?;
    let applied = match args.as_slice() {
        [command] if command == "status" => None,
        [command, generation, operation] if command == "pause" => {
            Some(quiescence::pause(&mut client, generation.parse()?, operation.parse()?).await?)
        }
        [command, generation, operation, writers @ ..] if command == "resume" => {
            let verified = writers.iter().map(|id| id.parse()).collect::<result::Result<Vec<_>,_>>()?;
            Some(quiescence::resume(&mut client, generation.parse()?, operation.parse()?, &verified).await?)
        }
        _ => return Err("expected status or pause GENERATION OPERATION_UUID or resume GENERATION OPERATION_UUID WRITER_UUID...".into()),
    };
    support::report(&client, applied).await
}
