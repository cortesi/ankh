//! Simulate an enrolled process in an isolated rehearsal database.
//! Use a separate UUID for each simulated writer.

mod support;

use std::env;

use ankh_db::quiescence;

/// Permit deliberate disconnects between registration and acknowledgement.
#[tokio::main(flavor = "current_thread")]
async fn main() -> support::Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let mut client = support::connect().await?;
    match args.as_slice() {
        [command, writer] if command == "register" => {
            quiescence::register(&mut client, writer.parse()?).await?;
        }
        [command, writer, generation] if command == "acknowledge" => {
            quiescence::acknowledge(&mut client, writer.parse()?, generation.parse()?).await?;
        }
        [command, writer] if command == "retire" => {
            quiescence::retire(&mut client, writer.parse()?).await?;
        }
        _ => return Err("expected (register|retire) UUID or acknowledge UUID GENERATION".into()),
    }
    support::report(&client, None).await
}
