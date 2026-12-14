//! Shared-sequencer executable entry point. The service lives in the library
//! so its HTTP routes can be exercised in-process by tests.

#[tokio::main]
async fn main() {
    if let Err(error) = absl_sequencerd::run().await {
        eprintln!("absl-sequencerd: {error}");
        std::process::exit(1);
    }
}
