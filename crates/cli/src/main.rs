mod client;
mod commands;

use clap::Parser;
use commands::Cli;

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if let Err(err) = commands::run(cli).await {
        eprintln!("Error: {err}");
        std::process::exit(1);
    }
}
