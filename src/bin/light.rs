//! Header and Merkle proof verification on devices without a node database.
use std::{
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use crt_zkvm::{
    light::LightClient,
    state_proof::{balance_key, token_key},
    transport::agent,
    types::{Amount, Id, NATIVE, decode, format_units, read_json},
};
use serde::{Deserialize, Serialize};

#[derive(Parser)]
#[command(
    name = "shera-light",
    version,
    about = "Verify Shera headers and state over a configured peer"
)]
struct Cli {
    #[arg(long)]
    checkpoint: PathBuf,
    /// Independently obtained genesis header hash.
    #[arg(long)]
    genesis_hash: Option<Id>,
    /// Independently obtained hash of the header in this checkpoint.
    #[arg(long)]
    checkpoint_hash: Option<Id>,
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    Status,
    /// Apply each committee handoff, then the peer's latest header.
    Sync {
        #[arg(long)]
        peer: String,
        #[arg(long, default_value_t = 4096, alias = "max-headers")]
        max_handoffs: u64,
        /// Request the head and a compressed certificate together within an epoch.
        #[arg(long)]
        compact: bool,
    },
    Balance {
        address: Id,
        #[arg(long)]
        peer: String,
        #[arg(long, default_value=NATIVE)]
        token: String,
    },
    Template {
        id: Id,
        #[arg(long)]
        peer: String,
    },
}
/// Canonical field order of a ledger token record. Light builds omit the node types.
#[derive(Deserialize)]
struct TokenMetadata {
    _id: Id,
    number: u64,
    symbol: String,
    _name: String,
    decimals: u8,
    _supply: Amount,
    _issuer: Option<Id>,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum TemplateKind {
    Account,
    Shared,
    Contract,
}
#[derive(Deserialize, Serialize)]
struct VerificationKey {
    commitment: Id,
    log_height: u8,
}
/// Canonical field order of a registry template record.
#[derive(Deserialize, Serialize)]
struct TemplateRecord {
    id: Id,
    name: String,
    version: u32,
    creator: Option<Id>,
    height: u64,
    source: String,
    kind: TemplateKind,
    key: Option<VerificationKey>,
    steps: u16,
    public: u8,
    private: u8,
    cells: u8,
}
fn main() -> Result<()> {
    let cli = Cli::parse();
    let mut light: LightClient = read_json(&cli.checkpoint, 1024 * 1024)?;
    light.check_checkpoint()?;
    if let Some(expected) = cli.genesis_hash {
        ensure!(
            light.genesis_hash == expected,
            "checkpoint has another genesis hash"
        );
    }
    if let Some(expected) = cli.checkpoint_hash {
        ensure!(
            light.header.id()? == expected,
            "checkpoint contains another header"
        );
    }
    match cli.command {
        Command::Status => println!("{}", serde_json::to_string_pretty(&light.header)?),
        Command::Sync {
            peer,
            max_handoffs,
            compact,
        } => {
            if compact {
                light.update_compact(&agent(), &peer, max_handoffs)?;
            } else {
                light.update_bounded(&agent(), &peer, max_handoffs)?;
            }
            replace_checkpoint(&cli.checkpoint, &light)?;
            println!("{}", serde_json::to_string_pretty(&light.header)?);
        }
        Command::Balance {
            address,
            peer,
            token,
        } => {
            let client = agent();
            let raw = light
                .value(&client, &peer, token_key(&token), false)?
                .context("unknown token")?;
            let asset: TokenMetadata = decode(&raw)?;
            ensure!(
                asset.symbol == token && asset.decimals <= 18,
                "invalid token metadata"
            );
            let bytes = light.value(&client, &peer, balance_key(address, asset.number), false)?;
            let amount = bytes
                .map(|v| decode::<Amount>(&v))
                .transpose()?
                .unwrap_or_default();
            println!(
                "{}",
                serde_json::json!({
                    "height":light.header.height,"symbol":token,"balance":format_units(amount.0,asset.decimals)
                })
            );
        }
        Command::Template { id, peer } => {
            let raw = light
                .value(&agent(), &peer, id, true)?
                .context("unknown registry key")?;
            let template: TemplateRecord = decode(&raw)?;
            println!("{}", serde_json::to_string_pretty(&template)?);
        }
    }
    Ok(())
}
fn replace_checkpoint(path: &Path, value: &LightClient) -> Result<()> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer_pretty(&mut file, value)?;
    writeln!(file)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    Ok(())
}
