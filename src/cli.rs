use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Instant,
};

use anyhow::{Context, Result, bail, ensure};
use chrono::NaiveDate;
use clap::{Args, Parser, Subcommand, ValueEnum};
use crt_zkvm::{
    auth::{Scheme, SigningKey},
    chain::{
        Action, Approval, BLOCK_GAS_LIMIT, Deposit, Genesis, Intent, Kind, MAX_BLOCK_TXS,
        MAX_LIFETIME, MAX_TX_BYTES, PROOF_GAS, Policy, Receipt, RoundProposal, SignedTx, Status,
        Validator, scheme_gas,
    },
    circuit::{self, MAX_SOURCE},
    contract,
    identity::{Credential, Enrollment, HolderSecret, Presentation, Request},
    ledger::{self, ContractCall, Ledger},
    network::{self, LightClient},
    proof::{self, MAX_PROOF, VerificationKey},
    staking::{self, DEFAULT_WITHDRAWAL_MS, StakeRules},
    types::{
        Amount, Id, NATIVE, SUPPLY, UNIT, address, decode, encode, format_units, parse_units,
        public, read_json, read_limited, valid_name,
    },
    wallet::{self, DEFAULT, FAUCET, Keys, TREASURY, VALIDATOR},
};
use serde::{Deserialize, Serialize};

const SMALL: usize = 256 * 1024;
const GENESIS_LIMIT: usize = 1024 * 1024;
/// Batch files of calls or transfers.
const BATCH_FILE: usize = 32 * 1024 * 1024;
/// An exported batch is submitted in parts, so it may span many blocks.
const MAX_EXPORT_TXS: usize = 100_000;
const PROOF_JSON: usize = MAX_PROOF * 2 + 8192;

#[derive(Parser)]
#[command(
    name = "shera",
    version,
    about = "Shera Goldilocks STARK blockchain devnet"
)]
struct Cli {
    #[arg(short = 'd', long, global = true, env = "SHERA_DB_PATH")]
    db_path: Option<PathBuf>,
    #[arg(short = 'c', long, global = true, env = "SHERA_CONFIG")]
    config: Option<PathBuf>,
    #[arg(long, global = true, env = "SHERA_WALLET_DIR")]
    wallet_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Create or reopen a chain database.
    Init {
        #[arg(long)]
        chain_id: Option<String>,
        #[arg(long)]
        genesis: Option<PathBuf>,
        #[arg(long)]
        export_genesis: Option<PathBuf>,
        /// Keep only this many recent block bodies and receipts.
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
        retain_blocks: Option<u64>,
    },
    /// Manage local signing keys and on-chain wallet policies.
    Wallet {
        #[command(subcommand)]
        command: WalletCommand,
    },
    /// Transfer SHERA or a custom token.
    Send {
        #[arg(short, long)]
        to: String,
        #[arg(short, long)]
        amount: String,
        #[arg(long,default_value=NATIVE)]
        token: String,
        #[command(flatten)]
        tx: TxArgs,
    },
    /// Send test funds from the configured faucet wallet.
    Faucet {
        #[arg(short, long)]
        address: Option<String>,
        #[arg(long, default_value = "1000")]
        amount: String,
        #[command(flatten)]
        tx: TxArgs,
    },
    /// Create and inspect custom assets.
    Token {
        #[command(subcommand)]
        command: TokenCommand,
    },
    /// Compile and register a private template or a contract.
    Deploy {
        #[arg(long)]
        code: PathBuf,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value_t = 1)]
        version: u32,
        #[arg(long, value_enum, default_value = "account", alias = "scope")]
        kind: TemplateKind,
        #[command(flatten)]
        tx: TxArgs,
    },
    /// Prove a private template call and submit its state update.
    Call {
        template: Id,
        #[arg(long, default_value_t = 0)]
        slot: u64,
        #[arg(long, value_delimiter = ',')]
        public: Vec<u64>,
        #[arg(long)]
        witness_file: Option<PathBuf>,
        #[command(flatten)]
        tx: TxArgs,
    },
    /// Call a contract. Every validator computes the result.
    Invoke {
        contract: Id,
        /// Unsigned 128-bit arguments, comma separated or repeated.
        #[arg(long, value_delimiter = ',')]
        arg: Vec<u128>,
        /// Extra call accounts, by wallet name or address. The sender is account 0.
        #[arg(long)]
        with_account: Vec<String>,
        /// A deposit as SYMBOL:AMOUNT in whole token units.
        #[arg(long)]
        deposit: Vec<String>,
        /// Print the simulated receipt without signing.
        #[arg(long)]
        dry_run: bool,
        #[command(flatten)]
        tx: TxArgs,
    },
    /// Sign many contract calls from several wallets and submit or export them.
    InvokeBatch {
        contract: Id,
        #[arg(long, default_value_t = 200_000)]
        gas_limit: u64,
        /// Heights until the signed calls expire.
        #[arg(long, default_value_t = 128)]
        expires_in: u64,
        #[command(flatten)]
        batch: BatchArgs,
    },
    /// Sign many transfers from several wallets and submit or export them.
    SendBatch {
        /// Heights until the signed transfers expire.
        #[arg(long, default_value_t = 128)]
        expires_in: u64,
        #[command(flatten)]
        batch: BatchArgs,
    },
    /// Inspect the circuit registry.
    Template {
        #[command(subcommand)]
        command: TemplateCommand,
    },
    /// Inspect blocks, receipts, balances and Merkle proofs.
    Query {
        #[command(subcommand)]
        command: QueryCommand,
    },
    /// Submit a previously signed transaction envelope.
    Submit {
        file: PathBuf,
        #[arg(long)]
        peer: Vec<String>,
    },
    /// Start a node or catch up from a peer.
    Node {
        #[command(subcommand)]
        command: NodeCommand,
    },
    /// Generate local validator directories and a shared genesis.
    Devnet(DevnetArgs),
    /// Bond funds to join the validator set or withdraw an expired bond.
    Stake {
        #[command(subcommand)]
        command: StakeCommand,
    },
    /// Follow finality certificates and verify account or registry data.
    Light {
        #[command(subcommand)]
        command: LightCommand,
    },
    /// Generate or verify standalone circuit proofs.
    Proof {
        #[command(subcommand)]
        command: ProofCommand,
    },
    /// Issue and prove age credentials.
    Identity {
        #[command(subcommand)]
        command: IdentityCommand,
    },
    /// Measure real proving and verification on this machine.
    Bench {
        #[arg(long, default_value_t = 5)]
        samples: usize,
        #[arg(long, default_value_t = 256)]
        batch_size: usize,
        /// Signature scheme of the benchmark validator and sender.
        #[arg(long, default_value = "fn-dsa-512", value_parser = Scheme::parse)]
        scheme: Scheme,
    },
}

#[derive(Args)]
struct DevnetArgs {
    directory: PathBuf,
    #[arg(long, default_value_t = 4)]
    validators: usize,
    #[arg(long, default_value_t = 30303)]
    base_port: u16,
    #[arg(long, conflicts_with = "block_millis")]
    block_seconds: Option<u64>,
    #[arg(long, visible_alias = "block-ms")]
    block_millis: Option<u64>,
    #[arg(long, default_value = "shera-dev")]
    chain_id: String,
    #[arg(long, default_value_t = 16)]
    epoch_blocks: u64,
    #[arg(long, default_value_t = 100)]
    minimum_bond: u64,
    #[arg(long)]
    fixed_committee: bool,
    /// Retain recent bodies and receipts on each generated node.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    retain_blocks: Option<u64>,
    /// Milliseconds without transactions before a proposer finalizes an empty block.
    #[arg(long, default_value_t = network::DEFAULT_IDLE_MILLIS)]
    idle_ms: u64,
    /// Make the last N validators reachable only through the first, as
    /// phones behind carrier NAT would be.
    #[arg(long, default_value_t = 0)]
    relayed: usize,
    /// Listen address of every validator, or one per validator in order.
    /// Ports still count up from the base port. Defaults to 127.0.0.1.
    #[arg(long)]
    host: Vec<Ipv4Addr>,
    /// Signature scheme of the validator keys and the faucet, treasury and
    /// default wallets.
    #[arg(long, default_value = "fn-dsa-512", value_parser = Scheme::parse)]
    scheme: Scheme,
}
#[derive(Subcommand)]
enum StakeCommand {
    Bond {
        #[arg(long)]
        validator_wallet: String,
        #[arg(long)]
        amount: String,
        #[arg(long)]
        listen: Option<SocketAddr>,
        #[command(flatten)]
        tx: TxArgs,
    },
    Unbond {
        validator: Id,
        #[command(flatten)]
        tx: TxArgs,
    },
    Withdraw {
        validator: Id,
        #[command(flatten)]
        tx: TxArgs,
    },
    Info {
        validator: Id,
    },
    List,
    Validators,
}

#[derive(Args)]
struct BatchArgs {
    /// JSON array of contract calls or transfers. Signer indexes the --from list.
    file: PathBuf,
    #[arg(long)]
    from: Vec<String>,
    #[arg(long, required_unless_present = "peer", conflicts_with = "peer")]
    out: Option<PathBuf>,
    #[arg(long)]
    peer: Option<String>,
    /// Export each transaction as hex of its canonical bytes instead of JSON.
    #[arg(long, requires = "out")]
    encoded: bool,
    /// Maximum gas price in gwei for every transaction. Defaults to twice
    /// the next base fee. A sender pays only the base fee and any tip.
    #[arg(long)]
    gas_price: Option<String>,
}

/// One transfer in a send-batch file. The amount is in whole token units.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Transfer {
    #[serde(default)]
    signer: usize,
    to: String,
    amount: String,
    #[serde(default = "native_symbol")]
    token: String,
}
fn native_symbol() -> String {
    NATIVE.to_owned()
}

impl BatchArgs {
    /// A submission holds at most one block. An export can hold more, with
    /// consecutive nonces, for a client that submits it in parts.
    fn limit(&self) -> usize {
        if self.out.is_some() {
            MAX_EXPORT_TXS
        } else {
            MAX_BLOCK_TXS
        }
    }
    fn options(&self, lifetime: u64) -> Result<ledger::BatchOptions> {
        Ok(ledger::BatchOptions {
            lifetime,
            limit: self.limit(),
            fee_cap: self
                .gas_price
                .as_deref()
                .map(|price| parse_units(price, 9).map(Amount))
                .transpose()?,
        })
    }
    fn keys(&self, app: &App) -> Result<Vec<SigningKey>> {
        if self.from.is_empty() {
            return Ok(vec![app.keys.load(DEFAULT)?]);
        }
        self.from.iter().map(|name| app.keys.load(name)).collect()
    }
    fn deliver(self, batch: Vec<SignedTx>) -> Result<()> {
        let ids = batch
            .iter()
            .map(|tx| tx.intent.id())
            .collect::<Result<Vec<_>>>()?;
        if let Some(path) = self.out {
            if self.encoded {
                let encoded = batch
                    .iter()
                    .map(|tx| encode(tx).map(hex::encode))
                    .collect::<Result<Vec<_>>>()?;
                write_json(&path, &encoded)?;
            } else {
                write_json(&path, &batch)?;
            }
        } else {
            let peer = self.peer.context("missing submission peer")?;
            let accepted =
                network::send::<Vec<Id>>(&network::agent(), &peer, "submit-batch", &batch)?;
            ensure!(accepted == ids, "peer returned different transaction IDs");
        }
        print_json(&ids)
    }
}

#[derive(Args, Default)]
struct TxArgs {
    #[arg(short = 'f', long)]
    from: Option<String>,
    /// Account address when signing under a multi-key policy.
    #[arg(long)]
    account: Option<Id>,
    #[arg(long)]
    co_signer: Vec<String>,
    #[arg(long)]
    policy_witness_file: Option<PathBuf>,
    #[arg(long)]
    gas_limit: Option<u64>,
    /// Maximum gas price in gwei.
    #[arg(long)]
    gas_price: Option<String>,
    /// Priority fee in gwei.
    #[arg(long, default_value = "0")]
    priority_fee: String,
    /// Heights until the transaction expires.
    #[arg(long, default_value_t = 128)]
    expires_in: u64,
    /// Write the signed envelope to a new file.
    #[arg(long, conflicts_with = "peer")]
    out: Option<PathBuf>,
    /// Submit directly to one or more devnet peers.
    #[arg(long)]
    peer: Vec<String>,
}
#[derive(Subcommand)]
enum WalletCommand {
    Create {
        #[arg(short,long,default_value=DEFAULT)]
        name: String,
        /// fn-dsa-512 signatures are 666 bytes. ml-dsa-44 (FIPS 204) signatures are 2,420.
        #[arg(long, default_value = "fn-dsa-512", value_parser = Scheme::parse)]
        scheme: Scheme,
    },
    List,
    Address {
        #[arg(short,long,default_value=DEFAULT)]
        name: String,
    },
    PublicKey {
        #[arg(short,long,default_value=DEFAULT)]
        name: String,
    },
    /// Print the 32-byte fingerprint used in wallet policies and issuer trust.
    KeyId {
        #[arg(short,long,default_value=DEFAULT)]
        name: String,
    },
    Balance {
        #[arg(short,long,default_value=DEFAULT)]
        wallet: String,
        #[arg(short, long)]
        token: Option<String>,
    },
    Export {
        #[arg(short,long,default_value=DEFAULT)]
        name: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    Import {
        #[arg(short,long,default_value=DEFAULT)]
        name: String,
        #[arg(long)]
        file: PathBuf,
    },
    /// Replace the wallet's spending policy with a key threshold and optional circuit.
    Policy {
        #[arg(long)]
        key: Vec<Id>,
        #[arg(long, default_value_t = 1)]
        threshold: u8,
        #[arg(long)]
        template: Option<Id>,
        #[arg(long,conflicts_with_all=["key","template"])]
        reset: bool,
        #[command(flatten)]
        tx: Box<TxArgs>,
    },
}
#[derive(Subcommand)]
enum TokenCommand {
    Create {
        #[arg(short, long)]
        name: String,
        #[arg(short, long)]
        symbol: String,
        #[arg(long, default_value_t = 18)]
        decimals: u8,
        #[arg(long, default_value = "1000000")]
        supply: String,
        #[command(flatten)]
        tx: Box<TxArgs>,
    },
    List,
    Info {
        symbol: String,
    },
}
#[derive(Subcommand)]
enum TemplateCommand {
    List,
    Info {
        id: Id,
    },
    State {
        id: Id,
        #[arg(long,default_value=DEFAULT)]
        wallet: String,
        #[arg(long, default_value_t = 0)]
        slot: u64,
    },
    /// Show a contract's token account and balances.
    Account {
        contract: Id,
    },
    /// Read a contract storage key, global unless an account is given.
    Storage {
        contract: Id,
        key: u128,
        #[arg(long)]
        account: Option<String>,
    },
}
#[derive(Subcommand)]
enum QueryCommand {
    Status,
    Block {
        height: u64,
    },
    Latest,
    Transaction {
        id: Id,
    },
    Account {
        wallet: String,
    },
    Prove {
        key: Id,
        #[arg(long)]
        registry: bool,
        #[arg(long)]
        height: Option<u64>,
    },
}
#[derive(Subcommand)]
enum NodeCommand {
    Serve {
        #[arg(long)]
        listen: Option<SocketAddr>,
        #[arg(long)]
        peer: Vec<String>,
        #[arg(long,default_value=VALIDATOR)]
        validator: String,
        #[arg(long)]
        observer: bool,
        /// Milliseconds without transactions before a proposer finalizes an empty block.
        #[arg(long)]
        idle_ms: Option<u64>,
        /// Receive this validator's traffic through a relay hub, for a node
        /// that cannot accept connections. Announce the hub as its address.
        #[arg(long)]
        relay: Option<String>,
        /// Serve relay mailboxes for validators that connect outward.
        #[arg(long)]
        relay_hub: bool,
        /// Validators this node sends each batch of transactions to. Each
        /// receiver passes it on to as many more.
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..=32))]
        relay_fanout: Option<u16>,
    },
    /// Follow a peer to its latest block by replaying every block.
    Sync {
        #[arg(long)]
        peer: String,
    },
    /// Join at a peer's latest certified state without replaying history.
    /// Run it again to continue a download that stopped.
    Snapshot {
        #[arg(long)]
        peer: String,
        #[arg(long, required_unless_present = "checkpoint")]
        genesis: Option<PathBuf>,
        /// Start from a light checkpoint that you trust instead of genesis.
        #[arg(long, conflicts_with = "genesis")]
        checkpoint: Option<PathBuf>,
    },
    /// Keep only this many recent block bodies and receipts from now on, and
    /// delete older ones.
    Retain {
        #[arg(value_parser = clap::value_parser!(u64).range(1..))]
        blocks: u64,
    },
}
#[derive(Subcommand)]
enum LightCommand {
    Init {
        #[arg(long)]
        genesis: PathBuf,
        #[arg(long)]
        checkpoint: PathBuf,
    },
    /// Export a checkpoint from this full node's finalized chain.
    Checkpoint {
        #[arg(long)]
        checkpoint: PathBuf,
    },
    Sync {
        #[arg(long)]
        peer: String,
        #[arg(long)]
        checkpoint: PathBuf,
    },
    Balance {
        #[arg(long)]
        peer: String,
        #[arg(long)]
        checkpoint: PathBuf,
        address: Id,
        #[arg(long,default_value=NATIVE)]
        token: String,
    },
    Template {
        #[arg(long)]
        peer: String,
        #[arg(long)]
        checkpoint: PathBuf,
        id: Id,
    },
}
#[derive(Subcommand)]
enum ProofCommand {
    Prove {
        #[arg(long)]
        code: PathBuf,
        #[arg(long)]
        context: Id,
        #[arg(long, value_delimiter = ',')]
        public: Vec<u64>,
        #[arg(long)]
        witness_file: Option<PathBuf>,
        #[arg(long, value_delimiter = ',')]
        old: Vec<u64>,
        #[arg(long)]
        out: PathBuf,
    },
    Verify {
        #[arg(long)]
        code: PathBuf,
        #[arg(long)]
        context: Id,
        file: PathBuf,
    },
}
#[derive(Subcommand)]
enum IdentityCommand {
    Enroll {
        #[arg(long)]
        birth: NaiveDate,
        #[arg(long)]
        secret: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    Issue {
        #[arg(long)]
        enrollment: PathBuf,
        #[arg(long)]
        issuer: String,
        #[arg(long)]
        expires: NaiveDate,
        #[arg(long)]
        out: PathBuf,
    },
    ProveAge {
        #[arg(long)]
        secret: PathBuf,
        #[arg(long)]
        credential: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[command(flatten)]
        request: AgeRequest,
    },
    VerifyAge {
        #[arg(long)]
        presentation: PathBuf,
        #[arg(long)]
        issuer_key: Id,
        #[command(flatten)]
        request: AgeRequest,
    },
}
#[derive(Args)]
struct AgeRequest {
    #[arg(long)]
    minimum_age: u8,
    #[arg(long)]
    as_of: NaiveDate,
    #[arg(long)]
    challenge: Id,
}
impl From<AgeRequest> for Request {
    fn from(r: AgeRequest) -> Self {
        Self {
            minimum_age: r.minimum_age,
            as_of: r.as_of,
            challenge: r.challenge,
        }
    }
}
#[derive(Clone, Copy, ValueEnum)]
enum TemplateKind {
    Account,
    Shared,
    Contract,
}
impl From<TemplateKind> for Kind {
    fn from(k: TemplateKind) -> Self {
        match k {
            TemplateKind::Account => Self::Account,
            TemplateKind::Shared => Self::Shared,
            TemplateKind::Contract => Self::Contract,
        }
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Config {
    chain: ChainConfig,
    storage: StorageConfig,
    network: NetworkConfig,
}
#[derive(Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ChainConfig {
    chain_id: String,
    timestamp: u64,
    block_millis: u64,
    staking: Option<StakeRules>,
}
impl Default for ChainConfig {
    fn default() -> Self {
        Self {
            chain_id: "shera-dev".to_owned(),
            timestamp: 1_700_000_000_000,
            block_millis: 0,
            staking: None,
        }
    }
}
#[derive(Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct StorageConfig {
    db_path: PathBuf,
    wallet_dir: Option<PathBuf>,
}
impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            db_path: "data/shera.db".into(),
            wallet_dir: None,
        }
    }
}
#[derive(Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct NetworkConfig {
    listen: SocketAddr,
    peers: Vec<String>,
    idle_millis: u64,
    relay: Option<String>,
    relay_hub: bool,
}
impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 30303)),
            peers: Vec::new(),
            idle_millis: network::DEFAULT_IDLE_MILLIS,
            relay: None,
            relay_hub: false,
        }
    }
}
impl Config {
    fn read(path: Option<&Path>) -> Result<Self> {
        let p = path.unwrap_or(Path::new("config.toml"));
        if path.is_none() && !p.try_exists()? {
            return Ok(Self::default());
        }
        let bytes = read_limited(p, SMALL)?;
        toml::from_str(std::str::from_utf8(&bytes)?)
            .with_context(|| format!("reading {}", p.display()))
    }
}
struct App {
    db: PathBuf,
    keys: Keys,
    config: Config,
}
impl App {
    fn ledger(&self) -> Result<Ledger> {
        Ledger::open(&self.db)
    }
    fn genesis(&self, chain_id: String, validators: Vec<Validator>) -> Result<Genesis> {
        valid_name(&chain_id)?;
        let default = address(public(&self.keys.ensure(DEFAULT)?));
        let faucet = address(public(&self.keys.ensure(FAUCET)?));
        let maintenance = address(public(&self.keys.ensure(TREASURY)?));
        let mut allocations = BTreeMap::from([
            (default, Amount(1_000_000 * UNIT)),
            (faucet, Amount(10_000_000 * UNIT)),
            (maintenance, Amount(SUPPLY - 11_000_000 * UNIT)),
        ]);
        if self.config.chain.staking.is_some() {
            for validator in &validators {
                let locked = u128::from(validator.power) * UNIT;
                let treasury = allocations
                    .get_mut(&maintenance)
                    .expect("allocated treasury");
                treasury.0 = treasury
                    .0
                    .checked_sub(locked)
                    .context("initial validator bonds exceed treasury")?;
                let account = allocations.entry(address(validator.key)).or_default();
                account.0 = account
                    .0
                    .checked_add(locked)
                    .context("validator allocation overflow")?;
            }
        }
        Ok(Genesis {
            protocol: crt_zkvm::chain::VERSION,
            chain_id,
            timestamp: self.config.chain.timestamp,
            block_millis: self.config.chain.block_millis,
            staking: self.config.chain.staking.clone(),
            allocations,
            maintenance,
            faucet: Some(faucet),
            faucet_limit: Amount(100_000 * UNIT),
            validators,
        })
    }
    fn init(
        &self,
        chain_id: Option<String>,
        genesis: Option<PathBuf>,
        export: Option<PathBuf>,
        retain_blocks: Option<u64>,
    ) -> Result<()> {
        let mut ledger = if let Some(file) = genesis {
            let g: Genesis = read_json(&file, GENESIS_LIMIT)?;
            if let Some(id) = chain_id {
                ensure!(g.chain_id == id, "chain ID differs from genesis");
            }
            Ledger::initialize(&self.db, g)?
        } else if self.db.try_exists()? {
            let ledger = self.ledger()?;
            if let Some(id) = chain_id {
                ensure!(
                    ledger.genesis().chain_id == id,
                    "database already belongs to another chain"
                );
            }
            ledger
        } else {
            let id = chain_id.unwrap_or_else(|| self.config.chain.chain_id.clone());
            let key = self.keys.ensure(VALIDATOR)?;
            Ledger::initialize(
                &self.db,
                self.genesis(
                    id,
                    vec![Validator::new(
                        key.verifying_key().clone(),
                        self.config
                            .chain
                            .staking
                            .as_ref()
                            .map_or(1, |r| (r.minimum_bond.0 / UNIT) as u64),
                    )],
                )?,
            )?
        };
        if let Some(window) = retain_blocks {
            ledger.retain_blocks(window)?;
        }
        if let Some(file) = export {
            write_json(&file, ledger.genesis())?;
        }
        print_json(&ledger.head()?)
    }
    /// An unsigned intent for the sender with fees from the current head.
    fn draft(&self, ledger: &Ledger, action: Action, tx: &TxArgs, sender: Id) -> Result<Intent> {
        let head = ledger.head()?;
        let tip = parse_units(&tx.priority_fee, 9)?;
        let fee_cap = if let Some(price) = &tx.gas_price {
            parse_units(price, 9)?
        } else {
            head.child_fee()?
                .checked_mul(2)
                .and_then(|n| n.checked_add(tip))
                .context("fee cap overflow")?
        };
        Ok(Intent {
            chain: ledger.id(),
            sender,
            nonce: ledger.next_nonce(sender)?,
            expires: head
                .height
                .checked_add(tx.expires_in.clamp(1, MAX_LIFETIME))
                .context("expiry overflow")?,
            gas_limit: 0,
            fee_cap: Amount(fee_cap),
            tip: Amount(tip),
            action,
        })
    }
    fn sender(&self, tx: &TxArgs, default_wallet: &str) -> Result<Id> {
        match tx.account {
            Some(account) => Ok(account),
            None => Ok(address(public(
                &self
                    .keys
                    .load(tx.from.as_deref().unwrap_or(default_wallet))?,
            ))),
        }
    }
    /// Print the receipt an action would produce now, without signing it.
    fn preview(&self, action: Action, tx: &TxArgs) -> Result<()> {
        let ledger = self.ledger()?;
        let mut intent = self.draft(&ledger, action, tx, self.sender(tx, DEFAULT)?)?;
        intent.gas_limit = match tx.gas_limit {
            Some(limit) => limit,
            None => affordable_gas(&ledger, &intent)?,
        };
        print_json(&ledger.simulate(intent)?)
    }
    fn transact(
        &self,
        action: Action,
        tx: TxArgs,
        witness: Vec<u64>,
        default_wallet: &str,
    ) -> Result<()> {
        let ledger = self.ledger()?;
        let names = std::iter::once(tx.from.as_deref().unwrap_or(default_wallet))
            .chain(tx.co_signer.iter().map(String::as_str));
        let keys = names
            .map(|n| self.keys.load(n))
            .collect::<Result<Vec<_>>>()?;
        let sender = tx.account.unwrap_or_else(|| address(public(&keys[0])));
        let info = ledger.account(sender)?;
        let policy_witness = read_witness(tx.policy_witness_file.as_deref())?;
        let mut intent = self.draft(&ledger, action, &tx, sender)?;
        let policy = info.policy.as_ref().is_some_and(|p| p.template.is_some());
        intent.gas_limit = match tx.gas_limit {
            Some(limit) => limit,
            // Each ML-DSA-44 signer adds the cost of its signature.
            None => (estimate_gas(&ledger, &intent, policy)?
                + keys.iter().map(|k| scheme_gas(k.scheme())).sum::<u64>())
            .min(BLOCK_GAS_LIMIT),
        };
        let signers: Vec<_> = keys.iter().collect();
        let envelope = ledger.prove_transaction(intent, &signers, &witness, &policy_witness)?;
        if let Some(out) = tx.out {
            write_json(&out, &envelope)?;
            println!("{}", envelope.intent.id()?);
            return Ok(());
        }
        self.submit(envelope, &tx.peer)
    }
    fn submit(&self, tx: SignedTx, peers: &[String]) -> Result<()> {
        if !peers.is_empty() {
            let client = network::agent();
            let mut accepted = false;
            for peer in peers {
                match network::send::<Id>(&client, peer, "submit", &tx) {
                    Ok(id) => {
                        ensure!(
                            id == tx.intent.id()?,
                            "peer returned a different transaction ID"
                        );
                        accepted = true;
                    }
                    Err(e) => eprintln!("{peer}: {e:#}"),
                }
            }
            ensure!(accepted, "no peer accepted the transaction");
            println!("{}", tx.intent.id()?);
            return Ok(());
        }
        let mut ledger = self.ledger()?;
        if ledger.committee()?.members.len() == 1 && self.keys.exists(VALIDATOR)? {
            let key = self.keys.load(VALIDATOR)?;
            let (_, r) = ledger.seal(&key, vec![tx])?;
            return print_json(&r[0]);
        }
        println!("{}", ledger.enqueue(&tx)?);
        Ok(())
    }
}
/// The largest gas limit the sender's SHERA covers, capped at the block limit.
fn affordable_gas(ledger: &Ledger, intent: &Intent) -> Result<u64> {
    let spendable = ledger
        .balance(intent.sender, NATIVE)?
        .saturating_sub(intent.action.native_value());
    let limit = (spendable / intent.fee_cap.0.max(1)).min(u128::from(BLOCK_GAS_LIMIT));
    Ok(limit as u64)
}
/// Intrinsic gas, or a simulated contract call plus a quarter for state changes
/// before inclusion. A call that would fail is refused unless a limit is given.
fn estimate_gas(ledger: &Ledger, intent: &Intent, policy_proof: bool) -> Result<u64> {
    let t = if let Action::Call { template, .. } = &intent.action {
        Some(ledger.template(*template)?)
    } else {
        None
    };
    let intrinsic = intent.action.gas(t.as_ref(), policy_proof)?;
    if !matches!(intent.action, Action::Invoke { .. }) {
        return Ok(intrinsic);
    }
    let mut probe = intent.clone();
    probe.gas_limit = affordable_gas(ledger, intent)?;
    let receipt = ledger.simulate(probe)?;
    if let Status::Failed(reason) = &receipt.status {
        bail!("the contract call would fail: {reason}. Pass --gas-limit to submit it anyway");
    }
    let extra = if policy_proof { PROOF_GAS } else { 0 };
    Ok((receipt.gas_used + receipt.gas_used / 4 + extra).clamp(intrinsic, BLOCK_GAS_LIMIT))
}
fn parse_deposit(ledger: &Ledger, text: &str) -> Result<Deposit> {
    let (symbol, amount) = text.split_once(':').context("a deposit is SYMBOL:AMOUNT")?;
    let token = ledger.token(symbol)?;
    Ok(Deposit {
        symbol: token.symbol,
        amount: Amount(parse_units(amount, token.decimals)?),
    })
}
fn read_code(path: &Path) -> Result<String> {
    Ok(String::from_utf8(read_limited(path, MAX_SOURCE)?)?)
}
fn read_witness(path: Option<&Path>) -> Result<Vec<u64>> {
    path.map(|p| read_json(p, 1024))
        .transpose()
        .map(Option::unwrap_or_default)
}
fn print_json(value: &impl Serialize) -> Result<()> {
    let mut out = std::io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, value)?;
    writeln!(out)?;
    Ok(())
}
fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    atomic_json(path, value, false)
}
fn atomic_json(path: &Path, value: &impl Serialize, replace: bool) -> Result<()> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    {
        let mut out = std::io::BufWriter::new(&mut file);
        serde_json::to_writer(&mut out, value)?;
        out.write_all(b"\n")?;
        out.flush()?;
    }
    file.as_file().sync_all()?;
    if replace {
        file.persist(path)?;
    } else {
        file.persist_noclobber(path)?;
    }
    Ok(())
}

pub fn run() -> Result<()> {
    let cli = Cli::parse();
    let config = Config::read(cli.config.as_deref())?;
    let db = cli
        .db_path
        .unwrap_or_else(|| config.storage.db_path.clone());
    let keys = cli
        .wallet_dir
        .or_else(|| config.storage.wallet_dir.clone())
        .map_or_else(|| Keys::for_db(&db), Keys::new);
    let app = App { db, keys, config };
    match cli.command {
        Command::Init {
            chain_id,
            genesis,
            export_genesis,
            retain_blocks,
        } => app.init(chain_id, genesis, export_genesis, retain_blocks),
        Command::Wallet { command } => wallet_command(&app, command),
        Command::Send {
            to,
            amount,
            token,
            tx,
        } => {
            let t = app.ledger()?.token(&token)?;
            app.transact(
                Action::Send {
                    to: app.keys.resolve(&to)?,
                    symbol: token,
                    amount: Amount(parse_units(&amount, t.decimals)?),
                },
                tx,
                Vec::new(),
                DEFAULT,
            )
        }
        Command::Faucet {
            address,
            amount,
            tx,
        } => {
            let dest = app.keys.resolve(address.as_deref().unwrap_or(DEFAULT))?;
            app.transact(
                Action::Faucet {
                    to: dest,
                    amount: Amount(parse_units(&amount, 18)?),
                },
                tx,
                Vec::new(),
                FAUCET,
            )
        }
        Command::Token { command } => match command {
            TokenCommand::Create {
                name,
                symbol,
                decimals,
                supply,
                tx,
            } => app.transact(
                Action::CreateToken {
                    name,
                    symbol,
                    decimals,
                    supply: Amount(parse_units(&supply, decimals)?),
                },
                *tx,
                Vec::new(),
                DEFAULT,
            ),
            TokenCommand::List => print_json(&app.ledger()?.tokens()?),
            TokenCommand::Info { symbol } => print_json(&app.ledger()?.token(&symbol)?),
        },
        Command::Deploy {
            code,
            name,
            version,
            kind,
            tx,
        } => {
            let name = name
                .or_else(|| code.file_stem().and_then(|s| s.to_str()).map(str::to_owned))
                .context("missing template name")?;
            let source = read_code(&code)?;
            let kind = Kind::from(kind);
            if kind == Kind::Contract {
                contract::compile(&source)?;
            }
            app.transact(
                Action::Deploy {
                    name,
                    version,
                    kind,
                    source,
                },
                tx,
                Vec::new(),
                DEFAULT,
            )
        }
        Command::Call {
            template,
            slot,
            public,
            witness_file,
            tx,
        } => app.transact(
            Action::Call {
                template,
                slot,
                public,
                outputs: Vec::new(),
            },
            tx,
            read_witness(witness_file.as_deref())?,
            DEFAULT,
        ),
        Command::Invoke {
            contract,
            arg,
            with_account,
            deposit,
            dry_run,
            tx,
        } => {
            let ledger = app.ledger()?;
            let accounts = with_account
                .iter()
                .map(|a| app.keys.resolve(a))
                .collect::<Result<Vec<_>>>()?;
            let deposits = deposit
                .iter()
                .map(|d| parse_deposit(&ledger, d))
                .collect::<Result<Vec<_>>>()?;
            drop(ledger);
            let action = Action::Invoke {
                contract,
                args: arg.into_iter().map(Amount).collect(),
                accounts,
                deposits,
            };
            if dry_run {
                app.preview(action, &tx)
            } else {
                app.transact(action, tx, Vec::new(), DEFAULT)
            }
        }
        Command::InvokeBatch {
            contract,
            gas_limit,
            expires_in,
            batch,
        } => {
            let calls: Vec<ContractCall> = read_json(&batch.file, BATCH_FILE)?;
            let txs = app.ledger()?.sign_contract_calls(
                contract,
                &batch.keys(&app)?,
                calls,
                gas_limit,
                batch.options(expires_in)?,
            )?;
            batch.deliver(txs)
        }
        Command::SendBatch { expires_in, batch } => {
            let transfers: Vec<Transfer> = read_json(&batch.file, BATCH_FILE)?;
            let ledger = app.ledger()?;
            let mut decimals = BTreeMap::new();
            let mut actions = Vec::with_capacity(transfers.len());
            for t in transfers {
                let places = match decimals.get(&t.token) {
                    Some(&places) => places,
                    None => {
                        let places = ledger.token(&t.token)?.decimals;
                        decimals.insert(t.token.clone(), places);
                        places
                    }
                };
                let action = Action::Send {
                    to: app.keys.resolve(&t.to)?,
                    amount: Amount(parse_units(&t.amount, places)?),
                    symbol: t.token,
                };
                let gas = action.gas(None, false)?;
                actions.push((t.signer, action, gas));
            }
            let txs =
                ledger.sign_actions(&batch.keys(&app)?, actions, batch.options(expires_in)?)?;
            batch.deliver(txs)
        }
        Command::Template { command } => match command {
            TemplateCommand::List => print_json(&app.ledger()?.templates()?),
            TemplateCommand::Info { id } => {
                let mut info = serde_json::to_value(app.ledger()?.template(id)?)?;
                // Contracts name a template by these halves in CALL, ACELL and SCELL.
                info["words"] = serde_json::to_value(crt_zkvm::contract::id_words(id).map(Amount))?;
                print_json(&info)
            }
            TemplateCommand::State { id, wallet, slot } => {
                print_json(&app.ledger()?.slot(id, app.keys.resolve(&wallet)?, slot)?)
            }
            TemplateCommand::Account { contract } => {
                let l = app.ledger()?;
                let holder = crt_zkvm::state_proof::contract_account(contract);
                let mut balances = BTreeMap::new();
                for t in l.tokens()? {
                    balances.insert(
                        t.symbol.clone(),
                        format_units(l.balance(holder, &t.symbol)?, t.decimals),
                    );
                }
                print_json(&serde_json::json!({"address":holder,"balances":balances}))
            }
            TemplateCommand::Storage {
                contract,
                key,
                account,
            } => {
                let owner = account.map(|a| app.keys.resolve(&a)).transpose()?;
                let value = app.ledger()?.contract_value(contract, owner, key)?;
                print_json(&Amount(value))
            }
        },
        Command::Query { command } => query(&app, command),
        Command::Submit { file, peer } => app.submit(read_json(&file, 3 * MAX_TX_BYTES)?, &peer),
        Command::Node { command } => match command {
            NodeCommand::Serve {
                listen,
                mut peer,
                validator,
                observer,
                idle_ms,
                relay,
                relay_hub,
                relay_fanout,
            } => {
                peer.extend(app.config.network.peers.clone());
                peer.sort();
                peer.dedup();
                let key = if observer {
                    None
                } else {
                    Some(app.keys.load(&validator)?)
                };
                network::serve(
                    &app.db,
                    listen.unwrap_or(app.config.network.listen),
                    peer,
                    key,
                    idle_ms.unwrap_or(app.config.network.idle_millis),
                    network::Relay {
                        hub: relay_hub || app.config.network.relay_hub,
                        upstream: relay.or_else(|| app.config.network.relay.clone()),
                    },
                    relay_fanout.map_or(network::DEFAULT_RELAY_FANOUT, usize::from),
                )
            }
            NodeCommand::Sync { peer } => {
                let client = network::download_agent();
                let head = network::synchronize(&mut app.ledger()?, &client, &peer)?;
                print_json(&head)
            }
            NodeCommand::Snapshot {
                peer,
                genesis,
                checkpoint,
            } => {
                let light = match (genesis, checkpoint) {
                    (Some(file), _) => LightClient::new(read_json(&file, GENESIS_LIMIT)?)?,
                    (None, Some(file)) => read_json(&file, GENESIS_LIMIT)?,
                    (None, None) => bail!("snapshot needs a genesis file or a checkpoint"),
                };
                let client = network::download_agent();
                let head = network::snapshot(&app.db, light, &client, &peer)?;
                print_json(&head)
            }
            NodeCommand::Retain { blocks } => {
                let mut ledger = app.ledger()?;
                ledger.retain_blocks(blocks)?;
                print_json(&serde_json::json!({
                    "height": ledger.head()?.height,
                    "retained_blocks": blocks
                }))
            }
        },
        Command::Devnet(args) => devnet(args),
        Command::Stake { command } => stake_command(&app, command),
        Command::Light { command } => light(&app, command),
        Command::Proof { command } => detached(&app, command),
        Command::Identity { command } => identity_command(&app, command),
        Command::Bench {
            samples,
            batch_size,
            scheme,
        } => bench(samples, batch_size, scheme),
    }
}
fn wallet_command(app: &App, command: WalletCommand) -> Result<()> {
    match command {
        WalletCommand::Create { name, scheme } => {
            let secret = app.keys.create_with(&name, scheme)?;
            let key = secret.verifying_key();
            print_json(
                &serde_json::json!({"name":name,"scheme":scheme.name(),"address":address(key.id()),"key_id":key.id(),"public_key":key}),
            )
        }
        WalletCommand::List => {
            let list = app.keys.list()?;
            let db = if app.db.try_exists()? {
                Some(app.ledger()?)
            } else {
                None
            };
            let mut results = Vec::new();
            for (name, addr, key) in list {
                let balance = db
                    .as_ref()
                    .map(|l| l.balance(addr, NATIVE).map(|n| format_units(n, 18)))
                    .transpose()?;
                results.push(
                    serde_json::json!({"name":name,"address":addr,"key_id":key,"shera":balance}),
                );
            }
            print_json(&results)
        }
        WalletCommand::Address { name } => {
            println!("{}", app.keys.resolve(&name)?);
            Ok(())
        }
        WalletCommand::PublicKey { name } => {
            println!("{}", app.keys.load(&name)?.verifying_key());
            Ok(())
        }
        WalletCommand::KeyId { name } => {
            println!("{}", public(&app.keys.load(&name)?));
            Ok(())
        }
        WalletCommand::Balance { wallet, token } => {
            let l = app.ledger()?;
            let a = app.keys.resolve(&wallet)?;
            let tokens = match token {
                Some(s) => vec![l.token(&s)?],
                None => l.tokens()?,
            };
            let mut balances = BTreeMap::new();
            for t in tokens {
                let n = format_units(l.balance(a, &t.symbol)?, t.decimals);
                balances.insert(t.symbol, n);
            }
            print_json(&balances)
        }
        WalletCommand::Export { name, out } => {
            let key = app.keys.load(&name)?;
            if let Some(out) = out {
                wallet::write_secret(&out, &key)?;
            } else {
                print!("{}", *wallet::encode(&key));
            }
            Ok(())
        }
        WalletCommand::Import { name, file } => {
            let key = wallet::decode(std::str::from_utf8(&read_limited(&file, 128)?)?)?;
            app.keys.import(&name, &key)?;
            println!("{}", address(public(&key)));
            Ok(())
        }
        WalletCommand::Policy {
            mut key,
            threshold,
            template,
            reset,
            tx,
        } => {
            let policy = if reset {
                None
            } else {
                if key.is_empty() {
                    key.push(public(
                        &app.keys.load(tx.from.as_deref().unwrap_or(DEFAULT))?,
                    ));
                }
                key.sort();
                Some(Policy {
                    keys: key,
                    threshold,
                    template,
                })
            };
            app.transact(Action::SetPolicy { policy }, *tx, Vec::new(), DEFAULT)
        }
    }
}
fn query(app: &App, command: QueryCommand) -> Result<()> {
    let l = app.ledger()?;
    match command {
        QueryCommand::Status => {
            print_json(&serde_json::json!({"chain_id":l.genesis().chain_id,"head":l.head()?}))
        }
        QueryCommand::Block { height } => print_json(&l.block(height)?.context("block not found")?),
        QueryCommand::Latest => print_json(&l.block(l.head()?.height)?.context("block not found")?),
        QueryCommand::Transaction { id } => {
            let receipt: Receipt = l.receipt(id)?.context("transaction not finalized")?;
            print_json(&receipt)
        }
        QueryCommand::Account { wallet } => print_json(&l.account(app.keys.resolve(&wallet)?)?),
        QueryCommand::Prove {
            key,
            registry,
            height,
        } => print_json(&l.path(height.unwrap_or(l.head()?.height), key, registry)?),
    }
}
fn stake_command(app: &App, command: StakeCommand) -> Result<()> {
    match command {
        StakeCommand::Bond {
            validator_wallet,
            amount,
            listen,
            tx,
        } => {
            let key = app.keys.load(&validator_wallet)?;
            let owner = tx
                .account
                .unwrap_or(app.keys.resolve(tx.from.as_deref().unwrap_or(DEFAULT))?);
            let g = app.ledger()?.id();
            let possession = key.sign(staking::possession_message(
                g,
                owner,
                key.verifying_key().id(),
                listen,
            ));
            let action = Action::Bond {
                validator_key: key.verifying_key().clone(),
                amount: Amount(parse_units(&amount, 18)?),
                possession,
                peer: listen,
            };
            app.transact(action, tx, Vec::new(), DEFAULT)
        }
        StakeCommand::Unbond { validator, tx } => {
            app.transact(Action::Unbond { validator }, tx, Vec::new(), DEFAULT)
        }
        StakeCommand::Withdraw { validator, tx } => {
            app.transact(Action::Withdraw { validator }, tx, Vec::new(), DEFAULT)
        }
        StakeCommand::Info { validator } => print_json(
            &app.ledger()?
                .bond(validator)?
                .context("unknown validator bond")?,
        ),
        StakeCommand::List => print_json(&app.ledger()?.bonds()?),
        StakeCommand::Validators => print_json(&app.ledger()?.committee()?),
    }
}
fn devnet(args: DevnetArgs) -> Result<()> {
    let DevnetArgs {
        directory,
        validators: count,
        base_port,
        block_seconds,
        block_millis,
        chain_id,
        epoch_blocks,
        minimum_bond,
        fixed_committee,
        retain_blocks,
        idle_ms,
        relayed,
        host,
        scheme,
    } = args;
    let dir = &directory;
    let interval = if let Some(seconds) = block_seconds {
        seconds
            .checked_mul(1000)
            .context("block interval overflows")?
    } else {
        block_millis.unwrap_or(12_000)
    };
    valid_name(&chain_id)?;
    ensure!(
        (1..=crt_zkvm::chain::MAX_VALIDATORS).contains(&count),
        "invalid validator count"
    );
    ensure!(
        relayed < count,
        "the first validator must be reachable to relay"
    );
    ensure!(
        host.len() <= 1 || host.len() == count,
        "give one --host for every validator or one per validator"
    );
    let host_of = |i: usize| {
        IpAddr::V4(
            host.get(i)
                .or(host.first())
                .copied()
                .unwrap_or(Ipv4Addr::LOCALHOST),
        )
    };
    ensure!(
        (50..=3_600_000).contains(&interval),
        "block interval must be between 50 and 3600000 milliseconds"
    );
    let rules = (!fixed_committee).then_some(StakeRules {
        epoch_blocks,
        minimum_bond: Amount(u128::from(minimum_bond) * UNIT),
        withdrawal_delay_ms: DEFAULT_WITHDRAWAL_MS
            .max(interval.saturating_mul(epoch_blocks).saturating_mul(2)),
    });
    if let Some(rules) = &rules {
        rules.validate(interval)?;
    }
    let initial = rules.as_ref().map_or(1, |_| minimum_bond);
    ensure!(
        base_port != 0 && base_port.checked_add(count as u16 - 1).is_some(),
        "invalid port range"
    );
    fs::create_dir(dir).with_context(|| format!("creating {}", dir.display()))?;
    let dir = dir.canonicalize()?;
    let timestamp = network::now()?;
    let client = App {
        db: dir.join("node-0/shera.db"),
        keys: Keys::new(dir.join("wallets")),
        config: Config {
            chain: ChainConfig {
                chain_id: chain_id.clone(),
                timestamp,
                block_millis: interval,
                staking: rules,
            },
            ..Default::default()
        },
    };
    let mut nodes = Vec::new();
    let mut pubs = Vec::new();
    let hub = SocketAddr::new(host_of(0), base_port);
    for i in 0..count {
        let root = dir.join(format!("node-{i}"));
        fs::create_dir(&root)?;
        let db = root.join("shera.db");
        let bind = SocketAddr::new(host_of(i), base_port + i as u16);
        let key = Keys::for_db(&db).create_with(VALIDATOR, scheme)?;
        // A relayed validator announces the hub and never receives connections.
        let announced = if i >= count - relayed { hub } else { bind };
        pubs.push(Validator::new(key.verifying_key().clone(), initial).with_peer(Some(announced)));
        nodes.push((root, db, bind));
    }
    for name in [DEFAULT, FAUCET, TREASURY] {
        client.keys.ensure_with(name, scheme)?;
    }
    let genesis = client.genesis(chain_id, pubs)?;
    write_json(&dir.join("genesis.json"), &genesis)?;
    for (index, (root, db, bind)) in nodes.iter().enumerate() {
        let is_relayed = index >= count - relayed;
        let peers = nodes
            .iter()
            .enumerate()
            .filter(|(i, n)| n.2 != *bind && *i < count - relayed)
            .map(|(_, n)| n.2.to_string())
            .collect();
        let config = Config {
            storage: StorageConfig {
                db_path: db.clone(),
                wallet_dir: None,
            },
            network: NetworkConfig {
                listen: *bind,
                peers,
                idle_millis: idle_ms,
                relay: is_relayed.then(|| hub.to_string()),
                relay_hub: relayed > 0 && index == 0,
            },
            ..Default::default()
        };
        fs::write(root.join("config.toml"), toml::to_string_pretty(&config)?)?;
        let mut ledger = Ledger::initialize(db, genesis.clone())?;
        if let Some(window) = retain_blocks {
            ledger.retain_blocks(window)?;
        }
    }
    let config = Config {
        storage: StorageConfig {
            db_path: client.db,
            wallet_dir: Some(dir.join("wallets")),
        },
        ..Default::default()
    };
    fs::write(dir.join("config.toml"), toml::to_string_pretty(&config)?)?;
    print_json(
        &serde_json::json!({"genesis":dir.join("genesis.json"),"client_config":dir.join("config.toml"),
        "validators":nodes.iter().map(|(root,_,bind)|serde_json::json!({"config":root.join("config.toml"),"listen":bind})).collect::<Vec<_>>()}),
    )
}
fn light(app: &App, command: LightCommand) -> Result<()> {
    let client = network::agent();
    match command {
        LightCommand::Init {
            genesis,
            checkpoint,
        } => {
            let light = LightClient::new(read_json(&genesis, GENESIS_LIMIT)?)?;
            write_json(&checkpoint, &light)?;
            print_json(&light.header)
        }
        LightCommand::Checkpoint { checkpoint } => {
            let light = app.ledger()?.light_checkpoint()?;
            write_json(&checkpoint, &light)?;
            print_json(&serde_json::json!({
                "height": light.header.height,
                "checkpoint_hash": light.header.id()?,
                "genesis_hash": light.genesis_hash
            }))
        }
        LightCommand::Sync { peer, checkpoint } => {
            let mut light: LightClient = read_json(&checkpoint, GENESIS_LIMIT)?;
            light.update(&client, &peer)?;
            atomic_json(&checkpoint, &light, true)?;
            print_json(&light.header)
        }
        LightCommand::Balance {
            peer,
            checkpoint,
            address,
            token,
        } => {
            let light: LightClient = read_json(&checkpoint, GENESIS_LIMIT)?;
            let data = light
                .value(&client, &peer, ledger::token_key(&token), false)?
                .context("unknown token")?;
            let asset: crt_zkvm::chain::Token = decode(&data)?;
            let data = light.value(
                &client,
                &peer,
                ledger::balance_key(address, asset.number),
                false,
            )?;
            let amount = data
                .map(|d| decode::<Amount>(&d))
                .transpose()?
                .unwrap_or_default();
            print_json(
                &serde_json::json!({"height":light.header.height,"symbol":token,"balance":format_units(amount.0,asset.decimals)}),
            )
        }
        LightCommand::Template {
            peer,
            checkpoint,
            id,
        } => {
            let light: LightClient = read_json(&checkpoint, GENESIS_LIMIT)?;
            let bytes = light
                .value(&client, &peer, id, true)?
                .context("unknown template")?;
            print_json(&decode::<crt_zkvm::chain::Template>(&bytes)?)
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Detached {
    key: VerificationKey,
    public: Vec<u64>,
    old: Vec<u64>,
    output: Vec<u64>,
    proof: crt_zkvm::chain::ProofBytes,
}
fn detached(app: &App, command: ProofCommand) -> Result<()> {
    let compile = |code: &Path| -> Result<circuit::Program> {
        let source = read_code(code)?;
        if app.db.try_exists()? {
            app.ledger()?.compile(&source)
        } else {
            circuit::compile(&source, &|_| {
                bail!("TEMPLATE_CALL requires a local chain registry")
            })
        }
    };
    match command {
        ProofCommand::Prove {
            code,
            context,
            public,
            witness_file,
            mut old,
            out,
        } => {
            let p = compile(&code)?;
            let prepared = proof::PreparedCircuit::new(p)?;
            let cells = prepared.program().state_cells();
            if old.is_empty() {
                old.resize(cells, 0);
            }
            ensure!(old.len() == cells, "incorrect old state cell count");
            let call = proof::Call {
                context,
                env: Default::default(),
                public: &public,
                old: proof::state_cells(&old)?,
            };
            let (out_cells, stark) =
                prepared.prove(call, &read_witness(witness_file.as_deref())?)?;
            let output = out_cells[..cells].to_vec();
            write_json(
                &out,
                &Detached {
                    key: prepared.key(),
                    public,
                    old,
                    output: output.clone(),
                    proof: crt_zkvm::chain::ProofBytes(stark),
                },
            )?;
            print_json(&output)
        }
        ProofCommand::Verify {
            code,
            context,
            file,
        } => {
            let d: Detached = read_json(&file, PROOF_JSON)?;
            let program = compile(&code)?;
            ensure!(
                d.public.len() == program.public_inputs()
                    && d.old.len() == program.state_cells()
                    && d.output.len() == program.state_cells(),
                "proof is for another circuit"
            );
            let circuit = proof::PreparedCircuit::new(program)?;
            ensure!(d.key == circuit.key(), "proof is for another circuit");
            let call = proof::Call {
                context,
                env: Default::default(),
                public: &d.public,
                old: proof::state_cells(&d.old)?,
            };
            circuit.verify(call, proof::state_cells(&d.output)?, &d.proof.0)?;
            print_json(
                &serde_json::json!({"verified":true,"public":d.public,"old":d.old,"output":d.output}),
            )
        }
    }
}
fn identity_command(app: &App, command: IdentityCommand) -> Result<()> {
    match command {
        IdentityCommand::Enroll { birth, secret, out } => {
            let s = HolderSecret::new(birth)?;
            let e = s.enrollment()?;
            wallet::write_private(&secret, &serde_json::to_vec(&s)?)?;
            write_json(&out, &e)
        }
        IdentityCommand::Issue {
            enrollment,
            issuer,
            expires,
            out,
        } => {
            let e: Enrollment = read_json(&enrollment, PROOF_JSON)?;
            let cred = Credential::issue(&e, &app.keys.load(&issuer)?, expires)?;
            write_json(&out, &cred)
        }
        IdentityCommand::ProveAge {
            secret,
            credential,
            out,
            request,
        } => {
            let s: HolderSecret = read_json(&secret, 1024)?;
            let cred = read_json(&credential, SMALL)?;
            write_json(&out, &s.present(cred, request.into())?)
        }
        IdentityCommand::VerifyAge {
            presentation,
            issuer_key,
            request,
        } => {
            let p: Presentation = read_json(&presentation, PROOF_JSON)?;
            p.verify(issuer_key, &request.into())?;
            println!("Age requirement verified");
            Ok(())
        }
    }
}
fn bench(samples: usize, batch_size: usize, scheme: Scheme) -> Result<()> {
    ensure!((1..=100).contains(&samples), "samples must be in 1..=100");
    ensure!(
        (1..=MAX_BLOCK_TXS).contains(&batch_size),
        "batch size outside protocol bounds"
    );
    let src = "READ r0\nLOAD r1 priv0\nRANGE_CHECK r1 16\nADD r0 r0 r1\nWRITE r0\nHALT\n";
    let p = circuit::compile(src, &|_| unreachable!())?;
    let clock = Instant::now();
    let prepared = proof::PreparedCircuit::new(p)?;
    let setup = clock.elapsed().as_secs_f64() * 1000.0;
    let context = Id([42; 32]);
    let call = proof::Call::detached(context, &[], 4);
    let mut circuit_times = Vec::new();
    let mut block_times = Vec::new();
    let mut vote_times = Vec::new();
    let mut cached_commit_times = Vec::new();
    let tmp = tempfile::tempdir()?;
    let validator = SigningKey::from_seed_with(scheme, &[51; 32]);
    let sender = SigningKey::from_seed_with(scheme, &[52; 32]);
    let mut canonical_sizes = Vec::new();
    let sender_addr = address(public(&sender));
    let g = Genesis {
        protocol: crt_zkvm::chain::VERSION,
        chain_id: "shera-bench".into(),
        timestamp: 42,
        block_millis: 0,
        staking: None,
        validators: vec![Validator::new(validator.verifying_key().clone(), 1)],
        allocations: BTreeMap::from([(sender_addr, Amount(SUPPLY))]),
        maintenance: sender_addr,
        faucet: None,
        faucet_limit: Amount(0),
    };
    let mut sequencer = Ledger::initialize(&tmp.path().join("sequencer.db"), g.clone())?;
    let mut observer = Ledger::initialize(&tmp.path().join("observer.db"), g.clone())?;
    let mut voter = Ledger::initialize(&tmp.path().join("voter.db"), g)?;
    for _ in 0..samples {
        let start = Instant::now();
        let (out, proof) = prepared.prove(call, &[13])?;
        let proved = start.elapsed();
        let start = Instant::now();
        prepared.verify(call, out, &proof)?;
        circuit_times.push((
            proved.as_secs_f64() * 1000.0,
            start.elapsed().as_secs_f64() * 1000.0,
            proof.len(),
        ));

        let expires = sequencer.head()?.height + 64;
        let nonce = sequencer.account(sender_addr)?.nonce;
        let fee_cap = Amount(sequencer.head()?.child_fee()?);
        let transactions = (0..batch_size)
            .map(|i| {
                let to = crt_zkvm::types::hash(
                    "Shera reproducible benchmark receiver",
                    &[&(i as u64).to_le_bytes()],
                );
                let intent = Intent {
                    chain: sequencer.id(),
                    sender: sender_addr,
                    nonce: nonce + i as u64,
                    expires,
                    gas_limit: 21_000 + scheme_gas(scheme),
                    fee_cap,
                    tip: Amount(0),
                    action: Action::Send {
                        to,
                        symbol: NATIVE.to_owned(),
                        amount: Amount(UNIT),
                    },
                };
                sequencer.prove_transaction(intent, &[&sender], &[], &[])
            })
            .collect::<Result<Vec<_>>>()?;
        let start = Instant::now();
        let (block, _) = sequencer.seal(&validator, transactions)?;
        let proved = start.elapsed();
        let start = Instant::now();
        observer.accept(&block)?;
        let verified = start.elapsed();
        let mut proposal_block = block.clone();
        proposal_block.certificate.clear();
        proposal_block.final_round = None;
        let proposal = RoundProposal {
            round: 0,
            approval: Approval::new(
                &validator,
                RoundProposal::message(0, &proposal_block, None)?,
            ),
            block: proposal_block,
            justification: None,
        };
        let start = Instant::now();
        voter.prevote(&validator, &proposal)?;
        vote_times.push(start.elapsed().as_secs_f64() * 1000.0);
        let start = Instant::now();
        voter.accept(&block)?;
        cached_commit_times.push(start.elapsed().as_secs_f64() * 1000.0);
        ensure!(
            observer.head()? == block.header && voter.head()? == block.header,
            "benchmark full nodes disagree"
        );
        block_times.push((
            proved.as_secs_f64() * 1000.0,
            verified.as_secs_f64() * 1000.0,
            serde_json::to_vec(&block)?.len(),
        ));
        canonical_sizes.push(encode(&block)?.len());
    }
    let summarize = |mut times: Vec<(f64, f64, usize)>, first: &str, second: &str, size: &str| {
        let n = times.len();
        times.sort_by(|a, b| a.0.total_cmp(&b.0));
        let prove = times[n / 2].0;
        times.sort_by(|a, b| a.1.total_cmp(&b.1));
        let verify = times[n / 2].1;
        times.sort_by_key(|t| t.2);
        serde_json::json!({first:prove,second:verify,size:times[n/2].2})
    };
    let median = |mut times: Vec<f64>| {
        times.sort_by(f64::total_cmp);
        times[times.len() / 2]
    };
    canonical_sizes.sort_unstable();
    print_json(&serde_json::json!({
        "arch":std::env::consts::ARCH,
        "scheme":scheme.name(),
        "samples":samples,
        "template_preprocessing_ms":setup,
        "private_range_and_add":summarize(circuit_times, "median_prove_ms", "median_verify_ms", "median_proof_bytes"),
        "sqlite_block": {
            "transfers": batch_size,
            "including_apply_and_commit": summarize(block_times, "median_seal_ms", "median_observer_ms", "median_block_bytes"),
            "median_canonical_block_bytes": canonical_sizes[canonical_sizes.len() / 2],
            "voter_median_prevote_ms": median(vote_times),
            "voter_median_commit_after_prevote_ms": median(cached_commit_times)
        }
    }))
}
