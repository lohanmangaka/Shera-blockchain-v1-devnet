//! Measure one loaded block across four independent validators on loopback.
use std::{
    collections::BTreeMap,
    fs::{self, File},
    net::TcpListener,
    path::PathBuf,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use clap::Parser;
use crt_zkvm::{
    auth::SigningKey,
    chain::{
        Action, Block, CertifiedHeader, Genesis, Header, Intent, MAX_BLOCK_TXS, VERSION, Validator,
        scheme_gas,
    },
    ledger::Ledger,
    network::{self, agent, get, post},
    types::{Amount, Id, NATIVE, SUPPLY, UNIT, address, hash, public},
    wallet::Keys,
};

#[derive(Parser)]
struct Args {
    #[arg(long, default_value = "target/release/shera")]
    binary: PathBuf,
    #[arg(long, default_value_t = 512)]
    transfers: usize,
    /// Setup window for generating the genesis databases and submitting the signed envelopes.
    #[arg(long, default_value_t = 20_000)]
    setup_ms: u64,
}

#[derive(Default)]
struct Nodes(Vec<Child>);
impl Drop for Nodes {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn main() -> Result<()> {
    let args = Args::parse();
    ensure!(
        (1..=MAX_BLOCK_TXS).contains(&args.transfers),
        "invalid transfer count"
    );
    let binary = args.binary.canonicalize()?;
    let directory = tempfile::tempdir()?;
    let sockets = (0..4)
        .map(|_| TcpListener::bind("127.0.0.1:0"))
        .collect::<std::io::Result<Vec<_>>>()?;
    let mut members = sockets
        .iter()
        .enumerate()
        .map(|(i, socket)| {
            let signer = SigningKey::from_seed(&[41 + i as u8; 32]);
            let mut member = Validator::new(signer.verifying_key().clone(), 1);
            member.peer = Some(socket.local_addr()?);
            Ok((member, signer))
        })
        .collect::<Result<Vec<_>>>()?;
    members.sort_by_key(|(member, _)| member.key);
    let peers = members
        .iter()
        .map(|(v, _)| v.peer.unwrap().to_string())
        .collect::<Vec<_>>();
    let sender = &members[0].1;
    let sender_address = address(public(sender));
    let genesis = Genesis {
        protocol: VERSION,
        chain_id: "shera-loopback-bench".into(),
        timestamp: network::now()?
            .checked_add(args.setup_ms)
            .context("setup time overflow")?,
        block_millis: 1000,
        staking: None,
        validators: members.iter().map(|(v, _)| v.clone()).collect(),
        allocations: BTreeMap::from([(sender_address, Amount(SUPPLY))]),
        maintenance: sender_address,
        faucet: None,
        faucet_limit: Amount(0),
    };
    let paths = (0..4)
        .map(|i| directory.path().join(format!("{i}.db")))
        .collect::<Vec<_>>();
    for path in &paths {
        Ledger::initialize(path, genesis.clone())?;
    }
    let wallet_dir = directory.path().join("keys");
    let keys = Keys::new(wallet_dir.clone());
    for (i, (_, key)) in members.iter().enumerate() {
        keys.import(&format!("validator{i}"), key)?;
    }
    let leader = Ledger::open(&paths[0])?;
    let head = leader.head()?;
    let mut transfers = Vec::with_capacity(args.transfers);
    for i in 0..args.transfers as u64 {
        let intent = Intent {
            chain: leader.id(),
            sender: sender_address,
            nonce: i,
            expires: head.height + 256,
            gas_limit: 21_000 + scheme_gas(sender.scheme()),
            fee_cap: Amount(head.child_fee()?),
            tip: Amount(0),
            action: Action::Send {
                to: hash("Shera live benchmark recipient", &[&i.to_le_bytes()]),
                symbol: NATIVE.into(),
                amount: Amount(UNIT),
            },
        };
        transfers.push(leader.prove_transaction(intent, &[sender], &[], &[])?);
    }
    drop(sockets);
    let mut nodes = Nodes::default();
    let slot = genesis
        .timestamp
        .checked_add(genesis.block_millis)
        .context("slot time overflow")?;
    let deadline = slot.checked_add(35_000).context("deadline overflow")?;
    let result = (|| -> Result<()> {
        for (i, (path, peer)) in paths.iter().zip(&peers).enumerate() {
            let log = File::create(directory.path().join(format!("validator-{i}.log")))?;
            nodes.0.push(
                Command::new(&binary)
                    .current_dir(directory.path())
                    .env_remove("SHERA_CONFIG")
                    .arg("--db-path")
                    .arg(path)
                    .arg("--wallet-dir")
                    .arg(&wallet_dir)
                    .args([
                        "node",
                        "serve",
                        "--validator",
                        &format!("validator{i}"),
                        "--listen",
                        peer,
                    ])
                    .stdout(Stdio::from(log.try_clone()?))
                    .stderr(Stdio::from(log))
                    .spawn()?,
            );
        }
        let client = agent();
        while get::<Header>(&client, &peers[0], "head").is_err() {
            ensure!(
                network::now()? < slot,
                "validator startup exceeded the setup window"
            );
            thread::sleep(Duration::from_millis(20));
        }
        let started = Instant::now();
        let admitted: Vec<Id> = post(&client, &peers[0], "submit-batch", &transfers)?;
        let admission_ms = started.elapsed().as_secs_f64() * 1000.0;
        ensure!(
            admitted.len() == transfers.len(),
            "incorrect submission count"
        );
        ensure!(
            network::now()? < slot,
            "submission exceeded the setup window"
        );
        let mut seen = [None; 4];
        while seen.iter().any(Option::is_none) {
            for (i, peer) in peers.iter().enumerate() {
                if seen[i].is_none()
                    && let Ok(header) = get::<Header>(&client, peer, "head")
                    && header.height >= 1
                {
                    seen[i] = Some(network::now()?);
                }
            }
            ensure!(network::now()? < deadline, "finality timed out");
            thread::sleep(Duration::from_millis(10));
        }
        let block: Block = get(&client, &peers[0], "block/1")?;
        ensure!(
            block.header.tx_count as usize == transfers.len(),
            "first block was not fully loaded"
        );
        for peer in &peers {
            let certificate: CertifiedHeader = get(&client, peer, "header/1")?;
            ensure!(
                certificate.header == block.header,
                "validator roots disagree"
            );
        }
        let elapsed = seen
            .into_iter()
            .flatten()
            .max()
            .unwrap()
            .saturating_sub(slot)
            .max(1);
        println!(
            "{}",
            serde_json::json!({
                "transfers": transfers.len(),
                "validators": peers.len(),
                "admission_ms": admission_ms,
                "final_round": block.final_round,
                "slot_to_all_headers_ms": elapsed,
                "slot_transfers_per_second": transfers.len() as f64 * 1000.0 / elapsed as f64,
            })
        );
        Ok(())
    })();
    if result.is_err() {
        for i in 0..4 {
            if let Ok(log) = fs::read_to_string(directory.path().join(format!("validator-{i}.log")))
            {
                eprintln!("{log}");
            }
        }
    }
    result
}
