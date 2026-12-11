use std::{
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use crt_zkvm::{
    chain::ProofBytes,
    circuit::{self, Program},
    ledger::Ledger,
    proof::{
        MAX_PROOF,
        recursive::{self, Aggregate, Claim, Invocation, Leaf, Output},
    },
    types::Id,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

const MAX_JSON: usize = 64 * 1024;
const MAX_VERIFIER_FILE: usize = 16 * 1024 * 1024;
const MAX_AGGREGATE_FILE: usize = 64 * 1024 * 1024;

#[derive(Parser)]
#[command(about = "Prepare, aggregate and verify stand-alone Shera contract proofs")]
struct Args {
    /// Database used to resolve TEMPLATE_CALL instructions.
    #[arg(long, global = true)]
    registry: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Prove a contract execution from an invocation and a private witness.
    Prove {
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        call: PathBuf,
        #[arg(long)]
        witness: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify a leaf proof using a local copy of the template.
    VerifyLeaf {
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        leaf: PathBuf,
    },
    /// Derive a verifier and its fingerprint from two trusted child specifications.
    Prepare {
        #[arg(long)]
        left: PathBuf,
        #[arg(long)]
        right: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Prove both children using a previously determined verifier fingerprint.
    Aggregate {
        #[arg(long)]
        left: PathBuf,
        #[arg(long)]
        right: PathBuf,
        #[arg(long)]
        verifier_id: Id,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify under a trusted fingerprint and the independently supplied ordered claims.
    Verify {
        #[arg(long)]
        verifier: PathBuf,
        #[arg(long)]
        verifier_id: Id,
        #[arg(long)]
        proof: PathBuf,
        #[arg(long)]
        claims: PathBuf,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LeafFile {
    claim: Claim,
    proof: ProofBytes,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Child {
    Leaf {
        source: PathBuf,
        leaf: PathBuf,
    },
    Aggregate {
        verifier: PathBuf,
        verifier_id: Id,
        proof: PathBuf,
        claims: PathBuf,
    },
}

fn read(path: &Path, max: usize) -> Result<Vec<u8>> {
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(max as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= max,
        "file exceeds size limit: {}",
        path.display()
    );
    Ok(bytes)
}

fn json<T: DeserializeOwned>(path: &Path, max: usize) -> Result<T> {
    serde_json::from_slice(&read(path, max)?).with_context(|| format!("parse {}", path.display()))
}

fn save(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut output = tempfile::NamedTempFile::new_in(dir)?;
    output.write_all(bytes)?;
    output.persist_noclobber(path)?;
    Ok(())
}

fn compile(path: &Path, registry: Option<&Ledger>) -> Result<Program> {
    let bytes = read(path, circuit::MAX_SOURCE)?;
    let source = std::str::from_utf8(&bytes)?;
    if let Some(db) = registry {
        db.compile(source)
    } else {
        circuit::compile(source, &|id| {
            bail!("TEMPLATE_CALL {id} requires --registry")
        })
    }
}

fn read_leaf(path: &Path) -> Result<LeafFile> {
    json(path, MAX_PROOF * 2 + MAX_JSON)
}

fn leaf<'a>(program: &'a Program, file: &'a LeafFile) -> Leaf<'a> {
    Leaf {
        program,
        claim: &file.claim,
        proof: &file.proof.0,
    }
}

struct AggregateFiles {
    verifier: Vec<u8>,
    id: Id,
    proof: Vec<u8>,
    claims: Vec<Claim>,
}
impl AggregateFiles {
    fn load(verifier: &Path, id: Id, proof: &Path, claims: &Path) -> Result<Self> {
        Ok(Self {
            verifier: read(verifier, MAX_VERIFIER_FILE)?,
            id,
            proof: read(proof, MAX_AGGREGATE_FILE)?,
            claims: json(claims, MAX_JSON)?,
        })
    }
    fn view(&self) -> Aggregate<'_> {
        Aggregate {
            verifier: &self.verifier,
            verifier_id: self.id,
            proof: &self.proof,
            claims: &self.claims,
        }
    }
}

fn build(left: &Path, right: &Path, registry: Option<&Ledger>, output: Output) -> Result<Vec<u8>> {
    let base = |path: &Path| path.parent().unwrap_or(Path::new(".")).to_owned();
    let left_base = base(left);
    let right_base = base(right);
    let left = json::<Child>(left, MAX_JSON)?;
    let right = json::<Child>(right, MAX_JSON)?;
    match (left, right) {
        (
            Child::Leaf {
                source: left_source,
                leaf: left_file,
            },
            Child::Leaf {
                source: right_source,
                leaf: right_file,
            },
        ) => {
            let left_program = compile(&left_base.join(left_source), registry)?;
            let right_program = compile(&right_base.join(right_source), registry)?;
            let left_file = read_leaf(&left_base.join(left_file))?;
            let right_file = read_leaf(&right_base.join(right_file))?;
            recursive::pair(
                &leaf(&left_program, &left_file),
                &leaf(&right_program, &right_file),
                output,
            )
        }
        (
            Child::Aggregate {
                verifier: lv,
                verifier_id: li,
                proof: lp,
                claims: lc,
            },
            Child::Aggregate {
                verifier: rv,
                verifier_id: ri,
                proof: rp,
                claims: rc,
            },
        ) => {
            let left = AggregateFiles::load(
                &left_base.join(lv),
                li,
                &left_base.join(lp),
                &left_base.join(lc),
            )?;
            let right = AggregateFiles::load(
                &right_base.join(rv),
                ri,
                &right_base.join(rp),
                &right_base.join(rc),
            )?;
            recursive::merge(&left.view(), &right.view(), output)
        }
        _ => bail!("children must both be leaves or both be aggregates"),
    }
}

fn main() -> Result<()> {
    let Args { registry, command } = Args::parse();
    let registry = registry.as_deref().map(Ledger::open).transpose()?;
    match command {
        Command::Prove {
            source,
            call,
            witness,
            out,
        } => {
            let program = compile(&source, registry.as_ref())?;
            let call: Invocation = json(&call, MAX_JSON)?;
            let encoded = Zeroizing::new(read(&witness, MAX_JSON)?);
            let witness = Zeroizing::new(serde_json::from_slice::<Vec<u64>>(&encoded)?);
            let (claim, proof) = recursive::prove_leaf(&program, call, &witness)?;
            save(
                &out,
                &serde_json::to_vec(&LeafFile {
                    claim,
                    proof: ProofBytes(proof),
                })?,
            )
        }
        Command::VerifyLeaf { source, leaf: file } => {
            let program = compile(&source, registry.as_ref())?;
            recursive::verify_leaf(&leaf(&program, &read_leaf(&file)?))?;
            println!("Leaf verified");
            Ok(())
        }
        Command::Prepare { left, right, out } => {
            let verifier = build(&left, &right, registry.as_ref(), Output::Verifier)?;
            save(&out, &verifier)?;
            println!("{}", recursive::verifier_id(&verifier));
            Ok(())
        }
        Command::Aggregate {
            left,
            right,
            verifier_id,
            out,
        } => {
            let output = Output::Proof {
                expected_verifier: verifier_id,
            };
            save(&out, &build(&left, &right, registry.as_ref(), output)?)
        }
        Command::Verify {
            verifier,
            verifier_id,
            proof,
            claims,
        } => {
            let aggregate = AggregateFiles::load(&verifier, verifier_id, &proof, &claims)?;
            recursive::verify(&aggregate.view())?;
            println!("Aggregate verified");
            Ok(())
        }
    }
}
