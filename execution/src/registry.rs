//! Deployment and acceptance rules for the standalone public chain.
//!
//! A block contains either one deployment or a signed execution batch.
//! Replay finalized deployments from genesis to reconstruct the image list.
//! The execution verifier never loads a page's source or assembled program.
use crate::{
    compile,
    model::*,
    verifier::{Batch, Context},
};
use anyhow::{Context as _, Result, ensure};
use crt_zkvm::{
    auth::PublicKey,
    contract::{self, Contract},
    types::{Id, hash},
};
use miden_vm::{Program, Word};

struct Page {
    code: Vec<Contract>,
    image: Word,
    state: Word,
}

pub struct Chain {
    head: Id,
    height: u32,
    time: u32,
    keys: [PublicKey; USERS],
    initial: Word,
    pages: Vec<Page>,
}

#[derive(Clone)]
pub struct Deployment {
    pub parent: Id,
    pub page: u32,
    pub source: String,
    pub image: Word,
}

impl Chain {
    /// The caller supplies authenticated genesis allocations for page zero.
    /// Every later page starts empty, so deploying code cannot mint assets.
    pub fn new(chain: Id, keys: [PublicKey; USERS], allocations: [[u128; ASSETS]; USERS]) -> Self {
        let mut state = State::default();
        for (who, balances) in allocations.into_iter().enumerate() {
            for (i, n) in balances.into_iter().enumerate() {
                state.set_balance(who, i + 1, n);
            }
        }
        let initial = state.root();
        let mut genesis = [chain.0, initial.as_bytes()].concat();
        for k in &keys {
            genesis.extend_from_slice(&k.id().0)
        }
        Self {
            head: hash("Shera public genesis v1", &[&genesis]),
            height: 0,
            time: 0,
            keys,
            initial,
            pages: vec![],
        }
    }
    pub fn head(&self) -> Id {
        self.head
    }

    fn assemble(&self, page: u32, source: &str) -> Result<(Vec<Contract>, Program)> {
        let n = page as usize;
        ensure!(n <= self.pages.len(), "page gap");
        let mut code = self.pages.get(n).map_or_else(Vec::new, |p| p.code.clone());
        ensure!(code.len() < CONTRACTS, "page full, use another page");
        code.push(contract::compile(source)?);
        let p = compile::build(&code)?;
        Ok((code, p))
    }

    /// Permissionless. Source goes through the same parser on every validator.
    pub fn propose(&self, page: u32, source: &str) -> Result<Deployment> {
        let (_, program) = self.assemble(page, source)?;
        Ok(Deployment {
            parent: self.head,
            page,
            source: source.into(),
            image: program.hash(),
        })
    }

    /// Validators independently derive the image. All checks precede mutation.
    /// The returned program is useful to a prover and may otherwise be dropped.
    pub fn deploy(&mut self, d: &Deployment) -> Result<(u32, Program)> {
        ensure!(d.parent == self.head, "stale deployment");
        let (code, p) = self.assemble(d.page, &d.source)?;
        ensure!(d.image == p.hash(), "incorrect deployment image");
        let height = self
            .height
            .checked_add(1)
            .context("chain height exhausted")?;
        let id = (USERS + code.len() - 1) as u32;
        let n = d.page as usize;
        let state = self.pages.get(n).map_or_else(
            || {
                if n == 0 {
                    self.initial
                } else {
                    State::default().root()
                }
            },
            |p| p.state,
        );
        let head = hash(
            "Shera public deploy v1",
            &[
                &self.head.0,
                &height.to_le_bytes(),
                &d.page.to_le_bytes(),
                &id.to_le_bytes(),
                &d.image.as_bytes(),
                &state.as_bytes(),
                d.source.as_bytes(),
            ],
        );
        let page = Page {
            code,
            image: d.image,
            state,
        };
        if n == self.pages.len() {
            self.pages.push(page)
        } else {
            self.pages[n] = page
        }
        self.height = height;
        self.head = head;
        Ok((id, p))
    }

    /// For native execution and proof production only.
    pub fn code(&self, page: u32) -> Result<&[Contract]> {
        Ok(&self.pages.get(page as usize).context("unknown page")?.code)
    }

    /// Only the parent database may supply image, state and keys.
    pub fn context(&self, page: u32, time: u32) -> Result<Context> {
        ensure!(time >= self.time, "time moved backwards");
        let p = self.pages.get(page as usize).context("unknown page")?;
        let chain = hash("Shera public page v1", &[&self.head.0, &page.to_le_bytes()]);
        Ok(Context {
            chain,
            pre: p.state,
            image: p.image,
            height: self
                .height
                .checked_add(1)
                .context("chain height exhausted")?,
            time,
        })
    }

    pub fn accept(&mut self, page: u32, time: u32, b: &Batch) -> Result<()> {
        let ctx = self.context(page, time)?;
        let result = ctx.verify(&self.keys, b)?;
        self.head = hash(
            "Shera public execution v1",
            &[
                &ctx.chain.0,
                &ctx.height.to_le_bytes(),
                &time.to_le_bytes(),
                &result.0,
            ],
        );
        self.pages[page as usize].state = b.post;
        self.height = ctx.height;
        self.time = time;
        Ok(())
    }
}
