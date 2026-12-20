//! Ordered composition, with no recursive aggregation. Sign the complete
//! proposal once, then check contiguous segments against chained roots.
//! An ineligible call can consume a general proof without expanding its
//! eligible neighbours into CPU traces.
use super::*;
use crate::auth::{PublicKey, Signature};

const MAX_PARTS: usize = 32;
const MAX_STARK_BYTES: usize = 8 << 20;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct BlockProof {
    pub post: Id,
    pub segments: Vec<Batch>,
}

/// Both modes sign the original pre-state and the entire ordered proposal.
/// Senders must explicitly choose the bundle domain.
pub enum Authorizations<'a> {
    Positions(&'a [Signature]),
    Bundles(&'a BTreeMap<u32, Signature>),
}

fn charge(remaining: &mut usize, b: &Batch) -> Result<()> {
    if let Proof::Stark(bytes) = &b.proof {
        *remaining = remaining
            .checked_sub(bytes.len())
            .ok_or_else(|| anyhow!("block proof budget"))?;
    }
    Ok(())
}

impl BlockProof {
    fn walk(
        &self,
        pre: Id,
        calls: &[Call],
        mut check: impl FnMut(Id, &[Call], &Batch) -> Result<()>,
    ) -> Result<()> {
        ensure!(
            (1..=1024).contains(&calls.len()) && (1..=MAX_PARTS).contains(&self.segments.len()),
            "block shape"
        );
        let mut rest = calls;
        let mut current = pre;
        let mut remaining = MAX_STARK_BYTES;
        for b in &self.segments {
            charge(&mut remaining, b)?;
            let n = b.receipts.len();
            ensure!((1..=rest.len()).contains(&n), "invalid segment length");
            check(current, &rest[..n], b)?;
            current = b.post;
            rest = &rest[n..];
        }
        ensure!(rest.is_empty() && current == self.post, "incomplete block");
        Ok(())
    }
}

impl Registry {
    /// Prefer a single public certificate. If a guard fails, search for
    /// a provable prefix and isolate the next general computation. Each
    /// probe starts at the same immutable snapshot. Only the selected
    /// segment advances the root. Prefix selection is a local heuristic.
    fn next_segment(&self, ctx: Context, pre: &Ledger, calls: &[Call]) -> Result<(Ledger, Batch)> {
        let certify = |n| self.catalog.prove(self.digest, ctx, pre, &calls[..n]);
        if let Some(full) = certify(calls.len()) {
            return Ok(full);
        }
        if self.catalog.candidate(&calls[0]) {
            let (mut lo, mut hi) = (0, calls.len());
            let mut best = None;
            while hi - lo > 1 {
                let n = lo + (hi - lo) / 2;
                match certify(n) {
                    Some(part) => {
                        best = Some(part);
                        lo = n;
                    }
                    None => hi = n,
                }
            }
            if let Some(part) = best {
                return Ok(part);
            }
        }

        // Bound retries and per-proof memory for programs with widely
        // varying instruction counts. Never treat a prover error as success.
        let mut n = 1 + calls[1..]
            .iter()
            .take(63)
            .take_while(|c| !self.catalog.candidate(c))
            .count();
        loop {
            match self.prove_stark(ctx, pre, &calls[..n], DEFAULT_CELLS) {
                Err(_) if n > 1 => n /= 2,
                result => return result,
            }
        }
    }

    /// Return an error on budget exhaustion, leaving the input ledger intact.
    pub fn prove_block(
        &self,
        ctx: Context,
        pre: &Ledger,
        calls: &[Call],
    ) -> Result<(Ledger, BlockProof)> {
        ensure!((1..=1024).contains(&calls.len()), "block size");
        for c in calls {
            env(c)?;
            ensure!(self.programs.contains_key(&c.contract), "unknown contract");
        }
        let mut post = pre.clone();
        let mut segments = Vec::new();
        let mut remaining = MAX_STARK_BYTES;
        let mut rest = calls;
        while !rest.is_empty() {
            ensure!(segments.len() < MAX_PARTS, "too many segments");
            let (next, b) = self.next_segment(ctx, &post, rest)?;
            charge(&mut remaining, &b)?;
            let n = b.receipts.len();
            ensure!((1..=rest.len()).contains(&n), "invalid prover output");
            rest = &rest[n..];
            segments.push(b);
            post = next;
        }
        let proof = BlockProof {
            post: root(&post),
            segments,
        };
        Ok((post, proof))
    }
}

impl<D: std::borrow::Borrow<Common>> Verifier<D> {
    /// Root-only execution check. Authorization remains separate.
    pub fn verify_block(
        &self,
        ctx: Context,
        pre: Id,
        calls: &[Call],
        proof: &BlockProof,
    ) -> Result<()> {
        proof.walk(pre, calls, |parent, part, b| {
            self.verify(ctx, parent, part, b)
        })
    }
    /// Apply no updates until every authorization and every segment passes.
    pub fn accept_block(
        &self,
        ctx: Context,
        state: &mut Ledger,
        calls: &[Call],
        proof: &BlockProof,
        keys: &BTreeMap<u32, PublicKey>,
        auth: Authorizations<'_>,
    ) -> Result<()> {
        let pre = root(state);
        match auth {
            Authorizations::Positions(s) => self.signatures(ctx, pre, calls, keys, s)?,
            Authorizations::Bundles(s) => self.bundles(ctx, pre, calls, keys, s)?,
        }
        let mut candidate = state.clone();
        proof.walk(pre, calls, |parent, part, b| {
            ensure!(parent == root(&candidate), "parent mismatch");
            self.commit_verified(ctx, &mut candidate, part, b)
        })?;
        *state = candidate;
        Ok(())
    }
}
