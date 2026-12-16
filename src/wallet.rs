//! Local signing keys, stored outside chain state and peer RPC.
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use crate::auth::{Scheme, SigningKey};
use anyhow::{Context, Result, bail, ensure};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::types::{Id, address, public, read_limited, valid_name};

const SEED_PREFIX: &str = "shera-ml-dsa-44:";
const FN_DSA_SEED_PREFIX: &str = "shera-fn-dsa-512:";

pub const DEFAULT: &str = "default";
pub const FAUCET: &str = "faucet";
pub const TREASURY: &str = "treasury";
pub const VALIDATOR: &str = "validator";

pub struct Keys {
    dir: PathBuf,
}
impl Keys {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }
    pub fn for_db(db: &Path) -> Self {
        let mut path = db.as_os_str().to_os_string();
        path.push(".keys");
        Self::new(path.into())
    }
    fn path(&self, name: &str) -> Result<PathBuf> {
        valid_name(name)?;
        Ok(self.dir.join(format!("{name}.key")))
    }
    pub fn exists(&self, name: &str) -> Result<bool> {
        Ok(self.path(name)?.try_exists()?)
    }
    pub fn load(&self, name: &str) -> Result<SigningKey> {
        let path = self.path(name)?;
        let buf = Zeroizing::new(
            read_limited(&path, 128).with_context(|| format!("loading wallet {name}"))?,
        );
        decode(std::str::from_utf8(&buf)?)
    }
    /// A new key of the default scheme, FN-DSA-512.
    pub fn create(&self, name: &str) -> Result<SigningKey> {
        self.create_with(name, Scheme::default())
    }
    pub fn create_with(&self, name: &str, scheme: Scheme) -> Result<SigningKey> {
        let key = SigningKey::generate_with(scheme)?;
        self.import(name, &key)?;
        Ok(key)
    }
    pub fn ensure(&self, name: &str) -> Result<SigningKey> {
        self.ensure_with(name, Scheme::default())
    }
    /// Load a key, or create one of this scheme if none exists.
    pub fn ensure_with(&self, name: &str, scheme: Scheme) -> Result<SigningKey> {
        if self.exists(name)? {
            self.load(name)
        } else {
            self.create_with(name, scheme)
        }
    }
    pub fn import(&self, name: &str, key: &SigningKey) -> Result<()> {
        let dest = self.path(name)?;
        if !self.dir.try_exists()? {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(&self.dir)?;
        }
        write_secret(&dest, key)
    }
    pub fn list(&self) -> Result<Vec<(String, Id, Id)>> {
        if !self.dir.try_exists()? {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        for file in fs::read_dir(&self.dir)? {
            let file = file?;
            if file.file_type()?.is_file()
                && let Some(n) = file
                    .file_name()
                    .to_str()
                    .and_then(|s| s.strip_suffix(".key"))
            {
                names.push(n.to_owned());
            }
        }
        names.sort();
        names
            .into_iter()
            .map(|name| {
                let key = public(&self.load(&name)?);
                Ok((name, address(key), key))
            })
            .collect()
    }
    pub fn resolve(&self, input: &str) -> Result<Id> {
        if input.starts_with("0x")
            || (input.len() == 64 && input.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            input.parse()
        } else {
            Ok(address(public(&self.load(input)?)))
        }
    }
}
pub fn decode(text: &str) -> Result<SigningKey> {
    let text = text.trim();
    let (scheme, seed) = if let Some(seed) = text.strip_prefix(SEED_PREFIX) {
        (Scheme::MlDsa44, seed)
    } else if let Some(seed) = text.strip_prefix(FN_DSA_SEED_PREFIX) {
        (Scheme::FnDsa512, seed)
    } else {
        bail!("expected a seed file with the shera-ml-dsa-44 or shera-fn-dsa-512 prefix")
    };
    let mut bytes = Zeroizing::new([0; 32]);
    hex::decode_to_slice(seed, bytes.as_mut()).context("expected a 32-byte seed")?;
    Ok(SigningKey::from_seed_with(scheme, &bytes))
}
pub fn encode(key: &SigningKey) -> Zeroizing<String> {
    let prefix = match key.scheme() {
        Scheme::MlDsa44 => SEED_PREFIX,
        Scheme::FnDsa512 => FN_DSA_SEED_PREFIX,
    };
    let seed = key.export_seed();
    let hex_seed = Zeroizing::new(hex::encode(seed.as_ref()));
    Zeroizing::new(format!("{prefix}{}\n", *hex_seed))
}
pub fn write_secret(dest: &Path, key: &SigningKey) -> Result<()> {
    write_private(dest, encode(key).as_bytes())
}

pub fn write_private(dest: &Path, bytes: &[u8]) -> Result<()> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    ensure!(
        !dest.try_exists()?,
        "key file already exists at {}",
        dest.display()
    );
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut suffix = [0; 16];
    OsRng
        .try_fill_bytes(&mut suffix)
        .map_err(|e| anyhow::anyhow!("OS entropy unavailable: {e}"))?;
    let tmp = parent.join(format!(".shera-key-{}", hex::encode(suffix)));
    let mut out = opts.open(&tmp)?;
    let result = (|| -> Result<()> {
        out.write_all(bytes)?;
        out.sync_all()?;
        fs::hard_link(&tmp, dest)
            .with_context(|| format!("creating key file {}", dest.display()))?;
        #[cfg(unix)]
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    drop(out);
    let cleanup = fs::remove_file(tmp);
    result?;
    cleanup?;
    Ok(())
}
