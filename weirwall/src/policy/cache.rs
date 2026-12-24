use super::Sandbox;
use anyhow::{Result, ensure};
use hyperlight_wasm::{LoadedWasmSandbox, OciTag, SandboxBuilder, Snapshot};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek, Write},
    time::Instant,
};

enum Backing {
    Lazy(Box<dyn Fn() -> Result<Vec<u8>> + Send>),
    Snapshot {
        file: File,
        digest: [u8; 32],
        compact: bool,
    },
}

// Only process-local, initialized baselines, never connection images. The
// backing file has no directory entry and dies with the last runtime handle.
pub(super) struct Cache {
    backing: Backing,
    resident: Option<Sandbox>,
    last_used: Instant,
}

fn save_baseline(sandbox: &Sandbox) -> Result<(File, [u8; 32])> {
    let dir = tempfile::tempdir()?;
    sandbox.baseline.save(dir.path(), &OciTag::new("policy")?)?;
    let mut archive = tar::Builder::new(zstd::Encoder::new(Vec::new(), 9)?);
    archive.append_dir_all(".", dir.path())?;
    let bytes = archive.into_inner()?.finish()?;
    let mut file = tempfile::tempfile_in("/var/tmp")?;
    file.write_all(&bytes)?;
    Ok((file, Sha256::digest(&bytes).into()))
}

impl Cache {
    pub fn new(sandbox: Sandbox, compact: bool) -> Result<Self> {
        let (file, digest) = save_baseline(&sandbox)?;
        Ok(Self {
            backing: Backing::Snapshot {
                file,
                digest,
                compact,
            },
            resident: Some(sandbox),
            last_used: Instant::now(),
        })
    }

    pub fn lazy(load: Box<dyn Fn() -> Result<Vec<u8>> + Send>) -> Self {
        Self {
            backing: Backing::Lazy(load),
            resident: None,
            last_used: Instant::now(),
        }
    }

    pub fn compact(&self) -> Option<bool> {
        match &self.backing {
            Backing::Lazy(_) => None,
            Backing::Snapshot { compact, .. } => Some(*compact),
        }
    }

    pub fn last_used(&self) -> Option<Instant> {
        self.resident.as_ref().map(|_| self.last_used)
    }

    pub fn evict(&mut self) -> bool {
        self.resident.take().is_some()
    }

    pub fn get(&mut self, size: usize) -> Result<(&mut Sandbox, bool)> {
        if let Backing::Lazy(load) = &self.backing {
            let wasm = load()?;
            let module = crate::compiler::compile(&wasm)?;
            let sandbox = super::boot_sandbox(&module, size)?;
            let (file, digest) = save_baseline(&sandbox)?;
            let compact = module.compact;
            self.backing = Backing::Snapshot {
                file,
                digest,
                compact,
            };
            self.resident = Some(sandbox);
            self.last_used = Instant::now();
            return Ok((self.resident.as_mut().unwrap(), compact));
        }
        let Backing::Snapshot {
            file,
            digest,
            compact,
        } = &mut self.backing
        else {
            unreachable!()
        };
        if self.resident.is_none() {
            file.rewind()?;
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            // Hyperlight's fast load trusts native code. Check the exact archive
            // against the in-memory digest before unpacking into a private dir.
            ensure!(Sha256::digest(&bytes)[..] == *digest, "corrupt baseline");
            let dir = tempfile::tempdir()?;
            tar::Archive::new(zstd::Decoder::new(bytes.as_slice())?).unpack(dir.path())?;
            let baseline = Snapshot::<LoadedWasmSandbox>::load(dir.path(), OciTag::new("policy")?)?;
            let guest = SandboxBuilder::from_snapshot(baseline.clone()).build()?;
            self.resident = Some(Sandbox {
                guest,
                baseline,
                _layout: Some(dir),
            });
        }
        self.last_used = Instant::now();
        Ok((self.resident.as_mut().unwrap(), *compact))
    }
}
