use super::Sandbox;
use anyhow::{Result, ensure};
use hyperlight_wasm::{LoadedWasmSandbox, OciTag, SandboxBuilder, Snapshot};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek, Write},
    time::Instant,
};

// Only process-local, initialized baselines, never connection images. The
// backing file has no directory entry and dies with the last runtime handle.
pub(super) struct Cache {
    file: File,
    digest: [u8; 32],
    resident: Option<Sandbox>,
    last_used: Instant,
}

impl Cache {
    pub fn new(sandbox: Sandbox) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        sandbox.baseline.save(dir.path(), &OciTag::new("policy")?)?;
        let mut archive = tar::Builder::new(zstd::Encoder::new(Vec::new(), 9)?);
        archive.append_dir_all(".", dir.path())?;
        let bytes = archive.into_inner()?.finish()?;
        let mut file = tempfile::tempfile_in("/var/tmp")?;
        file.write_all(&bytes)?;
        Ok(Self {
            file,
            digest: Sha256::digest(&bytes).into(),
            resident: Some(sandbox),
            last_used: Instant::now(),
        })
    }

    pub fn last_used(&self) -> Option<Instant> {
        self.resident.as_ref().map(|_| self.last_used)
    }

    pub fn evict(&mut self) -> bool {
        self.resident.take().is_some()
    }

    pub fn get(&mut self) -> Result<&mut Sandbox> {
        if self.resident.is_none() {
            self.file.rewind()?;
            let mut bytes = Vec::new();
            self.file.read_to_end(&mut bytes)?;
            // Hyperlight's fast load trusts native code. Check the exact archive
            // against the in-memory digest before unpacking into a private dir.
            ensure!(
                Sha256::digest(&bytes)[..] == self.digest,
                "corrupt baseline"
            );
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
        Ok(self.resident.as_mut().unwrap())
    }
}
