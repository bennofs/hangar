//! Each segment is one pcapng section. Concatenated Zstandard frames
//! let live readers consume complete batches while the segment grows.
use super::{Pcap, Slot, Store, now};
use anyhow::Result;
use std::time::{Duration, Instant};

const BATCH: usize = 128 << 10;
const OVERHEAD: u64 = 1024;

pub(super) struct Capture {
    pub(super) store: Store,
    limit: usize,
    duration: Duration,
    active: Option<Segment>,
}

struct Segment {
    slot: Slot,
    started: Instant,
    raw: usize,
    written: u64,
    batch: Vec<u8>,
}

impl Capture {
    pub(super) fn open(cfg: &Pcap) -> Result<Self> {
        Ok(Self {
            store: Store::open(&cfg.directory, cfg.budget, cfg.retention_secs, "pcapz")?,
            limit: cfg.segment_bytes,
            duration: Duration::from_secs(cfg.segment_secs),
            active: None,
        })
    }

    pub(super) fn configure(&mut self, cfg: &Pcap) {
        self.limit = cfg.segment_bytes;
        self.duration = Duration::from_secs(cfg.segment_secs);
        self.store.configure(cfg.budget, cfg.retention_secs);
    }

    fn flush(&mut self) -> Result<()> {
        if let Some(s) = &mut self.active
            && !s.batch.is_empty()
        {
            self.store.append(&mut s.slot, s.written, &s.batch)?;
            s.written = s.slot.size;
            s.batch.clear();
        }
        Ok(())
    }

    pub(super) fn seal(&mut self) -> Result<()> {
        self.flush()?;
        if let Some(s) = self.active.take() {
            self.store.seal(s.slot);
        }
        Ok(())
    }

    pub(super) fn tick(&mut self) -> Result<()> {
        if self
            .active
            .as_ref()
            .is_some_and(|s| s.started.elapsed() >= self.duration)
        {
            self.seal()
        } else {
            self.flush()
        }
    }

    pub(super) fn push(&mut self, data: &[u8], secret: bool) -> Result<()> {
        let n = data.len() as u32;
        let t = now();
        let size = data.len().next_multiple_of(4) + if secret { 20 } else { 32 };
        if let Some(s) = &self.active {
            if s.raw + size > self.limit || s.started.elapsed() >= self.duration {
                self.seal()?;
            } else if !s.batch.is_empty()
                && (s.batch.len() + size > BATCH
                    || OVERHEAD + 2 * (s.batch.len() + size) as u64 > s.slot.size - s.written)
            {
                self.flush()?;
            }
        }
        if let Some(s) = &mut self.active
            && s.batch.is_empty()
        {
            // Under pressure close early so even the latest segment can be
            // reclaimed when its retention period expires.
            if self.store.extend(&mut s.slot, size).is_err() {
                self.seal()?;
            }
        }
        if self.active.is_none() {
            let mut batch = Vec::with_capacity(BATCH);
            block(
                &mut batch,
                0x0a0d0d0a,
                &[0x1a2b3c4d, 1, u32::MAX, u32::MAX],
                &[],
            );
            block(&mut batch, 1, &[1, 0], &[]);
            let minimum = OVERHEAD + 2 * (batch.len() + size) as u64;
            let mut slot = self.store.reserve(minimum, "pcapz")?;
            self.store.add_slack(&mut slot, minimum);
            self.active = Some(Segment {
                slot,
                started: Instant::now(),
                raw: batch.len(),
                written: 0,
                batch,
            });
        }
        let s = self.active.as_mut().unwrap();
        if secret {
            block(&mut s.batch, 10, &[0x544c534b, n], data)
        } else {
            block(
                &mut s.batch,
                6,
                &[0, (t >> 32) as u32, t as u32, n, n],
                data,
            )
        }
        s.raw += size;
        Ok(())
    }
}

impl Store {
    fn extend(&mut self, slot: &mut Slot, size: usize) -> Result<()> {
        let minimum = OVERHEAD + 2 * size as u64;
        self.make_room(minimum)?;
        grow(slot, minimum)?;
        self.used += minimum;
        self.add_slack(slot, minimum);
        Ok(())
    }

    // Reserve a batch at a time, without evicting files for speculative space.
    fn add_slack(&mut self, slot: &mut Slot, minimum: u64) {
        let extra = (OVERHEAD + 2 * BATCH as u64)
            .saturating_sub(minimum)
            .min(self.budget - self.used);
        if extra > 0 && grow(slot, extra).is_ok() {
            self.used += extra;
        }
    }
}

fn grow(slot: &mut Slot, bytes: u64) -> Result<()> {
    rustix::fs::fallocate(
        &slot.file,
        rustix::fs::FallocateFlags::empty(),
        slot.size,
        bytes,
    )?;
    slot.size += bytes;
    Ok(())
}
fn block(b: &mut Vec<u8>, kind: u32, fields: &[u32], data: &[u8]) {
    let len = (12 + 4 * fields.len() + data.len().next_multiple_of(4)) as u32;
    for v in [kind, len].iter().chain(fields) {
        b.extend(v.to_le_bytes())
    }
    b.extend(data);
    b.resize(b.len().next_multiple_of(4), 0);
    b.extend(len.to_le_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ruzstd::decoding::StreamingDecoder;
    use std::{fs, io::Read};

    #[test]
    fn burst_and_idle_rotation() {
        let dir =
            std::env::temp_dir().join(format!("relai-burst-{}", crate::random_u64().unwrap()));
        let mut capture = Capture::open(&Pcap {
            directory: dir.display().to_string(),
            ..Default::default()
        })
        .unwrap();
        for _ in 0..10_000 {
            capture.push(&[42; 64], false).unwrap();
        }
        capture.push(b"test key\n", true).unwrap();
        capture.active.as_mut().unwrap().started -= capture.duration;
        capture.tick().unwrap();
        assert!(capture.active.is_none());
        assert_eq!(capture.store.closed.len(), 1);
        let bytes = fs::read(&capture.store.closed[0].1).unwrap();
        assert_eq!(capture.store.used, bytes.len() as u64);
        let mut input = bytes.as_slice();
        let mut data = Vec::new();
        while !input.is_empty() {
            StreamingDecoder::new(&mut input)
                .unwrap()
                .read_to_end(&mut data)
                .unwrap();
        }
        assert_eq!(data.len(), 48 + 10_000 * 96 + 32);
        for packet in data[48..48 + 10_000 * 96].as_chunks::<96>().0 {
            assert_eq!(&packet[..4], &6u32.to_le_bytes());
            assert_eq!(&packet[28..92], &[42; 64]);
        }
        assert_eq!(
            &data[data.len() - 24..data.len() - 20],
            &0x544c534bu32.to_le_bytes()
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
