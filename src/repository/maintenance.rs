//! Local maintenance state is advisory. Only successful full scrubs advance it.
use super::*;
use crate::redundancy::{retention_targets, scrub_due};
use std::{io::Write, path::PathBuf};

#[derive(Debug, Serialize)]
pub struct MaintenanceReview {
    pub last_scrub: Option<u64>,
    pub due: bool,
    pub targets: Vec<String>,
    pub layouts: Vec<String>,
}

fn buckets(timestamp: u64) -> [u64; 3] {
    let day = timestamp / 86400;
    // Gregorian civil_from_days (Howard Hinnant), starting the year in March.
    let z = day + 719468;
    let d = z % 146097;
    let y = (d - d / 1460 + d / 36524 - d / 146096) / 365;
    let doy = d - (365 * y + y / 4 - y / 100);
    let month = (z / 146097 * 400 + y) * 12 + (5 * doy + 2) / 153;
    [day, (day + 3) / 7, month]
}

impl Repository {
    fn scrub_path(&self) -> PathBuf {
        match &self.checkpoint {
            Some(pin) => pin.with_extension("scrub"),
            None => self.store.0.join("last-scrub-v1"),
        }
    }

    fn scrub_message(&self, now: u64) -> Vec<u8> {
        [
            b"cryptofile scrub v1\0".as_slice(),
            &self.vault,
            &now.to_le_bytes(),
        ]
        .concat()
    }

    fn last_scrub(&self) -> io::Result<Option<u64>> {
        let file = match File::open(self.scrub_path()) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut bytes = Vec::new();
        file.take(73).read_to_end(&mut bytes)?;
        if bytes.len() != 72 {
            return Ok(None);
        }
        let time = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        let signature = Signature::from_slice(&bytes[8..]).map_err(|_| invalid())?;
        Ok(self
            .signing
            .verifying_key()
            .verify_strict(&self.scrub_message(time), &signature)
            .ok()
            .map(|_| time))
    }

    pub(crate) fn weekly_check_due(&self, now: u64) -> bool {
        let last = self.last_scrub().ok().flatten().filter(|&time| time <= now);
        scrub_due(now, last, true)
    }
    pub fn maintenance_review(&self, now: u64, charging: bool) -> io::Result<MaintenanceReview> {
        let last_scrub = self.last_scrub()?.filter(|&time| time <= now);
        let mut history = self.history(&[])?;
        history.sort_by_key(|r| std::cmp::Reverse(r.timestamp));
        let candidates = history
            .iter()
            .map(|r| Ok((parse_id(&r.snapshot)?, buckets(r.timestamp))))
            .collect::<io::Result<Vec<_>>>()?;
        Ok(MaintenanceReview {
            last_scrub,
            due: scrub_due(now, last_scrub, charging),
            targets: retention_targets(&candidates)
                .into_iter()
                .map(hex)
                .collect(),
            layouts: self.layouts()?.into_iter().map(hex).collect(),
        })
    }

    pub fn run_scrub(&self, now: u64) -> io::Result<(usize, usize)> {
        self.require_writer()?;
        let _lock = self.store.lock("write.lock")?;
        let counts = self.scrub()?;
        let path = self.scrub_path();
        let base = path.parent().ok_or_else(invalid)?;
        let mut tmp = tempfile::NamedTempFile::new_in(base)?;
        tmp.write_all(&now.to_le_bytes())?;
        tmp.write_all(&self.signing.sign(&self.scrub_message(now)).to_bytes())?;
        tmp.as_file().sync_all()?;
        tmp.persist(path.as_path()).map_err(|e| e.error)?;
        #[cfg(unix)]
        File::open(base)?.sync_all()?;
        Ok(counts)
    }

    /// Rebuild ciphertext stripes only. The fresh stage has no header or history refs.
    pub fn stage_repair(&self, destination: &Path) -> io::Result<usize> {
        let layouts = self.layouts()?;
        if layouts.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no registered stripes",
            ));
        }
        let parent = destination
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()?;
        if parent.starts_with(&self.store.0) {
            return Err(invalid());
        }
        let stage = parent.join(destination.file_name().ok_or_else(invalid)?);
        private_root(&stage)?;
        let target = Store::open(&stage)?;
        for &layout in &layouts {
            self.repair(&target, layout)?;
        }
        Ok(layouts.len())
    }
}
