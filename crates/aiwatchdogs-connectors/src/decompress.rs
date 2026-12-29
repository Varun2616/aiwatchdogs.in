//! Bounded, compression-bomb-safe archive decompression for GZIP, ZIP, and TAR.
//!
//! Tracks a single cumulative [`DecompressionBudget`] across nested archive layers
//! (e.g. `.zip.gz`, `.tar.gz`, `.xlsx.gz`) so multi-stage compression bombs cannot
//! bypass cumulative byte or compression-ratio ceilings.

use std::io::{Cursor, Read, Seek};

use flate2::read::MultiGzDecoder;
use tar::Archive as TarArchive;
use zip::ZipArchive;

use crate::ConnectorError;

/// Maximum cumulative decompressed bytes allowed across nested archive layers (250 MiB).
pub const DEFAULT_MAX_DECOMPRESSED_BYTES: usize = 250 * 1024 * 1024;
/// Maximum cumulative or per-member decompression ratio allowed.
pub const DEFAULT_MAX_COMPRESSION_RATIO: f64 = 100.0;
/// Maximum number of entries allowed inside a ZIP, XLSX, or TAR archive.
pub const DEFAULT_MAX_ZIP_MEMBERS: usize = 500;
/// Minimum decompressed bytes before compression-ratio enforcement activates (64 KiB).
pub const MIN_RATIO_CHECK_BYTES: usize = 65_536;

const CHUNK_SIZE: usize = 65_536;

/// Shared cumulative decompression byte and ratio budget enforced continuously across nested layers.
#[derive(Debug, Clone)]
pub struct DecompressionBudget {
    /// Byte length of the outermost compressed artifact (clamped to `>= 1`).
    pub outer_compressed_len: usize,
    /// Hard upper bound on cumulative decompressed bytes across all nested layers.
    pub max_total_bytes: usize,
    /// Hard upper bound on cumulative `decompressed_so_far / outer_compressed_len`.
    pub max_ratio: f64,
    /// Cumulative decompressed bytes consumed so far across all layers.
    pub decompressed_so_far: usize,
}

impl DecompressionBudget {
    /// Construct a new decompression budget rooted at the outermost artifact's byte length.
    pub fn new(outer_compressed_len: usize, max_total_bytes: usize, max_ratio: f64) -> Self {
        Self {
            outer_compressed_len: outer_compressed_len.max(1),
            max_total_bytes,
            max_ratio,
            decompressed_so_far: 0,
        }
    }

    /// Remaining cumulative byte budget before hitting `max_total_bytes`.
    #[inline]
    pub fn remaining_bytes(&self) -> usize {
        self.max_total_bytes
            .saturating_sub(self.decompressed_so_far)
    }

    /// Reject an archive member whose declared uncompressed size already exceeds remaining budget.
    pub fn check_declared(&self, declared_size: u64, label: &str) -> Result<(), ConnectorError> {
        let remaining = self.remaining_bytes() as u64;
        if declared_size > remaining {
            return Err(ConnectorError::SizeLimitExceeded(format!(
                "Archive member '{label}' declared size {declared_size} exceeds remaining limit {remaining}."
            )));
        }
        Ok(())
    }

    /// Record `n` newly decompressed bytes, failing closed on byte-cap or ratio overflow.
    pub fn consume(&mut self, n: usize, label: &str) -> Result<(), ConnectorError> {
        self.consume_with_threshold(n, label, MIN_RATIO_CHECK_BYTES)
    }

    /// Record `n` newly decompressed bytes using an explicit ratio-check byte threshold.
    pub fn consume_with_threshold(
        &mut self,
        n: usize,
        label: &str,
        min_ratio_check_bytes: usize,
    ) -> Result<(), ConnectorError> {
        if n == 0 {
            return Ok(());
        }
        self.decompressed_so_far = self.decompressed_so_far.saturating_add(n);
        if self.decompressed_so_far > self.max_total_bytes {
            return Err(ConnectorError::SizeLimitExceeded(format!(
                "Decompressed output for '{label}' exceeds maximum allowed limit of {} bytes.",
                self.max_total_bytes
            )));
        }
        let denom = self.outer_compressed_len.max(1) as f64;
        let ratio = (self.decompressed_so_far as f64) / denom;
        if self.decompressed_so_far >= min_ratio_check_bytes && ratio > self.max_ratio {
            return Err(ConnectorError::CompressionRatioExceeded(format!(
                "Decompressed output for '{label}' cumulative compression ratio {ratio:.1}x exceeds maximum allowed ratio {:.1}x.",
                self.max_ratio
            )));
        }
        Ok(())
    }
}

/// Reject absolute paths, NUL bytes, drive prefixes, and `..` path-traversal segments in archive member names.
pub fn validate_archive_member_path(name: &str) -> Result<String, ConnectorError> {
    if name.contains('\0') {
        return Err(ConnectorError::UnsafeArchivePath(format!(
            "Refused archive member path containing NUL byte: {name:?}"
        )));
    }
    let normalized = name.replace('\\', "/");
    if normalized.starts_with('/') {
        return Err(ConnectorError::UnsafeArchivePath(format!(
            "Refused unsafe absolute archive member path: {name:?}"
        )));
    }
    // Reject Windows drive-letter prefixes such as `C:/foo` or `C:foo`.
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(ConnectorError::UnsafeArchivePath(format!(
            "Refused unsafe drive-prefixed archive member path: {name:?}"
        )));
    }
    for segment in normalized.split('/') {
        if segment == ".." {
            return Err(ConnectorError::UnsafeArchivePath(format!(
                "Refused unsafe traversal archive member path: {name:?}"
            )));
        }
    }
    Ok(normalized)
}

/// Return `true` for macOS AppleDouble/Finder metadata entries that should be ignored.
pub fn is_ignorable_archive_entry(name: &str) -> bool {
    let norm = name.replace('\\', "/");
    if norm.starts_with("__MACOSX/") {
        return true;
    }
    let trimmed = norm.trim_end_matches('/');
    let basename = trimmed.rsplit('/').next().unwrap_or(trimmed);
    basename.starts_with("._")
}

/// Strip leading `./` prefixes repeatedly for normalized archive member matching.
fn strip_leading_dot_slash(s: &str) -> &str {
    let mut cur = s;
    while let Some(rest) = cur.strip_prefix("./") {
        cur = rest;
    }
    cur
}

/// Safely resolve an optional requested member inside a ZIP/TAR archive (rejects traversal).
///
/// Returns `Ok(Some(exact_member_name))` on match, `Ok(None)` when not found,
/// or `Err(ConnectorError::UnsafeArchivePath)` if the selector is unsafe.
pub fn select_archive_member(
    members: &[String],
    requested: &str,
) -> Result<Option<String>, ConnectorError> {
    let trimmed = requested.trim();
    if trimmed.is_empty() {
        return Err(ConnectorError::UnsafeArchivePath(format!(
            "Refused empty archive member selector: {requested:?}"
        )));
    }
    let norm_checked = validate_archive_member_path(trimmed)?;
    let norm_req = strip_leading_dot_slash(&norm_checked);
    if norm_req.is_empty() {
        return Err(ConnectorError::UnsafeArchivePath(format!(
            "Refused unsafe archive member selector: {requested:?}"
        )));
    }

    for m in members {
        let norm_m = m.replace('\\', "/");
        let clean_m = strip_leading_dot_slash(&norm_m);
        if clean_m == norm_req {
            return Ok(Some(m.clone()));
        }
    }

    let suffix = format!("/{norm_req}");
    let suffix_matches: Vec<&String> = members
        .iter()
        .filter(|m| m.replace('\\', "/").ends_with(&suffix))
        .collect();
    if suffix_matches.len() == 1 {
        return Ok(Some(suffix_matches[0].clone()));
    }
    Ok(None)
}

/// Decompress a GZIP payload with strict per-layer and shared-budget byte/ratio bomb guards.
pub fn decompress_gzip_bounded(
    raw_bytes: &[u8],
    label: &str,
    max_decompressed_bytes: usize,
    max_compression_ratio: f64,
    mut budget: Option<&mut DecompressionBudget>,
) -> Result<Vec<u8>, ConnectorError> {
    let compressed_size = raw_bytes.len().max(1) as f64;
    let effective_limit = match budget.as_deref() {
        Some(b) => max_decompressed_bytes.min(b.remaining_bytes()),
        None => max_decompressed_bytes,
    };

    let decoder = MultiGzDecoder::new(Cursor::new(raw_bytes));
    let mut limited = decoder.take((effective_limit as u64).saturating_add(1));
    let mut out = Vec::new();
    let mut buf = [0u8; CHUNK_SIZE];

    loop {
        let n = limited.read(&mut buf).map_err(|e| {
            ConnectorError::Parse(format!("Failed to decompress gzip stream '{label}': {e}"))
        })?;
        if n == 0 {
            break;
        }
        if let Some(b) = budget.as_deref_mut() {
            b.consume(n, label)?;
        }
        if out.len().saturating_add(n) > effective_limit {
            return Err(ConnectorError::SizeLimitExceeded(format!(
                "Gzip source '{label}' decompressed size exceeds limit of {max_decompressed_bytes} bytes."
            )));
        }
        out.extend_from_slice(&buf[..n]);
        if out.len() >= MIN_RATIO_CHECK_BYTES {
            let ratio = (out.len() as f64) / compressed_size;
            if ratio > max_compression_ratio {
                return Err(ConnectorError::CompressionRatioExceeded(format!(
                    "Gzip source '{label}' exceeds maximum allowed compression ratio ({max_compression_ratio:.1}x, observed {ratio:.1}x)."
                )));
            }
        }
    }

    Ok(out)
}

/// Read a single ZIP archive entry by index with path-traversal, byte-limit, and ratio-limit guards.
pub fn read_zip_member_bounded<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    index: usize,
    remaining_bytes: usize,
    max_ratio: f64,
    mut budget: Option<&mut DecompressionBudget>,
) -> Result<(String, Vec<u8>), ConnectorError> {
    let cd_start = archive.central_directory_start();
    let entry = archive
        .by_index(index)
        .map_err(|e| ConnectorError::Parse(format!("Failed to open ZIP entry #{index}: {e}")))?;
    let name = entry
        .name()
        .map_err(|e| ConnectorError::Parse(format!("Invalid ZIP entry name #{index}: {e}")))?
        .into_owned();
    validate_archive_member_path(&name)?;

    let effective_remaining = match budget.as_deref() {
        Some(b) => remaining_bytes.min(b.remaining_bytes()),
        None => remaining_bytes,
    };

    let declared_size = entry.size();
    if declared_size > effective_remaining as u64 {
        return Err(ConnectorError::SizeLimitExceeded(format!(
            "Archive member '{name}' declared size {declared_size} exceeds remaining limit {effective_remaining}."
        )));
    }
    // Bound compressed_size by physical space before the central directory (and outer archive
    // length when budgeted) so a spoofed central-directory compressed_size cannot defeat ratio checks.
    let physical_upper = cd_start
        .saturating_sub(entry.data_start().unwrap_or(0))
        .max(1);
    let mut bounded_compressed = entry.compressed_size().min(physical_upper).max(1);
    if let Some(b) = budget.as_deref() {
        bounded_compressed = bounded_compressed.min(b.outer_compressed_len.max(1) as u64);
    }
    let compressed_denom = bounded_compressed as f64;

    let mut limited = entry.take((effective_remaining as u64).saturating_add(1));
    let mut out = Vec::new();
    let mut buf = [0u8; CHUNK_SIZE];

    loop {
        let n = limited.read(&mut buf).map_err(|e| {
            ConnectorError::Parse(format!("Failed to read ZIP member '{name}': {e}"))
        })?;
        if n == 0 {
            break;
        }
        if let Some(b) = budget.as_deref_mut() {
            b.consume(n, &name)?;
        }
        if out.len().saturating_add(n) > effective_remaining {
            return Err(ConnectorError::SizeLimitExceeded(format!(
                "Archive member '{name}' decompressed size exceeds maximum allowed limit."
            )));
        }
        out.extend_from_slice(&buf[..n]);
        if out.len() >= MIN_RATIO_CHECK_BYTES {
            let ratio = (out.len() as f64) / compressed_denom;
            if ratio > max_ratio {
                return Err(ConnectorError::CompressionRatioExceeded(format!(
                    "Archive member '{name}' compression ratio {ratio:.1}x exceeds maximum allowed ratio {max_ratio:.1}x."
                )));
            }
        }
    }

    Ok((name, out))
}

/// Read a single ZIP archive entry by name with path-traversal, byte-limit, and ratio-limit guards.
pub fn read_zip_member_by_name_bounded<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    member_name: &str,
    remaining_bytes: usize,
    max_ratio: f64,
    budget: Option<&mut DecompressionBudget>,
) -> Result<Vec<u8>, ConnectorError> {
    let idx = (0..archive.len())
        .find(|&i| {
            archive
                .name_for_index(i)
                .and_then(Result::ok)
                .is_some_and(|n| n.as_ref() == member_name)
        })
        .ok_or_else(|| {
            ConnectorError::NotFound(format!("ZIP member '{member_name}' not found in archive."))
        })?;
    let (_, bytes) = read_zip_member_bounded(archive, idx, remaining_bytes, max_ratio, budget)?;
    Ok(bytes)
}

/// Metadata for a validated regular file inside a TAR archive.
#[derive(Debug, Clone)]
pub struct TarMemberMeta {
    pub name: String,
    pub size: u64,
    pub entry_index: usize,
}

fn tar_entry_authoritative_size<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    name: &str,
) -> Result<u64, ConnectorError> {
    let mut pax_size: Option<u64> = None;
    if let Some(exts) = entry
        .pax_extensions()
        .map_err(|e| ConnectorError::Parse(format!("Invalid TAR PAX header for '{name}': {e}")))?
    {
        for ext_res in exts {
            let ext = ext_res.map_err(|e| {
                ConnectorError::Parse(format!("Malformed TAR PAX extension for '{name}': {e}"))
            })?;
            if ext.key_bytes() == b"size" {
                let raw_val = ext.value().map_err(|e| {
                    ConnectorError::Parse(format!(
                        "Non-UTF-8 TAR PAX size extension for '{name}': {e}"
                    ))
                })?;
                if raw_val.is_empty() || !raw_val.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(ConnectorError::Parse(format!(
                        "Invalid TAR PAX size '{raw_val}' for '{name}'."
                    )));
                }
                let parsed = raw_val.parse::<u64>().map_err(|e| {
                    ConnectorError::Parse(format!(
                        "Invalid TAR PAX size '{raw_val}' for '{name}': {e}"
                    ))
                })?;
                if let Some(prev) = pax_size {
                    if prev != parsed {
                        return Err(ConnectorError::Parse(format!(
                            "Conflicting duplicate TAR PAX size values ({prev} vs {parsed}) for '{name}'."
                        )));
                    }
                } else {
                    pax_size = Some(parsed);
                }
            }
        }
    }
    if pax_size.is_some() {
        Ok(entry.size())
    } else {
        entry.header().size().map_err(|e| {
            ConnectorError::Parse(format!("Invalid TAR header size for '{name}': {e}"))
        })
    }
}

/// Validate a TAR archive's member count and all member paths (rejecting traversal/absolute paths)
/// and return regular, non-metadata file entries.
///
/// NOTE: Only uncompressed TAR bytes are accepted here; callers with `.tar.gz` must first
/// decompress via [`decompress_gzip_bounded`] with a shared [`DecompressionBudget`].
pub fn inspect_tar_members(
    tar_bytes: &[u8],
    max_members: usize,
    source_ref: &str,
) -> Result<Vec<TarMemberMeta>, ConnectorError> {
    // Reject other compressed streams (bzip2, xz, zstd, lzma) that could bypass bounded decompression.
    if tar_bytes.starts_with(b"BZh")
        || tar_bytes.starts_with(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00])
        || tar_bytes.starts_with(&[0x28, 0xb5, 0x2f, 0xfd])
    {
        return Err(ConnectorError::Parse(format!(
            "Refused unsupported compressed TAR stream for {source_ref} (only uncompressed .tar and bounded .tar.gz are permitted)."
        )));
    }

    let mut archive = TarArchive::new(Cursor::new(tar_bytes));
    let entries = archive.entries().map_err(|e| {
        ConnectorError::Parse(format!(
            "Refused unsupported or malformed TAR stream for {source_ref}: {e}"
        ))
    })?;

    let mut total_entries = 0usize;
    let mut regular_members = Vec::new();
    for (idx, entry_res) in entries.enumerate() {
        total_entries += 1;
        if total_entries > max_members {
            return Err(ConnectorError::SizeLimitExceeded(format!(
                "TAR archive has more than {max_members} members (exceeding cap)."
            )));
        }
        let mut entry = entry_res.map_err(|e| {
            ConnectorError::Parse(format!("Malformed TAR entry in {source_ref}: {e}"))
        })?;
        let raw_path = entry
            .path()
            .map_err(|e| ConnectorError::UnsafeArchivePath(format!("Invalid TAR path: {e}")))?;
        let name = raw_path.to_string_lossy().into_owned();
        validate_archive_member_path(&name)?;

        let entry_type = entry.header().entry_type();
        if !entry_type.is_file() || entry_type.is_symlink() || entry_type.is_hard_link() {
            continue;
        }
        if is_ignorable_archive_entry(&name) {
            continue;
        }
        let size = tar_entry_authoritative_size(&mut entry, &name)?;
        regular_members.push(TarMemberMeta {
            name,
            size,
            entry_index: idx,
        });
    }
    Ok(regular_members)
}

/// Extract a single validated regular member by index from an uncompressed TAR buffer with strict size bounds.
pub fn read_tar_member_bounded(
    tar_bytes: &[u8],
    entry_index: usize,
    member_limit: usize,
) -> Result<(String, Vec<u8>), ConnectorError> {
    let mut archive = TarArchive::new(Cursor::new(tar_bytes));
    let entries = archive
        .entries()
        .map_err(|e| ConnectorError::Parse(format!("Malformed TAR archive: {e}")))?;

    for (idx, entry_res) in entries.enumerate() {
        let mut entry = entry_res
            .map_err(|e| ConnectorError::Parse(format!("Malformed TAR entry #{idx}: {e}")))?;
        if idx != entry_index {
            continue;
        }
        let name = entry
            .path()
            .map_err(|e| ConnectorError::UnsafeArchivePath(format!("Invalid TAR path: {e}")))?
            .to_string_lossy()
            .into_owned();
        validate_archive_member_path(&name)?;
        let entry_type = entry.header().entry_type();
        if !entry_type.is_file() || entry_type.is_symlink() || entry_type.is_hard_link() {
            return Err(ConnectorError::UnsafeArchivePath(format!(
                "Refused non-regular TAR member '{name}'."
            )));
        }
        let declared = tar_entry_authoritative_size(&mut entry, &name)?;
        if declared > member_limit as u64 {
            return Err(ConnectorError::SizeLimitExceeded(format!(
                "TAR member '{name}' size {declared} exceeds remaining limit {member_limit}."
            )));
        }
        let mut limited = entry.take((member_limit as u64).saturating_add(1));
        let mut out = Vec::new();
        let mut buf = [0u8; CHUNK_SIZE];
        loop {
            let n = limited.read(&mut buf).map_err(|e| {
                ConnectorError::Parse(format!("Failed reading TAR member '{name}': {e}"))
            })?;
            if n == 0 {
                break;
            }
            if out.len().saturating_add(n) > member_limit {
                return Err(ConnectorError::SizeLimitExceeded(format!(
                    "TAR member '{name}' exceeded maximum allowed decompressed size ({member_limit} bytes)."
                )));
            }
            out.extend_from_slice(&buf[..n]);
        }
        return Ok((name, out));
    }

    Err(ConnectorError::NotFound(format!(
        "TAR entry index {entry_index} not found."
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    fn gzip_compress(data: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::best());
        enc.write_all(data).expect("write gzip");
        enc.finish().expect("finish gzip")
    }

    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cursor);
            let opts =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
            for (name, content) in entries {
                zw.start_file(*name, opts).expect("start zip file");
                zw.write_all(content).expect("write zip content");
            }
            zw.finish().expect("finish zip");
        }
        cursor.into_inner()
    }

    #[test]
    fn shared_budget_catches_nested_zip_gz_compression_bomb() {
        // Stage 1 (.gz -> .zip) is small, stage 2 (.zip -> csv) is ~240 KiB
        let mut inner = String::from("a,b\n");
        for _ in 0..60_000 {
            inner.push_str("1,2\n");
        }
        let zip_bytes = make_zip(&[("data.csv", inner.as_bytes())]);
        let zip_gz = gzip_compress(&zip_bytes);
        assert!(
            zip_gz.len() < 2000,
            "outer compressed payload should be tiny"
        );

        let mut budget =
            DecompressionBudget::new(zip_gz.len(), DEFAULT_MAX_DECOMPRESSED_BYTES, 50.0);
        let decompressed_zip = decompress_gzip_bounded(
            &zip_gz,
            "bomb.zip.gz",
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            50.0,
            Some(&mut budget),
        )
        .expect("stage 1 gzip itself is small");

        let mut archive = ZipArchive::new(Cursor::new(decompressed_zip)).expect("open zip");
        let err = read_zip_member_bounded(
            &mut archive,
            0,
            budget.remaining_bytes(),
            50.0,
            Some(&mut budget),
        )
        .expect_err("stage 2 must trip shared cumulative compression ratio");
        assert!(matches!(err, ConnectorError::CompressionRatioExceeded(_)));
    }

    #[test]
    fn shared_budget_enforces_cumulative_byte_limit() {
        let mut budget = DecompressionBudget::new(1000, 1024, 100.0);
        budget.consume(600, "layer1").expect("600 <= 1024");
        assert_eq!(budget.remaining_bytes(), 424);
        let err = budget
            .consume(500, "layer2")
            .expect_err("1100 > 1024 must fail");
        assert!(matches!(err, ConnectorError::SizeLimitExceeded(_)));
    }

    #[test]
    fn archive_member_path_rejects_traversal_and_absolute_paths() {
        assert!(validate_archive_member_path("../etc/passwd").is_err());
        assert!(validate_archive_member_path("foo/../../bar.csv").is_err());
        assert!(validate_archive_member_path("/etc/passwd").is_err());
        assert!(validate_archive_member_path("\\Windows\\system32").is_err());
        assert!(validate_archive_member_path("C:/secret.txt").is_err());
        assert!(validate_archive_member_path("good\0evil.csv").is_err());
        assert_eq!(
            validate_archive_member_path("data/2024/report.csv").expect("valid"),
            "data/2024/report.csv"
        );
    }

    #[test]
    fn gzip_bomb_byte_cap_and_ratio_cap_enforced() {
        let zeros = vec![b'A'; 200_000];
        let gz = gzip_compress(&zeros);
        let err_size = decompress_gzip_bounded(&gz, "big.gz", 50_000, 1000.0, None)
            .expect_err("size cap must trigger");
        assert!(matches!(err_size, ConnectorError::SizeLimitExceeded(_)));

        let err_ratio = decompress_gzip_bounded(&gz, "ratio.gz", 1_000_000, 20.0, None)
            .expect_err("ratio cap must trigger");
        assert!(matches!(
            err_ratio,
            ConnectorError::CompressionRatioExceeded(_)
        ));
    }

    #[test]
    fn tar_rejects_traversal_and_excessive_members() {
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let data = b"hello";
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_cksum();
            builder
                .append_data(&mut header, "dir/ok.txt", &data[..])
                .expect("append ok");
            builder.finish().expect("finish tar");
        }
        let members = inspect_tar_members(&tar_buf, 10, "ok.tar").expect("inspect");
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].name, "dir/ok.txt");

        let err_cap = inspect_tar_members(&tar_buf, 0, "ok.tar").expect_err("cap 0 must fail");
        assert!(matches!(err_cap, ConnectorError::SizeLimitExceeded(_)));

        // Unsupported bz2 magic rejected
        let err_bz2 =
            inspect_tar_members(b"BZh91AY&SY", 10, "bad.tar.bz2").expect_err("bz2 rejected");
        assert!(matches!(err_bz2, ConnectorError::Parse(_)));
    }

    #[test]
    fn multimember_gzip_decompresses_all_members_and_enforces_caps_f036() {
        let mut combined = gzip_compress(b"first_member\n");
        combined.extend_from_slice(&gzip_compress(b"second_member_with_secret\n"));

        let out = decompress_gzip_bounded(
            &combined,
            "multi.txt.gz",
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            DEFAULT_MAX_COMPRESSION_RATIO,
            None,
        )
        .expect("must decompress all concatenated RFC 1952 members");
        assert_eq!(out, b"first_member\nsecond_member_with_secret\n");

        // Second member bomb exceeding byte limit or ratio limit must fail closed
        let mut bomb = gzip_compress(b"clean header\n");
        bomb.extend_from_slice(&gzip_compress(&vec![b'B'; 150_000]));
        let err_size = decompress_gzip_bounded(&bomb, "bomb_multi.gz", 50_000, 1000.0, None)
            .expect_err("member 2 exceeding byte cap must fail");
        assert!(matches!(err_size, ConnectorError::SizeLimitExceeded(_)));

        let err_ratio = decompress_gzip_bounded(&bomb, "bomb_ratio.gz", 1_000_000, 20.0, None)
            .expect_err("member 2 exceeding ratio cap must fail");
        assert!(matches!(
            err_ratio,
            ConnectorError::CompressionRatioExceeded(_)
        ));
    }

    #[test]
    fn tar_direct_member_read_rejects_symlinks_cp18() {
        let mut tar_buf = Vec::new();
        {
            let mut tb = tar::Builder::new(&mut tar_buf);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Symlink);
            hdr.set_size(0);
            hdr.set_cksum();
            tb.append_link(&mut hdr, "evil_link", "/etc/passwd")
                .unwrap();
            tb.finish().unwrap();
        }
        let err = read_tar_member_bounded(&tar_buf, 0, 1024)
            .expect_err("direct TAR member read must reject symlinks");
        assert!(matches!(err, ConnectorError::UnsafeArchivePath(_)));
    }

    #[test]
    fn conn02_tar_pax_size_override_respected_in_inspect_and_bounded_read() {
        let payload = b"id,amount\n1,50000\n2,75000\n".to_vec();
        let mut tar_buf = Vec::new();
        {
            // Construct a TAR entry whose USTAR header declares size 0 while its PAX extended
            // header overrides `size=<payload.len()>`.
            let pax_body = format!("size={}\n", payload.len());
            let mut total = pax_body.len() + 2;
            let pax_rec = loop {
                let candidate = format!("{total} {pax_body}");
                if candidate.len() == total {
                    break candidate;
                }
                total = candidate.len();
            };
            let pax_bytes = pax_rec.as_bytes();

            let mut pax_hdr = tar::Header::new_ustar();
            pax_hdr.set_entry_type(tar::EntryType::XHeader);
            pax_hdr.set_path("PaxHeaders/data.csv").unwrap();
            pax_hdr.set_size(pax_bytes.len() as u64);
            pax_hdr.set_mode(0o644);
            pax_hdr.set_cksum();
            tar_buf.extend_from_slice(pax_hdr.as_bytes());
            tar_buf.extend_from_slice(pax_bytes);
            let pad = (512 - (pax_bytes.len() % 512)) % 512;
            tar_buf.extend(std::iter::repeat_n(0u8, pad));

            let mut file_hdr = tar::Header::new_ustar();
            file_hdr.set_entry_type(tar::EntryType::Regular);
            file_hdr.set_path("data.csv").unwrap();
            file_hdr.set_size(0); // USTAR header says 0; PAX overrides!
            file_hdr.set_mode(0o644);
            file_hdr.set_cksum();
            tar_buf.extend_from_slice(file_hdr.as_bytes());
            tar_buf.extend_from_slice(&payload);
            let fpad = (512 - (payload.len() % 512)) % 512;
            tar_buf.extend(std::iter::repeat_n(0u8, fpad));

            tar_buf.extend(std::iter::repeat_n(0u8, 1024));
        }

        let members = inspect_tar_members(&tar_buf, 16, "pax.tar").expect("inspect pax tar");
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].name, "data.csv");
        assert_eq!(
            members[0].size,
            payload.len() as u64,
            "CONN-02: inspect_tar_members must report PAX size, not USTAR 0"
        );

        let err = read_tar_member_bounded(&tar_buf, members[0].entry_index, payload.len() - 1)
            .expect_err("CONN-02: PAX size exceeding member_limit must fail upfront");
        match err {
            ConnectorError::SizeLimitExceeded(msg) => assert!(
                msg.contains(&format!("size {}", payload.len())),
                "expected upfront PAX declared-size rejection, got: {msg}"
            ),
            other => panic!("expected SizeLimitExceeded, got: {other:?}"),
        }

        let (name, out) = read_tar_member_bounded(&tar_buf, members[0].entry_index, payload.len())
            .expect("reading within PAX size limit must succeed");
        assert_eq!(name, "data.csv");
        assert_eq!(out, payload);
    }

    #[test]
    fn tar_pax_rejects_malformed_non_u64_and_conflicting_duplicate_size() {
        let format_pax_rec = |body: &str| -> String {
            let mut total = body.len() + 2;
            loop {
                let candidate = format!("{total} {body}");
                if candidate.len() == total {
                    break candidate;
                }
                total = candidate.len();
            }
        };

        let build_pax_tar = |pax_bytes: &[u8], payload: &[u8], ustar_size: u64| -> Vec<u8> {
            let mut tar_buf = Vec::new();
            let mut pax_hdr = tar::Header::new_ustar();
            pax_hdr.set_entry_type(tar::EntryType::XHeader);
            pax_hdr.set_path("PaxHeaders/data.csv").unwrap();
            pax_hdr.set_size(pax_bytes.len() as u64);
            pax_hdr.set_mode(0o644);
            pax_hdr.set_cksum();
            tar_buf.extend_from_slice(pax_hdr.as_bytes());
            tar_buf.extend_from_slice(pax_bytes);
            let pad = (512 - (pax_bytes.len() % 512)) % 512;
            tar_buf.extend(std::iter::repeat_n(0u8, pad));

            let mut file_hdr = tar::Header::new_ustar();
            file_hdr.set_entry_type(tar::EntryType::Regular);
            file_hdr.set_path("data.csv").unwrap();
            file_hdr.set_size(ustar_size);
            file_hdr.set_mode(0o644);
            file_hdr.set_cksum();
            tar_buf.extend_from_slice(file_hdr.as_bytes());
            tar_buf.extend_from_slice(payload);
            let fpad = (512 - (payload.len() % 512)) % 512;
            tar_buf.extend(std::iter::repeat_n(0u8, fpad));

            tar_buf.extend(std::iter::repeat_n(0u8, 1024));
            tar_buf
        };

        let payload = b"id,val\n1,2\n";

        // 1. Malformed PAX record (wrong length prefix) must fail closed with Parse error.
        let malformed_pax = format!("999 size={}\n", payload.len());
        let tar_malformed = build_pax_tar(malformed_pax.as_bytes(), payload, payload.len() as u64);
        let err_malformed = inspect_tar_members(&tar_malformed, 16, "malformed.tar")
            .expect_err("malformed PAX extension must fail closed");
        assert!(
            matches!(err_malformed, ConnectorError::Parse(_)),
            "{err_malformed:?}"
        );

        // 2. Non-u64 PAX `size=` values (alpha, negative, plus-prefixed, overflow) must fail closed.
        for bad_size in ["abc", "-5", "+11", "99999999999999999999999999999"] {
            let bad_rec = format_pax_rec(&format!("size={bad_size}\n"));
            let tar_bad = build_pax_tar(bad_rec.as_bytes(), payload, payload.len() as u64);
            match inspect_tar_members(&tar_bad, 16, "bad_size.tar") {
                Err(err_bad) => {
                    assert!(
                        matches!(err_bad, ConnectorError::Parse(_)),
                        "size '{bad_size}': {err_bad:?}"
                    );
                }
                Ok(members) => {
                    panic!("non-u64 PAX size '{bad_size}' must fail closed, got: {members:?}")
                }
            }
        }

        // 3. Conflicting duplicate PAX `size=` values must fail closed.
        let conflict_pax = format!(
            "{}{}",
            format_pax_rec(&format!("size={}\n", payload.len())),
            format_pax_rec("size=999\n")
        );
        let tar_conflict = build_pax_tar(conflict_pax.as_bytes(), payload, 0);
        let err_conflict = inspect_tar_members(&tar_conflict, 16, "conflict.tar")
            .expect_err("conflicting duplicate PAX size values must fail closed");
        assert!(
            matches!(err_conflict, ConnectorError::Parse(_)),
            "{err_conflict:?}"
        );

        // 4. Matching duplicate PAX `size=` values are accepted cleanly.
        let dup_same = format!(
            "{}{}",
            format_pax_rec(&format!("size={}\n", payload.len())),
            format_pax_rec(&format!("size={}\n", payload.len()))
        );
        let tar_dup_same = build_pax_tar(dup_same.as_bytes(), payload, 0);
        let members = inspect_tar_members(&tar_dup_same, 16, "dup_same.tar")
            .expect("matching duplicate PAX size values should succeed");
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].size, payload.len() as u64);
    }
}
