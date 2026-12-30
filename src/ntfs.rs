//! Stage 5 NTFS fast path: MFT reader and USN journal incremental updates.
//!
//! The parsing in this module is pure Rust and platform independent so it can
//! be validated with fixture images on Linux, macOS, and Windows. Live raw
//! volume access is a small Windows-only module; elsewhere `--ntfs-image`
//! scans a raw NTFS image file instead.
//!
//! Full scans read the MFT records, apply their update sequence arrays, merge
//! extension records, and rebuild paths from parent references. Incremental
//! scans replay USN journal records onto a copy of the previous snapshot and
//! refresh each changed file from its MFT record. A changed journal id or a
//! wrapped journal point clearly falls back to a full MFT scan.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path};
use std::time::Instant;

use rusqlite::{params, Connection, Transaction};

use crate::exclude::GlobSet;
use crate::scanner::{self, Entry, ScanCounters, ScanOptions, ScanStats};
use crate::store::{self, NewSnapshot};
use crate::{Result, KIND_DIR, KIND_FILE, KIND_OTHER, KIND_SYMLINK};

const NTFS_OEM_ID: &[u8; 8] = b"NTFS    ";
const MFT_ROOT_RECORD: u64 = 5;
const FILE_RECORD_IN_USE: u16 = 0x0001;
const FILE_RECORD_DIRECTORY: u16 = 0x0002;
const ATTRIBUTE_END: u32 = 0xFFFF_FFFF;
const ATTR_STANDARD_INFORMATION: u32 = 0x10;
const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
const ATTR_FILE_NAME: u32 = 0x30;
const ATTR_SECURITY_DESCRIPTOR: u32 = 0x50;
const ATTR_DATA: u32 = 0x80;
const ATTR_REPARSE_POINT: u32 = 0xC0;
const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const MAX_MFT_RECORDS: u64 = 1 << 32;
const MAX_MFT_SIZE: u64 = 1 << 48;
const MAX_SECURITY_DESCRIPTOR_SIZE: u64 = 1 << 20;
const MAX_ATTRIBUTE_LIST_SIZE: u64 = 1 << 20;
const MAX_MFT_EXTENSION_RECORDS: usize = 1024;
const MAX_MFT_ATTRIBUTE_LIST_REFS: usize = 1 << 16;

/// USN reason flags.
pub const USN_REASON_DATA_OVERWRITE: u32 = 0x0000_0001;
pub const USN_REASON_DATA_EXTEND: u32 = 0x0000_0002;
pub const USN_REASON_DATA_TRUNCATION: u32 = 0x0000_0004;
pub const USN_REASON_FILE_CREATE: u32 = 0x0000_0100;
pub const USN_REASON_FILE_DELETE: u32 = 0x0000_0200;
pub const USN_REASON_SECURITY_CHANGE: u32 = 0x0000_0800;
pub const USN_REASON_RENAME_OLD_NAME: u32 = 0x0000_1000;
pub const USN_REASON_RENAME_NEW_NAME: u32 = 0x0000_2000;
pub const USN_REASON_BASIC_INFO_CHANGE: u32 = 0x0000_8000;
pub const USN_REASON_HARD_LINK_CHANGE: u32 = 0x0001_0000;
pub const USN_REASON_COMPRESSION_CHANGE: u32 = 0x0002_0000;
pub const USN_REASON_ENCRYPTION_CHANGE: u32 = 0x0004_0000;
pub const USN_REASON_REPARSE_POINT_CHANGE: u32 = 0x0010_0000;
pub const USN_REASON_STREAM_CHANGE: u32 = 0x0020_0000;
pub const USN_REASON_CLOSE: u32 = 0x8000_0000;

const USN_RELEVANT_CHANGES: u32 = USN_REASON_DATA_OVERWRITE
    | USN_REASON_DATA_EXTEND
    | USN_REASON_DATA_TRUNCATION
    | USN_REASON_FILE_CREATE
    | USN_REASON_SECURITY_CHANGE
    | USN_REASON_RENAME_OLD_NAME
    | USN_REASON_RENAME_NEW_NAME
    | USN_REASON_BASIC_INFO_CHANGE
    | USN_REASON_HARD_LINK_CHANGE
    | USN_REASON_COMPRESSION_CHANGE
    | USN_REASON_ENCRYPTION_CHANGE
    | USN_REASON_REPARSE_POINT_CHANGE
    | USN_REASON_STREAM_CHANGE;

#[cfg(windows)]
mod windows;

/// Random-access source for an NTFS volume or a raw image file.
pub trait NtfsVolume {
    fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> Result<()>;
    fn query_usn_journal(&mut self) -> Result<UsnJournal>;
    fn read_usn_journal(&mut self, start_usn: i64) -> Result<UsnChunk>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootSector {
    pub bytes_per_sector: u32,
    pub sectors_per_cluster: u32,
    pub cluster_size: u64,
    pub record_size: u32,
    pub mft_lcn: u64,
    pub volume_serial: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataRun {
    pub vcn: u64,
    pub lcn: Option<u64>,
    pub clusters: u64,
}

#[derive(Debug, Clone)]
pub struct FileNameAttr {
    pub parent_record: u64,
    pub namespace: u8,
    pub name: String,
    pub allocated: u64,
    pub size: u64,
    pub mtime: Option<i64>,
    pub atime: Option<i64>,
}

#[derive(Debug, Clone, Default)]
pub struct MftRecord {
    pub record_number: u64,
    pub sequence: u16,
    pub in_use: bool,
    pub directory: bool,
    pub base_reference: u64,
    pub base_record: u64,
    pub hard_links: u16,
    pub names: Vec<FileNameAttr>,
    pub size: u64,
    pub allocated: u64,
    pub mtime: Option<i64>,
    pub atime: Option<i64>,
    pub owner_sid: Option<String>,
    pub reparse_tag: Option<u32>,
    pub attribute_flags: u32,
    pub data_runs: Vec<DataRun>,
    pub security_runs: Vec<DataRun>,
    pub security_size: u64,
    pub attribute_list_refs: Vec<u64>,
    pub attribute_list_runs: Vec<DataRun>,
    pub attribute_list_size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsnJournal {
    pub id: u64,
    pub first_usn: i64,
    pub next_usn: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsnRecord {
    pub file_id: String,
    pub parent_file_id: String,
    pub usn: i64,
    pub timestamp: Option<i64>,
    pub reason: u32,
    pub attributes: u32,
    pub name: String,
}

#[derive(Debug, Default)]
pub struct UsnChunk {
    pub next_usn: i64,
    pub records: Vec<UsnRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NtfsState {
    pub volume_serial: u64,
    pub journal_id: u64,
    pub next_usn: i64,
}

impl NtfsState {
    pub fn encode(&self) -> String {
        format!(
            "{{\"volume_serial\":{},\"journal_id\":{},\"next_usn\":{}}}",
            self.volume_serial, self.journal_id, self.next_usn
        )
    }

    pub fn decode(text: &str) -> Option<NtfsState> {
        Some(NtfsState {
            volume_serial: json_u64(text, "volume_serial")?,
            journal_id: json_u64(text, "journal_id")?,
            next_usn: json_i64(text, "next_usn")?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct NtfsEntry {
    pub path: String,
    pub kind: i64,
    pub size: u64,
    pub allocated: u64,
    pub mtime: Option<i64>,
    pub atime: Option<i64>,
    pub sid: Option<String>,
    pub file_id: String,
    pub hard_links: u16,
}

fn json_field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\":");
    let start = text.find(&needle)? + needle.len();
    let rest = &text[start..];
    let end = rest.find([',', '}']).unwrap_or(rest.len());
    Some(rest[..end].trim())
}

fn json_u64(text: &str, key: &str) -> Option<u64> {
    json_field(text, key)?.parse().ok()
}

fn json_i64(text: &str, key: &str) -> Option<i64> {
    json_field(text, key)?.parse().ok()
}

fn u16_at(buffer: &[u8], offset: usize) -> Option<u16> {
    let slice = buffer.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn u32_at(buffer: &[u8], offset: usize) -> Option<u32> {
    let slice = buffer.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn u64_at(buffer: &[u8], offset: usize) -> Option<u64> {
    let slice = buffer.get(offset..offset + 8)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn filetime_to_unix(raw: u64) -> Option<i64> {
    let seconds = raw / 10_000_000;
    let unix = seconds as i64 - 11_644_473_600i64;
    Some(unix)
}

pub fn parse_boot_sector(buffer: &[u8]) -> Result<BootSector> {
    if buffer.len() < 512 {
        return Err("NTFS boot sector is shorter than 512 bytes".into());
    }
    if &buffer[3..11] != NTFS_OEM_ID {
        return Err("volume does not have an NTFS boot sector".into());
    }
    let bytes_per_sector = u16_at(buffer, 0x0B).ok_or("truncated boot sector")? as u32;
    let sectors_per_cluster = buffer[0x0D] as u32;
    if bytes_per_sector < 512
        || bytes_per_sector > 4096
        || !bytes_per_sector.is_power_of_two()
    {
        return Err(format!("invalid NTFS sector size {bytes_per_sector}").into());
    }
    if sectors_per_cluster == 0 || !sectors_per_cluster.is_power_of_two() {
        return Err(format!("invalid NTFS sectors per cluster {sectors_per_cluster}").into());
    }
    let cluster_size = (bytes_per_sector as u64)
        .checked_mul(sectors_per_cluster as u64)
        .ok_or("NTFS cluster size overflow")?;
    let record_byte = buffer[0x40] as i8;
    let record_size: u64 = if record_byte < 0 {
        let shift = (-(record_byte as i32)) as u32;
        if shift >= 64 {
            return Err(format!("invalid NTFS MFT record size byte {record_byte}").into());
        }
        1u64.checked_shl(shift).ok_or("invalid NTFS MFT record size")?
    } else {
        (record_byte as u64)
            .checked_mul(cluster_size)
            .ok_or("NTFS MFT record size overflow")?
    };
    if record_size < 256
        || record_size > 65_536
        || !record_size.is_power_of_two()
        || record_size % bytes_per_sector as u64 != 0
    {
        return Err(format!("invalid NTFS MFT record size {record_size}").into());
    }
    let mft_lcn = u64_at(buffer, 0x30).ok_or("truncated boot sector")?;
    let volume_serial = u64_at(buffer, 0x48).ok_or("truncated boot sector")?;
    Ok(BootSector {
        bytes_per_sector,
        sectors_per_cluster,
        cluster_size,
        record_size: record_size as u32,
        mft_lcn,
        volume_serial,
    })
}

/// Apply the NTFS update sequence array fixups to one MFT record in place.
pub fn apply_fixups(record: &mut [u8], sector_size: usize) -> Result<()> {
    if sector_size == 0 || record.len() < sector_size || record.len() % sector_size != 0 {
        return Err("MFT record size is not a multiple of the sector size".into());
    }
    let usa_offset = u16_at(record, 4).ok_or("truncated MFT header")? as usize;
    let usa_count = u16_at(record, 6).ok_or("truncated MFT header")? as usize;
    let expected = record.len() / sector_size + 1;
    let usa_end = usa_offset
        .checked_add(usa_count.checked_mul(2).ok_or("MFT update sequence array overflow")?)
        .ok_or("MFT update sequence array overflow")?;
    if usa_count != expected || usa_end > record.len() {
        return Err(format!(
            "invalid MFT update sequence array (count {usa_count}, expected {expected})"
        )
        .into());
    }
    let usn = [record[usa_offset], record[usa_offset + 1]];
    for sector in 1..usa_count {
        let tail = sector * sector_size - 2;
        if record[tail..tail + 2] != usn {
            return Err("MFT update sequence number mismatch".into());
        }
        let replacement = [record[usa_offset + sector * 2], record[usa_offset + sector * 2 + 1]];
        record[tail..tail + 2].copy_from_slice(&replacement);
    }
    Ok(())
}

pub fn decode_data_runs(data: &[u8]) -> Result<Vec<DataRun>> {
    decode_data_runs_from(data, 0)
}

fn decode_data_runs_from(data: &[u8], start_vcn: u64) -> Result<Vec<DataRun>> {
    let mut runs = Vec::new();
    let mut offset = 0usize;
    let mut vcn = start_vcn;
    let mut current_lcn = 0i64;
    while offset < data.len() {
        let header = data[offset];
        offset += 1;
        if header == 0 {
            break;
        }
        let length_size = (header & 0x0F) as usize;
        let offset_size = (header >> 4) as usize;
        let run_end = offset
            .checked_add(length_size)
            .and_then(|end| end.checked_add(offset_size))
            .ok_or("NTFS data run offset overflow")?;
        if length_size == 0 || length_size > 8 || offset_size > 8 || run_end > data.len() {
            return Err("invalid NTFS data run".into());
        }
        let mut clusters = 0u64;
        for index in 0..length_size {
            clusters |= (data[offset + index] as u64) << (8 * index);
        }
        offset += length_size;
        if clusters == 0 {
            return Err("zero-length NTFS data run".into());
        }
        let lcn = if offset_size == 0 {
            None
        } else {
            let mut delta = 0i64;
            for index in 0..offset_size {
                delta |= (data[offset + index] as i64) << (8 * index);
            }
            if offset_size < 8 && data[offset + offset_size - 1] & 0x80 != 0 {
                delta |= !0i64 << (8 * offset_size);
            }
            offset += offset_size;
            current_lcn = current_lcn
                .checked_add(delta)
                .ok_or("NTFS data run LCN overflow")?;
            if current_lcn < 0 {
                return Err("negative NTFS data run LCN".into());
            }
            Some(current_lcn as u64)
        };
        runs.push(DataRun {
            vcn,
            lcn,
            clusters,
        });
        vcn = vcn.checked_add(clusters).ok_or("NTFS data run VCN overflow")?;
    }
    Ok(runs)
}

pub fn parse_sid_string(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 8 {
        return None;
    }
    let revision = bytes[0];
    let count = bytes[1] as usize;
    let required = 8usize.checked_add(count.checked_mul(4)?)?;
    if bytes.len() < required {
        return None;
    }
    let mut authority = 0u64;
    for &byte in &bytes[2..8] {
        authority = (authority << 8) | byte as u64;
    }
    let mut text = format!("S-{revision}-{authority}");
    for index in 0..count {
        let sub = u32_at(bytes, 8 + index * 4)?;
        text.push('-');
        text.push_str(&sub.to_string());
    }
    Some(text)
}

fn owner_sid_from_security_descriptor(data: &[u8]) -> Option<String> {
    if data.len() < 20 || data[0] != 1 {
        return None;
    }
    let owner_offset = u32_at(data, 4)? as usize;
    if owner_offset == 0 || owner_offset >= data.len() {
        return None;
    }
    parse_sid_string(&data[owner_offset..])
}

pub fn parse_mft_record(
    record: &mut [u8],
    sector_size: usize,
    record_number: u64,
) -> Result<Option<MftRecord>> {
    if record.len() < 48 {
        return Err("MFT record is too short".into());
    }
    if &record[0..4] != b"FILE" {
        if &record[0..4] == b"BAAD" {
            return Err("corrupt MFT record (BAAD signature)".into());
        }
        return Ok(None);
    }
    apply_fixups(record, sector_size)?;

    let sequence = u16_at(record, 0x10).unwrap_or(0);
    let hard_links = u16_at(record, 0x12).unwrap_or(0);
    let flags = u16_at(record, 0x16).unwrap_or(0);
    let attr_offset = u16_at(record, 0x14).unwrap_or(0) as usize;
    let used_size = (u32_at(record, 0x18).unwrap_or(0) as usize).min(record.len());
    let base_reference = u64_at(record, 0x20).unwrap_or(0);
    let base_record = base_reference & 0x0000_FFFF_FFFF_FFFF;

    let mut parsed = MftRecord {
        record_number,
        sequence,
        in_use: flags & FILE_RECORD_IN_USE != 0,
        directory: flags & FILE_RECORD_DIRECTORY != 0,
        base_reference,
        base_record,
        hard_links,
        ..MftRecord::default()
    };

    if attr_offset < 48 || attr_offset > used_size {
        return Err("invalid MFT attribute offset".into());
    }
    let mut offset = attr_offset;
    while offset
        .checked_add(4)
        .map_or(false, |end| end <= used_size)
    {
        let attr_type = u32_at(record, offset).unwrap_or(ATTRIBUTE_END);
        if attr_type == ATTRIBUTE_END {
            break;
        }
        let attr_len = u32_at(record, offset + 4)
            .ok_or("truncated MFT attribute header")? as usize;
        let attr_end = offset
            .checked_add(attr_len)
            .ok_or("MFT attribute offset overflow")?;
        if attr_len < 16 || attr_end > used_size {
            return Err("invalid MFT attribute length".into());
        }
        let non_resident = record[offset + 8] != 0;
        let name_length = record[offset + 9];
        let attr_flags = u16_at(record, offset + 12).unwrap_or(0);

        let resident_content = if !non_resident {
            let content_len = u32_at(record, offset + 16).unwrap_or(0) as usize;
            let content_offset = u16_at(record, offset + 20).unwrap_or(0) as usize;
            if content_offset < 16
                || content_offset
                    .checked_add(content_len)
                    .map_or(true, |end| end > attr_len)
            {
                None
            } else {
                Some(&record[offset + content_offset..offset + content_offset + content_len])
            }
        } else {
            None
        };

        match attr_type {
            ATTR_STANDARD_INFORMATION => {
                if let Some(content) = resident_content {
                    if content.len() >= 32 {
                        parsed.mtime = u64_at(content, 8).and_then(filetime_to_unix);
                        parsed.atime = u64_at(content, 24).and_then(filetime_to_unix);
                    }
                    if content.len() >= 36 {
                        parsed.attribute_flags = u32_at(content, 32).unwrap_or(0);
                    }
                }
            }
            ATTR_ATTRIBUTE_LIST => {
                if let Some(content) = resident_content {
                    parsed
                        .attribute_list_refs
                        .extend(parse_attribute_list(content)?);
                } else {
                    let (_, size, runs) = parse_nonresident_attribute(record, offset, attr_len)?;
                    if size > 0 {
                        parsed.attribute_list_size = parsed.attribute_list_size.max(size);
                        parsed.attribute_list_runs.extend(runs);
                    }
                }
            }
            ATTR_FILE_NAME => {
                if let Some(content) = resident_content {
                    if let Some(name) = parse_file_name(content) {
                        parsed.names.push(name);
                    }
                }
            }
            ATTR_DATA if name_length == 0 => {
                if let Some(content) = resident_content {
                    parsed.size = content.len() as u64;
                    parsed.allocated = content.len() as u64;
                } else {
                    let (allocated, size, runs) =
                        parse_nonresident_attribute(record, offset, attr_len)?;
                    parsed.allocated = parsed.allocated.max(allocated);
                    parsed.size = parsed.size.max(size);
                    parsed.data_runs.extend(runs);
                }
            }
            ATTR_SECURITY_DESCRIPTOR => {
                if let Some(content) = resident_content {
                    if let Some(sid) = owner_sid_from_security_descriptor(content) {
                        parsed.owner_sid = Some(sid);
                    }
                } else {
                    let (_, size, runs) = parse_nonresident_attribute(record, offset, attr_len)?;
                    if size > 0 {
                        parsed.security_size = parsed.security_size.max(size);
                        parsed.security_runs.extend(runs);
                    }
                }
            }
            ATTR_REPARSE_POINT => {
                if let Some(content) = resident_content {
                    if content.len() >= 4 {
                        parsed.reparse_tag = u32_at(content, 0);
                    }
                }
            }
            _ => {
                let _ = attr_flags;
            }
        }
        offset = attr_end;
    }

    Ok(Some(parsed))
}

fn parse_nonresident_attribute(
    record: &[u8],
    offset: usize,
    attr_len: usize,
) -> Result<(u64, u64, Vec<DataRun>)> {
    if attr_len < 64 {
        return Err("truncated non-resident MFT attribute".into());
    }
    let allocated = u64_at(record, offset + 40).unwrap_or(0);
    let size = u64_at(record, offset + 48).unwrap_or(0);
    let run_offset = u16_at(record, offset + 32).unwrap_or(0) as usize;
    let starting_vcn = u64_at(record, offset + 16).unwrap_or(0);
    if run_offset == 0 || run_offset >= attr_len {
        if size == 0 {
            return Ok((allocated, size, Vec::new()));
        }
        return Err("invalid non-resident MFT attribute runlist offset".into());
    }
    let run_bytes = record
        .get(offset + run_offset..offset + attr_len)
        .ok_or("truncated non-resident MFT attribute")?;
    let runs = decode_data_runs_from(run_bytes, starting_vcn)?;
    Ok((allocated, size, runs))
}

fn parse_attribute_list(content: &[u8]) -> Result<Vec<u64>> {
    let mut refs = Vec::new();
    let mut offset = 0usize;
    while offset
        .checked_add(26)
        .map_or(false, |end| end <= content.len())
    {
        let attr_type = u32_at(content, offset).unwrap_or(0);
        if attr_type == 0 {
            break;
        }
        let entry_len = u16_at(content, offset + 4).ok_or("truncated attribute list")? as usize;
        if entry_len < 26 {
            return Err("invalid NTFS attribute list entry length".into());
        }
        let entry_end = offset
            .checked_add(entry_len)
            .ok_or("NTFS attribute list entry overflow")?;
        if entry_end > content.len() {
            return Err("NTFS attribute list entry is truncated".into());
        }
        let name_len = content[offset + 6] as usize;
        let name_offset = content[offset + 7] as usize;
        if name_len > 0 {
            let name_end = name_offset
                .checked_add(name_len.checked_mul(2).ok_or("attribute list name overflow")?)
                .ok_or("attribute list name overflow")?;
            if name_offset < 26 || name_end > entry_len {
                return Err("invalid NTFS attribute list name".into());
            }
        }
        let base_ref = u64_at(content, offset + 16).ok_or("truncated attribute list")?;
        if attr_type == ATTR_DATA || attr_type == ATTR_ATTRIBUTE_LIST {
            refs.push(base_ref);
        }
        offset = entry_end;
    }
    Ok(refs)
}

fn parse_file_name(content: &[u8]) -> Option<FileNameAttr> {
    if content.len() < 66 {
        return None;
    }
    let parent_record = u64_at(content, 0)? & 0x0000_FFFF_FFFF_FFFF;
    let name_len = content[64] as usize;
    let namespace = content[65];
    let name_end = 66usize.checked_add(name_len.checked_mul(2)?)?;
    if name_end > content.len() {
        return None;
    }
    let mut units = Vec::with_capacity(name_len);
    for index in 0..name_len {
        let start = 66 + index * 2;
        units.push(u16::from_le_bytes([content[start], content[start + 1]]));
    }
    let name = String::from_utf16_lossy(&units);
    if name.is_empty() {
        return None;
    }
    Some(FileNameAttr {
        parent_record,
        namespace,
        name,
        allocated: u64_at(content, 40)?,
        size: u64_at(content, 48)?,
        mtime: u64_at(content, 16).and_then(filetime_to_unix),
        atime: u64_at(content, 32).and_then(filetime_to_unix),
    })
}

fn read_runs_into(
    volume: &mut dyn NtfsVolume,
    cluster_size: u64,
    runs: &[DataRun],
    mut offset: u64,
    buffer: &mut [u8],
) -> Result<()> {
    if cluster_size == 0 {
        return Err("invalid NTFS cluster size".into());
    }
    offset
        .checked_add(buffer.len() as u64)
        .ok_or("data run read overflow")?;
    let mut filled = 0usize;
    while filled < buffer.len() {
        let vcn = offset / cluster_size;
        let within = offset % cluster_size;
        let run = runs
            .iter()
            .find(|run| vcn >= run.vcn && vcn - run.vcn < run.clusters)
            .ok_or("byte offset is outside NTFS data runs")?;
        let lcn = run.lcn.ok_or("NTFS data run is sparse")?;
        let run_end = run
            .vcn
            .checked_add(run.clusters)
            .ok_or("NTFS data run end overflow")?;
        let bytes_in_run = run_end
            .checked_sub(vcn)
            .ok_or("NTFS data run VCN underflow")?
            .checked_mul(cluster_size)
            .and_then(|value| value.checked_sub(within))
            .ok_or("NTFS run size overflow")?;
        if bytes_in_run == 0 {
            return Err("zero-length NTFS data run read".into());
        }
        let available = usize::try_from(bytes_in_run).unwrap_or(usize::MAX);
        let take = (buffer.len() - filled).min(available);
        let lcn_offset = lcn
            .checked_add(vcn - run.vcn)
            .ok_or("NTFS data run LCN overflow")?;
        let disk_offset = lcn_offset
            .checked_mul(cluster_size)
            .and_then(|value| value.checked_add(within))
            .ok_or("NTFS disk offset overflow")?;
        volume.read_at(disk_offset, &mut buffer[filled..filled + take])?;
        filled += take;
        offset = offset
            .checked_add(take as u64)
            .ok_or("NTFS run read offset overflow")?;
    }
    Ok(())
}

fn resolve_security_descriptor(
    record: &mut MftRecord,
    volume: &mut dyn NtfsVolume,
    cluster_size: u64,
) -> Result<()> {
    if record.owner_sid.is_some() || record.security_runs.is_empty() || record.security_size == 0 {
        return Ok(());
    }
    if record.security_size > MAX_SECURITY_DESCRIPTOR_SIZE {
        return Err("NTFS security descriptor is too large".into());
    }
    let size = usize::try_from(record.security_size)
        .map_err(|_| "NTFS security descriptor size overflow")?;
    let mut buffer = vec![0u8; size];
    read_runs_into(volume, cluster_size, &record.security_runs, 0, &mut buffer)?;
    if let Some(sid) = owner_sid_from_security_descriptor(&buffer) {
        record.owner_sid = Some(sid);
    }
    Ok(())
}

fn validate_data_runs(runs: &[DataRun]) -> Result<()> {
    let mut expected_vcn: Option<u64> = None;
    for run in runs {
        if run.clusters == 0 {
            return Err("zero-length NTFS data run".into());
        }
        match expected_vcn {
            Some(expected) if run.vcn != expected => {
                return Err("NTFS data runs are not contiguous".into());
            }
            None if run.vcn != 0 => {
                return Err("NTFS data runs do not start at VCN 0".into());
            }
            _ => {}
        }
        expected_vcn = Some(
            run.vcn
                .checked_add(run.clusters)
                .ok_or("NTFS data run VCN overflow")?,
        );
    }
    Ok(())
}

fn append_data_runs(base: &mut Vec<DataRun>, extra: &[DataRun]) -> Result<()> {
    for run in extra {
        if let Some(existing) = base.iter().find(|existing| existing.vcn == run.vcn) {
            if existing.lcn == run.lcn && existing.clusters == run.clusters {
                continue;
            }
            return Err("overlapping NTFS data runs".into());
        }
        base.push(run.clone());
    }
    base.sort_by_key(|run| run.vcn);
    validate_data_runs(base)
}

fn div_ceil_checked(value: u64, divisor: u64, context: &str) -> Result<u64> {
    if divisor == 0 {
        return Err(format!("{context}: zero divisor").into());
    }
    value
        .checked_add(divisor - 1)
        .map(|rounded| rounded / divisor)
        .ok_or_else(|| format!("{context} overflow").into())
}

fn read_attribute_list_from_runs(
    volume: &mut dyn NtfsVolume,
    cluster_size: u64,
    attr_runs: &[DataRun],
    size: u64,
) -> Result<Vec<u64>> {
    if size == 0 {
        return Ok(Vec::new());
    }
    if size > MAX_ATTRIBUTE_LIST_SIZE {
        return Err("NTFS $ATTRIBUTE_LIST is too large".into());
    }
    let size = usize::try_from(size).map_err(|_| "NTFS $ATTRIBUTE_LIST size overflow")?;
    let mut buffer = vec![0u8; size];
    read_runs_into(volume, cluster_size, attr_runs, 0, &mut buffer)?;
    parse_attribute_list(&buffer)
}

/// Reader over the `$MFT` data runs discovered from record 0.
pub struct MftReader {
    pub boot: BootSector,
    pub runs: Vec<DataRun>,
    pub mft_size: u64,
    pub record_count: u64,
}

impl MftReader {
    pub fn open(volume: &mut dyn NtfsVolume) -> Result<MftReader> {
        let mut boot_buffer = [0u8; 512];
        volume.read_at(0, &mut boot_buffer)?;
        let boot = parse_boot_sector(&boot_buffer)?;
        let record_size = boot.record_size as usize;
        let mft_offset = boot
            .mft_lcn
            .checked_mul(boot.cluster_size)
            .ok_or("MFT offset overflow")?;
        let mut buffer = vec![0u8; record_size];
        volume.read_at(mft_offset, &mut buffer)?;
        let mut record0 = parse_mft_record(&mut buffer, boot.bytes_per_sector as usize, 0)?
            .ok_or("could not read the $MFT record")?;
        let mut runs = record0.data_runs.clone();
        if runs.is_empty() && record0.size > 0 {
            let clusters =
                div_ceil_checked(record0.size, boot.cluster_size, "MFT cluster count")?;
            if clusters == 0 {
                return Err("could not locate the $MFT data runs".into());
            }
            runs.push(DataRun {
                vcn: 0,
                lcn: Some(boot.mft_lcn),
                clusters,
            });
        }
        if runs.is_empty() {
            return Err("could not locate the $MFT data runs".into());
        }
        runs.sort_by_key(|run| run.vcn);
        validate_data_runs(&runs)?;

        let mut pending_refs = record0.attribute_list_refs.clone();
        if !record0.attribute_list_runs.is_empty() && record0.attribute_list_size > 0 {
            pending_refs.extend(read_attribute_list_from_runs(
                volume,
                boot.cluster_size,
                &record0.attribute_list_runs,
                record0.attribute_list_size,
            )?);
        }
        if pending_refs.len() > MAX_MFT_ATTRIBUTE_LIST_REFS {
            return Err("too many $MFT attribute list references".into());
        }

        let mut visited: HashSet<u64> = HashSet::new();
        visited.insert(0);
        let mut extension_count = 0usize;
        let mut index = 0usize;
        while index < pending_refs.len() {
            let raw_ref = pending_refs[index];
            index += 1;
            let record_number = raw_ref & 0x0000_FFFF_FFFF_FFFF;
            let expected_sequence = (raw_ref >> 48) as u16;
            if record_number == 0 || !visited.insert(record_number) {
                continue;
            }
            if visited.len() > MAX_MFT_EXTENSION_RECORDS + 1 {
                return Err("too many $MFT extension records".into());
            }
            let byte_offset = record_number
                .checked_mul(record_size as u64)
                .ok_or("MFT extension record offset overflow")?;
            let mut ext_buffer = vec![0u8; record_size];
            read_runs_into(
                volume,
                boot.cluster_size,
                &runs,
                byte_offset,
                &mut ext_buffer,
            )?;
            let Some(extension) =
                parse_mft_record(&mut ext_buffer, boot.bytes_per_sector as usize, record_number)?
            else {
                continue;
            };
            if !extension.in_use || extension.base_record != 0 {
                continue;
            }
            if expected_sequence != 0 && extension.sequence != expected_sequence {
                return Err("$MFT extension record sequence mismatch".into());
            }
            extension_count += 1;
            if extension_count > MAX_MFT_EXTENSION_RECORDS {
                return Err("too many $MFT extension records".into());
            }
            merge_extension(&mut record0, &extension);
            append_data_runs(&mut runs, &extension.data_runs)?;
            pending_refs.extend(extension.attribute_list_refs.iter().copied());
            if !extension.attribute_list_runs.is_empty() && extension.attribute_list_size > 0 {
                pending_refs.extend(read_attribute_list_from_runs(
                    volume,
                    boot.cluster_size,
                    &extension.attribute_list_runs,
                    extension.attribute_list_size,
                )?);
            }
            if pending_refs.len() > MAX_MFT_ATTRIBUTE_LIST_REFS {
                return Err("too many $MFT attribute list references".into());
            }
        }

        let mft_size = record0.size;
        if mft_size == 0 || mft_size > MAX_MFT_SIZE {
            return Err(format!("invalid $MFT size {mft_size}").into());
        }
        let record_count = div_ceil_checked(mft_size, record_size as u64, "MFT record count")?;
        if record_count == 0 || record_count > MAX_MFT_RECORDS {
            return Err(format!("invalid $MFT record count {record_count}").into());
        }
        let total_clusters = runs
            .iter()
            .try_fold(0u64, |total, run| total.checked_add(run.clusters))
            .ok_or("$MFT cluster count overflow")?;
        let total_bytes = total_clusters
            .checked_mul(boot.cluster_size)
            .ok_or("$MFT byte size overflow")?;
        if mft_size > total_bytes {
            return Err("$MFT data runs are shorter than its recorded size".into());
        }
        Ok(MftReader {
            boot,
            runs,
            mft_size,
            record_count,
        })
    }

    pub fn read_record(
        &self,
        volume: &mut dyn NtfsVolume,
        record_number: u64,
    ) -> Result<Option<MftRecord>> {
        if record_number >= self.record_count {
            return Ok(None);
        }
        let mut buffer = vec![0u8; self.boot.record_size as usize];
        let byte_offset = record_number
            .checked_mul(self.boot.record_size as u64)
            .ok_or("MFT record offset overflow")?;
        self.read_mft_bytes(volume, byte_offset, &mut buffer)?;
        let mut record =
            parse_mft_record(&mut buffer, self.boot.bytes_per_sector as usize, record_number)?;
        if let Some(record) = &mut record {
            resolve_security_descriptor(record, volume, self.boot.cluster_size)?;
        }
        Ok(record)
    }

    fn read_mft_bytes(
        &self,
        volume: &mut dyn NtfsVolume,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<()> {
        let end = offset
            .checked_add(buffer.len() as u64)
            .ok_or("MFT read overflow")?;
        let limit = self
            .mft_size
            .checked_add(self.boot.record_size as u64)
            .unwrap_or(u64::MAX);
        if end > limit {
            return Err("MFT read past end of $MFT data".into());
        }
        read_runs_into(volume, self.boot.cluster_size, &self.runs, offset, buffer)
    }
}

fn merge_extension(base: &mut MftRecord, extension: &MftRecord) {
    if base.names.is_empty() {
        base.names = extension.names.clone();
    } else {
        for name in &extension.names {
            let duplicate = base.names.iter().any(|existing| {
                existing.parent_record == name.parent_record
                    && existing.name == name.name
                    && existing.namespace == name.namespace
            });
            if !duplicate {
                base.names.push(name.clone());
            }
        }
    }
    if base.size == 0 && extension.size > 0 {
        base.size = extension.size;
        base.allocated = extension.allocated;
    } else if extension.allocated > base.allocated {
        base.allocated = extension.allocated;
    }
    if base.mtime.is_none() {
        base.mtime = extension.mtime;
    }
    if base.atime.is_none() {
        base.atime = extension.atime;
    }
    if base.owner_sid.is_none() {
        base.owner_sid = extension.owner_sid.clone();
    }
    if base.reparse_tag.is_none() {
        base.reparse_tag = extension.reparse_tag;
    }
    if base.attribute_flags == 0 {
        base.attribute_flags = extension.attribute_flags;
    }
    for run in &extension.data_runs {
        if !base.data_runs.iter().any(|existing| existing.vcn == run.vcn) {
            base.data_runs.push(run.clone());
        }
    }
    base.data_runs.sort_by_key(|run| run.vcn);
}

fn directory_name_rank(namespace: u8) -> u8 {
    match namespace {
        1 => 0,
        3 => 1,
        0 => 2,
        _ => 3,
    }
}

fn preferred_names(record: &MftRecord) -> Vec<FileNameAttr> {
    let non_dos: Vec<&FileNameAttr> = record
        .names
        .iter()
        .filter(|name| name.namespace != 2)
        .collect();
    let candidates: Vec<&FileNameAttr> = if non_dos.is_empty() {
        record.names.iter().collect()
    } else {
        non_dos
    };
    if record.directory {
        let best = candidates
            .into_iter()
            .min_by_key(|name| (directory_name_rank(name.namespace), name.name.clone()));
        best.cloned().into_iter().collect()
    } else {
        let mut result: Vec<FileNameAttr> = candidates.into_iter().cloned().collect();
        result.sort_by(|left, right| {
            left.name
                .cmp(&right.name)
                .then(left.parent_record.cmp(&right.parent_record))
                .then(left.namespace.cmp(&right.namespace))
        });
        result.dedup_by(|left, right| {
            left.parent_record == right.parent_record && left.name == right.name
        });
        result
    }
}

fn best_directory_name(record: &MftRecord) -> Option<FileNameAttr> {
    preferred_names(record).into_iter().next()
}

fn join_path(parent: &str, name: &str) -> String {
    if parent == "." {
        name.to_string()
    } else {
        format!("{parent}/{name}")
    }
}

fn directory_path(
    record_number: u64,
    records: &HashMap<u64, MftRecord>,
    cache: &mut HashMap<u64, String>,
) -> Option<String> {
    if record_number == MFT_ROOT_RECORD {
        return Some(".".to_string());
    }
    if let Some(path) = cache.get(&record_number) {
        return Some(path.clone());
    }
    let mut chain: Vec<(u64, String)> = Vec::new();
    let mut visiting: HashSet<u64> = HashSet::new();
    let mut current = record_number;
    let mut base_path = loop {
        if current == MFT_ROOT_RECORD {
            break ".".to_string();
        }
        if let Some(path) = cache.get(&current) {
            break path.clone();
        }
        if !visiting.insert(current) || chain.len() > 4096 {
            return None;
        }
        let record = records.get(&current)?;
        if !record.in_use || !record.directory {
            return None;
        }
        let name = best_directory_name(record)?;
        let parent = name.parent_record;
        chain.push((current, name.name));
        current = parent;
    };
    for (id, name) in chain.into_iter().rev() {
        base_path = join_path(&base_path, &name);
        cache.insert(id, base_path.clone());
    }
    cache.get(&record_number).cloned()
}

fn entry_kind(record: &MftRecord) -> i64 {
    if record.reparse_tag == Some(IO_REPARSE_TAG_SYMLINK) {
        KIND_SYMLINK
    } else if record.directory || record.attribute_flags & FILE_ATTRIBUTE_DIRECTORY != 0 {
        KIND_DIR
    } else if record.size == 0 && record.allocated == 0 && record.names.is_empty() {
        KIND_OTHER
    } else {
        KIND_FILE
    }
}

fn is_reserved_metadata_path(path: &str) -> bool {
    if path == "." {
        return false;
    }
    let first = path.split('/').next().unwrap_or(path);
    [
        "$MFT",
        "$MFTMirr",
        "$LogFile",
        "$Volume",
        "$AttrDef",
        "$Bitmap",
        "$Boot",
        "$BadClus",
        "$Secure",
        "$UpCase",
        "$Extend",
    ]
    .iter()
    .any(|name| first.eq_ignore_ascii_case(name))
}

fn read_mft_entries(
    reader: &MftReader,
    volume: &mut dyn NtfsVolume,
) -> (Vec<NtfsEntry>, u64) {
    let mut records: HashMap<u64, MftRecord> = HashMap::new();
    let mut pending: HashMap<u64, Vec<MftRecord>> = HashMap::new();
    let mut errors = 0u64;

    for index in 0..reader.record_count {
        match reader.read_record(volume, index) {
            Ok(Some(record)) => {
                if !record.in_use {
                    continue;
                }
                if record.base_reference == 0 {
                    records.insert(record.record_number, record);
                } else if let Some(base) = records.get_mut(&record.base_record) {
                    merge_extension(base, &record);
                } else {
                    pending.entry(record.base_record).or_default().push(record);
                }
            }
            Ok(None) => {}
            Err(_) => errors += 1,
        }
    }
    for (base_id, extensions) in pending {
        if let Some(base) = records.get_mut(&base_id) {
            for extension in &extensions {
                merge_extension(base, extension);
            }
        }
    }

    let mut entries = Vec::new();
    let mut cache: HashMap<u64, String> = HashMap::new();

    if let Some(root) = records.get(&MFT_ROOT_RECORD) {
        entries.push(NtfsEntry {
            path: ".".to_string(),
            kind: entry_kind(root),
            size: root.size,
            allocated: root.allocated,
            mtime: root.mtime,
            atime: root.atime,
            sid: root.owner_sid.clone(),
            file_id: file_id_for_record(root.record_number, root.sequence),
            hard_links: root.hard_links,
        });
    } else {
        entries.push(NtfsEntry {
            path: ".".to_string(),
            kind: KIND_DIR,
            size: 0,
            allocated: 0,
            mtime: None,
            atime: None,
            sid: None,
            file_id: file_id_for_record(MFT_ROOT_RECORD, 0),
            hard_links: 1,
        });
    }

    let mut ids: Vec<u64> = records.keys().copied().collect();
    ids.sort_unstable();
    for id in ids {
        if id == MFT_ROOT_RECORD {
            continue;
        }
        let record = &records[&id];
        let kind = entry_kind(record);
        if record.directory {
            let Some(path) = directory_path(id, &records, &mut cache) else {
                errors += 1;
                continue;
            };
            if is_reserved_metadata_path(&path) {
                continue;
            }
            entries.push(NtfsEntry {
                path,
                kind,
                size: record.size,
                allocated: record.allocated,
                mtime: record.mtime,
                atime: record.atime,
                sid: record.owner_sid.clone(),
                file_id: file_id_for_record(id, record.sequence),
                hard_links: record.hard_links,
            });
            continue;
        }

        let names = preferred_names(record);
        if names.is_empty() {
            errors += 1;
            continue;
        }
        for name in names {
            let Some(parent_path) = directory_path(name.parent_record, &records, &mut cache)
            else {
                errors += 1;
                continue;
            };
            let path = join_path(&parent_path, &name.name);
            if is_reserved_metadata_path(&path) {
                continue;
            }
            entries.push(NtfsEntry {
                path,
                kind,
                size: record.size,
                allocated: record.allocated,
                mtime: record.mtime.or(name.mtime),
                atime: record.atime.or(name.atime),
                sid: record.owner_sid.clone(),
                file_id: file_id_for_record(id, record.sequence),
                hard_links: record.hard_links,
            });
        }
    }

    (entries, errors)
}

fn normalize_root_prefix(prefix: &str) -> String {
    prefix
        .replace('\\', "/")
        .trim_matches('/')
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect::<Vec<_>>()
        .join("/")
}

fn path_is_excluded(glob: &GlobSet, path: &str) -> bool {
    if glob.is_empty() || path == "." {
        return false;
    }
    let mut end = 0usize;
    for part in path.split('/') {
        if end == 0 {
            end = part.len();
        } else {
            end += 1 + part.len();
        }
        if glob.is_match(&path[..end]) {
            return true;
        }
    }
    false
}

fn strip_root_prefix(path: &str, prefix: &str) -> Option<String> {
    if path == prefix {
        return Some(".".to_string());
    }
    if let Some(rest) = path.strip_prefix(prefix).and_then(|rest| rest.strip_prefix('/')) {
        return Some(rest.to_string());
    }
    #[cfg(windows)]
    {
        if path.len() == prefix.len() && path.eq_ignore_ascii_case(prefix) {
            return Some(".".to_string());
        }
        if path.len() > prefix.len()
            && path.is_char_boundary(prefix.len())
            && path[..prefix.len()].eq_ignore_ascii_case(prefix)
        {
            return path[prefix.len()..].strip_prefix('/').map(str::to_string);
        }
    }
    None
}

fn rebase_and_filter(
    entries: Vec<NtfsEntry>,
    root_prefix: &str,
    excludes: &GlobSet,
) -> Result<(Vec<NtfsEntry>, u64, u64)> {
    let prefix = normalize_root_prefix(root_prefix);
    let mut out = Vec::new();
    let mut found_root = prefix.is_empty();

    for mut entry in entries {
        let relative = if prefix.is_empty() {
            entry.path.clone()
        } else if let Some(relative) = strip_root_prefix(&entry.path, &prefix) {
            if relative == "." {
                found_root = true;
            }
            relative
        } else {
            continue;
        };
        if path_is_excluded(excludes, &relative) {
            continue;
        }
        entry.path = relative;
        out.push(entry);
    }
    if !found_root {
        return Err(format!("NTFS path '{prefix}' was not found in the MFT").into());
    }

    // Deterministic order also decides which hardlink path keeps the bytes.
    out.sort_by(|left, right| left.path.cmp(&right.path));
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut hardlinks = 0u64;
    for entry in &mut out {
        if entry.kind == KIND_DIR {
            continue;
        }
        if !seen_ids.insert(entry.file_id.clone()) {
            entry.size = 0;
            entry.allocated = 0;
            hardlinks += 1;
        }
    }
    Ok((out, 0, hardlinks))
}

fn file_id_for_record(record_number: u64, sequence: u16) -> String {
    format!("{record_number:x}:{sequence:x}")
}

fn legacy_file_id_for_record(record_number: u64) -> String {
    format!("{record_number:x}")
}

fn parse_file_id(file_id: &str) -> Option<(u64, Option<u16>)> {
    if let Some((record, sequence)) = file_id.split_once(':') {
        Some((
            u64::from_str_radix(record, 16).ok()?,
            Some(u16::from_str_radix(sequence, 16).ok()?),
        ))
    } else {
        Some((u64::from_str_radix(file_id, 16).ok()?, None))
    }
}

fn usn_file_id(raw: u64) -> String {
    let record_number = raw & 0x0000_FFFF_FFFF_FFFF;
    let sequence = (raw >> 48) as u16;
    file_id_for_record(record_number, sequence)
}

fn uuid_file_id(bytes: &[u8]) -> String {
    let raw = u64_at(bytes, 0).unwrap_or(0);
    usn_file_id(raw)
}

pub fn parse_usn_records(buffer: &[u8]) -> Result<Vec<UsnRecord>> {
    let mut records = Vec::new();
    let mut offset = 0usize;
    while offset
        .checked_add(4)
        .map_or(false, |end| end <= buffer.len())
    {
        let record_len = u32_at(buffer, offset).unwrap_or(0) as usize;
        if record_len == 0 {
            break;
        }
        let record_end = offset
            .checked_add(record_len)
            .ok_or("USN record offset overflow")?;
        if record_len < 8 || record_end > buffer.len() {
            return Err("invalid USN record length".into());
        }
        let record = &buffer[offset..offset + record_len];
        let major = u16_at(record, 4).unwrap_or(0);
        let parsed = match major {
            2 => {
                if record_len < 60 {
                    return Err("USN v2 record is too short".into());
                }
                let file_reference = u64_at(record, 8).unwrap_or(0);
                let parent_reference = u64_at(record, 16).unwrap_or(0);
                let usn = u64_at(record, 24).unwrap_or(0) as i64;
                let raw_time = u64_at(record, 32).unwrap_or(0);
                let reason = u32_at(record, 40).unwrap_or(0);
                let attributes = u32_at(record, 52).unwrap_or(0);
                let name_len = u16_at(record, 56).unwrap_or(0) as usize;
                let name_offset = u16_at(record, 58).unwrap_or(0) as usize;
                let name = decode_usn_name(record, name_offset, name_len, 60)?;
                UsnRecord {
                    file_id: usn_file_id(file_reference),
                    parent_file_id: usn_file_id(parent_reference),
                    usn,
                    timestamp: filetime_to_unix(raw_time),
                    reason,
                    attributes,
                    name,
                }
            }
            3 => {
                if record_len < 76 {
                    return Err("USN v3 record is too short".into());
                }
                let file_id = uuid_file_id(&record[8..24]);
                let parent_file_id = uuid_file_id(&record[24..40]);
                let usn = u64_at(record, 40).unwrap_or(0) as i64;
                let raw_time = u64_at(record, 48).unwrap_or(0);
                let reason = u32_at(record, 56).unwrap_or(0);
                let attributes = u32_at(record, 68).unwrap_or(0);
                let name_len = u16_at(record, 72).unwrap_or(0) as usize;
                let name_offset = u16_at(record, 74).unwrap_or(0) as usize;
                let name = decode_usn_name(record, name_offset, name_len, 76)?;
                UsnRecord {
                    file_id,
                    parent_file_id,
                    usn,
                    timestamp: filetime_to_unix(raw_time),
                    reason,
                    attributes,
                    name,
                }
            }
            other => return Err(format!("unsupported USN record version {other}").into()),
        };
        records.push(parsed);
        offset = record_end;
    }
    Ok(records)
}

fn decode_usn_name(
    record: &[u8],
    offset: usize,
    length_chars: usize,
    header_size: usize,
) -> Result<String> {
    let byte_len = length_chars
        .checked_mul(2)
        .ok_or("USN filename length overflow")?;
    let end = offset.checked_add(byte_len).ok_or("USN filename overflow")?;
    if offset < header_size || end > record.len() {
        return Err("USN filename is outside the record".into());
    }
    let mut units = Vec::with_capacity(length_chars);
    for index in 0..length_chars {
        let start = offset + index * 2;
        units.push(u16::from_le_bytes([record[start], record[start + 1]]));
    }
    Ok(String::from_utf16_lossy(&units))
}

fn read_usn_since(
    volume: &mut dyn NtfsVolume,
    start_usn: i64,
    end_usn: i64,
) -> Result<(Vec<UsnRecord>, i64)> {
    let mut records = Vec::new();
    let mut cursor = start_usn;
    let mut guard = 0u32;
    while cursor < end_usn {
        let chunk = volume.read_usn_journal(cursor)?;
        let next = chunk.next_usn;
        records.extend(chunk.records);
        if next <= cursor {
            break;
        }
        cursor = next;
        guard += 1;
        if guard > 1_000_000 {
            return Err("USN journal read did not make progress".into());
        }
    }
    Ok((records, cursor.max(start_usn)))
}

/// A raw NTFS image opened as a regular file.
pub struct ImageVolume {
    file: File,
    length: u64,
}

impl ImageVolume {
    pub fn open(path: &Path) -> Result<ImageVolume> {
        let file = File::open(path)?;
        let length = file.metadata()?.len();
        Ok(ImageVolume { file, length })
    }
}

impl NtfsVolume for ImageVolume {
    fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> Result<()> {
        let end = offset
            .checked_add(buffer.len() as u64)
            .ok_or("image read overflow")?;
        if end > self.length {
            return Err("read past the end of the NTFS image".into());
        }
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(buffer)?;
        Ok(())
    }

    fn query_usn_journal(&mut self) -> Result<UsnJournal> {
        Err("USN journal state is not stored in a raw image file".into())
    }

    fn read_usn_journal(&mut self, _start_usn: i64) -> Result<UsnChunk> {
        Err("USN journal records are not stored in a raw image file".into())
    }
}

fn image_root_prefix(root: &Path) -> String {
    let mut parts = Vec::new();
    for component in root.components() {
        if let Component::Normal(part) = component {
            parts.push(part.to_string_lossy().into_owned());
        }
    }
    parts.join("/")
}

#[cfg(windows)]
fn windows_root(root: &Path) -> Result<(String, String)> {
    let canonical = fs::canonicalize(root)?;
    let text = canonical.to_string_lossy();
    let stripped = text.strip_prefix(r"\\?\").unwrap_or(&text);
    let bytes = stripped.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        let drive = bytes[0] as char;
        let rest = &stripped[2..];
        let rest = rest.trim_start_matches(|ch| ch == '\\' || ch == '/');
        let prefix = rest
            .split(|ch| ch == '\\' || ch == '/')
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join("/");
        return Ok((format!(r"\\.\{}:", drive), prefix));
    }
    Err(format!(
        "{} is not a local NTFS drive root; pass a drive path such as C:\\",
        root.display()
    )
    .into())
}

/// Run the NTFS fast path for `options`, falling back to a full MFT scan when
/// an incremental checkpoint cannot be used.
pub fn scan(options: &ScanOptions) -> Result<ScanStats> {
    let started = Instant::now();
    let root_text = options.root.to_string_lossy().into_owned();
    let (mut volume, root_prefix): (Box<dyn NtfsVolume>, String) =
        if let Some(image) = &options.ntfs_image {
            (
                Box::new(ImageVolume::open(image)?),
                image_root_prefix(&options.root),
            )
        } else if cfg!(windows) {
            #[cfg(windows)]
            {
                let (device, prefix) = windows_root(&options.root)?;
                (windows::open_volume(&device)?, prefix)
            }
            #[cfg(not(windows))]
            {
                unreachable!()
            }
        } else {
            return Err(
                "NTFS fast path is only available on Windows; use --ntfs-image to scan a raw image"
                    .into(),
            );
        };

    if options.ntfs_incremental {
        match try_incremental(options, &mut *volume, &root_text, started)? {
            Some(stats) => return Ok(stats),
            None => {}
        }
    }

    let mut boot_buffer = [0u8; 512];
    volume.read_at(0, &mut boot_buffer)?;
    let boot = parse_boot_sector(&boot_buffer)?;
    let journal = volume.query_usn_journal().ok();
    let reader = MftReader::open(&mut *volume)?;
    let (raw_entries, errors) = read_mft_entries(&reader, &mut *volume);
    let glob = GlobSet::new(&options.excludes);
    let (entries, filter_errors, hardlinks) =
        rebase_and_filter(raw_entries, &root_prefix, &glob)?;
    let counters = ScanCounters {
        errors: errors + filter_errors,
        hardlinks,
        mount_points_skipped: 0,
        cycles_skipped: 0,
    };
    let state = NtfsState {
        volume_serial: boot.volume_serial,
        journal_id: journal.as_ref().map(|journal| journal.id).unwrap_or(0),
        next_usn: journal.as_ref().map(|journal| journal.next_usn).unwrap_or(0),
    };
    let state_text = state.encode();

    scanner::scan_stream(options, Some(&state_text), |emit| {
        for entry in entries {
            emit(Entry {
                rel_path: entry.path,
                kind: entry.kind,
                size: entry.size,
                allocated: entry.allocated,
                mtime: entry.mtime,
                atime: entry.atime,
                uid: None,
                gid: None,
                sid: entry.sid,
                file_id: Some(entry.file_id),
            })?;
        }
        Ok(counters)
    })
}

fn try_incremental(
    options: &ScanOptions,
    volume: &mut dyn NtfsVolume,
    root_text: &str,
    started: Instant,
) -> Result<Option<ScanStats>> {
    if !options.db_path.exists() {
        return Ok(None);
    }
    let connection = Connection::open(&options.db_path)?;
    store::configure_write(&connection)?;
    store::ensure_schema(&connection)?;
    let meta = match store::read_snapshot(&connection, None) {
        Ok(meta) => meta,
        Err(_) => return Ok(None),
    };
    if meta.root != root_text {
        eprintln!(
            "warning: NTFS incremental scan unavailable (latest snapshot root is {}); running a full MFT scan",
            meta.root
        );
        return Ok(None);
    }
    let Some(state_text) = meta.ntfs_state.as_deref() else {
        eprintln!("warning: NTFS incremental scan unavailable (latest snapshot has no NTFS state); running a full MFT scan");
        return Ok(None);
    };
    let Some(state) = NtfsState::decode(state_text) else {
        eprintln!("warning: NTFS incremental scan unavailable (invalid NTFS state); running a full MFT scan");
        return Ok(None);
    };
    let scan_options = store::encode_scan_options_ext(
        options.threads,
        options.batch_size,
        &options.excludes,
        options.cross_mounts,
        options.ntfs,
        options.ntfs_incremental,
    );
    if meta.scan_options.as_deref() != Some(scan_options.as_str()) {
        eprintln!("warning: NTFS incremental scan unavailable (scan options changed); running a full MFT scan");
        return Ok(None);
    }

    let mut boot_buffer = [0u8; 512];
    volume.read_at(0, &mut boot_buffer)?;
    let boot = parse_boot_sector(&boot_buffer)?;
    if state.volume_serial != boot.volume_serial {
        eprintln!("warning: NTFS incremental scan unavailable (volume serial changed); running a full MFT scan");
        return Ok(None);
    }
    let journal = match volume.query_usn_journal() {
        Ok(journal) => journal,
        Err(err) => {
            eprintln!(
                "warning: NTFS incremental scan unavailable ({err}); running a full MFT scan"
            );
            return Ok(None);
        }
    };
    if state.journal_id == 0 || state.journal_id != journal.id {
        eprintln!("warning: NTFS incremental scan unavailable (USN journal id changed); running a full MFT scan");
        return Ok(None);
    }
    if state.next_usn < journal.first_usn || state.next_usn > journal.next_usn {
        eprintln!("warning: NTFS incremental scan unavailable (USN journal wrapped or checkpoint out of range); running a full MFT scan");
        return Ok(None);
    }
    let missing_ids: i64 = connection.query_row(
        "SELECT COUNT(*) FROM entry WHERE snapshot_id = ?1 AND file_id IS NULL",
        [meta.id],
        |row| row.get(0),
    )?;
    if missing_ids > 0 {
        eprintln!("warning: NTFS incremental scan unavailable (previous snapshot has entries without file ids); running a full MFT scan");
        return Ok(None);
    }

    let reader = MftReader::open(volume)?;
    let (records, checkpoint) = match read_usn_since(volume, state.next_usn, journal.next_usn) {
        Ok(result) => result,
        Err(err) => {
            eprintln!(
                "warning: NTFS incremental scan unavailable ({err}); running a full MFT scan"
            );
            return Ok(None);
        }
    };

    let scanned_at = crate::unix_now();
    let new_state = NtfsState {
        volume_serial: boot.volume_serial,
        journal_id: journal.id,
        next_usn: checkpoint,
    };
    let new_state_text = new_state.encode();
    let host = crate::hostname();
    let glob = GlobSet::new(&options.excludes);
    let errors = 0u64;

    let transaction = connection.unchecked_transaction()?;
    let snapshot_id = store::insert_snapshot(
        &transaction,
        &NewSnapshot {
            root: root_text,
            scanned_at,
            host: host.as_deref(),
            tool_version: env!("CARGO_PKG_VERSION"),
            scan_options: Some(&scan_options),
            ntfs_state: Some(&new_state_text),
        },
    )?;
    transaction.execute(
        "INSERT INTO entry
             (snapshot_id, path, kind, size, allocated, mtime, atime, uid, gid, sid, file_id)
         SELECT ?1, path, kind, size, allocated, mtime, atime, uid, gid, sid, file_id
           FROM entry WHERE snapshot_id = ?2",
        params![snapshot_id, meta.id],
    )?;

    for record in &records {
        if record.reason & USN_REASON_FILE_DELETE != 0 {
            delete_file(&transaction, snapshot_id, &record.file_id)?;
            continue;
        }
        if record.reason & USN_RELEVANT_CHANGES == 0 {
            continue;
        }
        if let Err(err) = refresh_file(
            &transaction,
            snapshot_id,
            &record.file_id,
            &reader,
            volume,
            &glob,
        ) {
            eprintln!(
                "warning: NTFS incremental scan unavailable ({err}); running a full MFT scan"
            );
            drop(transaction);
            return Ok(None);
        }
    }

    let (entry_count, total_bytes, total_allocated): (i64, i64, i64) = transaction.query_row(
        "SELECT COUNT(*), COALESCE(SUM(size), 0), COALESCE(SUM(allocated), 0)
           FROM entry WHERE snapshot_id = ?1",
        [snapshot_id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    store::write_directory_rollups(&transaction, snapshot_id)?;
    let elapsed_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
    store::finish_snapshot(
        &transaction,
        snapshot_id,
        elapsed_ms,
        entry_count.max(0) as u64,
        total_bytes.max(0) as u64,
        total_allocated.max(0) as u64,
        errors,
    )?;
    transaction.commit()?;
    connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    let db_bytes = fs::metadata(&options.db_path)?.len();
    let elapsed = started.elapsed();

    Ok(Some(ScanStats {
        snapshot_id,
        entries: entry_count.max(0) as u64,
        total_bytes: total_bytes.max(0) as u64,
        total_allocated_bytes: total_allocated.max(0) as u64,
        errors,
        hardlinks: 0,
        mount_points_skipped: 0,
        cycles_skipped: 0,
        elapsed,
        db_bytes,
        peak_rss_bytes: crate::peak_rss_bytes(),
    }))
}

fn parent_path(
    tx: &Transaction<'_>,
    snapshot_id: i64,
    parent_record: u64,
) -> Result<Option<String>> {
    use rusqlite::OptionalExtension;
    let legacy_id = legacy_file_id_for_record(parent_record);
    let prefix = format!("{parent_record:x}:");
    let path = tx
        .query_row(
            "SELECT path FROM entry
              WHERE snapshot_id = ?1 AND kind = ?2
                AND (file_id = ?3 OR substr(file_id, 1, length(?4)) = ?4)
              LIMIT 1",
            params![snapshot_id, KIND_DIR, legacy_id, prefix],
            |row| row.get(0),
        )
        .optional()?;
    Ok(path)
}

fn delete_subtree(tx: &Transaction<'_>, snapshot_id: i64, path: &str) -> Result<()> {
    if path == "." {
        return Ok(());
    }
    tx.execute(
        "DELETE FROM entry
          WHERE snapshot_id = ?1
            AND (path = ?2 OR substr(path, 1, length(?2) + 1) = ?2 || '/')",
        params![snapshot_id, path],
    )?;
    Ok(())
}

fn delete_file(tx: &Transaction<'_>, snapshot_id: i64, file_id: &str) -> Result<()> {
    let legacy_id = parse_file_id(file_id)
        .map(|(record_number, _)| legacy_file_id_for_record(record_number))
        .unwrap_or_else(|| file_id.to_string());
    let mut statement = tx.prepare(
        "SELECT path, kind FROM entry
          WHERE snapshot_id = ?1 AND (file_id = ?2 OR file_id = ?3)",
    )?;
    let rows: Vec<(String, i64)> = statement
        .query_map(params![snapshot_id, file_id, legacy_id], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(statement);
    for (path, kind) in rows {
        if kind == KIND_DIR || kind == KIND_SYMLINK {
            delete_subtree(tx, snapshot_id, &path)?;
        }
        tx.execute(
            "DELETE FROM entry WHERE snapshot_id = ?1 AND path = ?2",
            params![snapshot_id, path],
        )?;
    }
    tx.execute(
        "DELETE FROM entry WHERE snapshot_id = ?1 AND (file_id = ?2 OR file_id = ?3)",
        params![snapshot_id, file_id, legacy_id],
    )?;
    Ok(())
}

fn insert_entry(
    tx: &Transaction<'_>,
    snapshot_id: i64,
    entry: &EntryWithId,
) -> Result<()> {
    let size = i64::try_from(entry.size).map_err(|_| "NTFS entry size exceeds i64::MAX")?;
    let allocated =
        i64::try_from(entry.allocated).map_err(|_| "NTFS allocated size exceeds i64::MAX")?;
    tx.execute(
        "DELETE FROM entry WHERE snapshot_id = ?1 AND path = ?2",
        params![snapshot_id, entry.path],
    )?;
    tx.execute(
        "INSERT INTO entry
             (snapshot_id, path, kind, size, allocated, mtime, atime, uid, gid, sid, file_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, NULL, ?8, ?9)",
        params![
            snapshot_id,
            entry.path,
            entry.kind,
            size,
            allocated,
            entry.mtime,
            entry.atime,
            entry.sid,
            entry.file_id,
        ],
    )?;
    Ok(())
}

struct EntryWithId {
    path: String,
    kind: i64,
    size: u64,
    allocated: u64,
    mtime: Option<i64>,
    atime: Option<i64>,
    sid: Option<String>,
    file_id: String,
}

struct ResolvedPath {
    path: String,
    mtime: Option<i64>,
    atime: Option<i64>,
}

fn refresh_file(
    tx: &Transaction<'_>,
    snapshot_id: i64,
    file_id: &str,
    reader: &MftReader,
    volume: &mut dyn NtfsVolume,
    excludes: &GlobSet,
) -> Result<()> {
    let Some((record_number, expected_sequence)) = parse_file_id(file_id) else {
        return Ok(());
    };
    let record = match reader.read_record(volume, record_number)? {
        Some(record)
            if record.in_use
                && record.base_reference == 0
                && expected_sequence.map_or(true, |sequence| sequence == record.sequence) =>
        {
            record
        }
        _ => {
            delete_file(tx, snapshot_id, file_id)?;
            return Ok(());
        }
    };
    let canonical_id = file_id_for_record(record.record_number, record.sequence);
    let legacy_id = legacy_file_id_for_record(record_number);

    let old_rows: Vec<(String, i64)> = {
        let mut statement = tx.prepare(
            "SELECT path, kind FROM entry
              WHERE snapshot_id = ?1 AND (file_id = ?2 OR file_id = ?3)",
        )?;
        let rows = statement
            .query_map(params![snapshot_id, file_id, legacy_id], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };

    let names = preferred_names(&record);
    let mut resolved: Vec<ResolvedPath> = Vec::new();
    for name in &names {
        let Some(parent) = parent_path(tx, snapshot_id, name.parent_record)? else {
            continue;
        };
        let path = join_path(&parent, &name.name);
        if is_reserved_metadata_path(&path) || path_is_excluded(excludes, &path) {
            continue;
        }
        resolved.push(ResolvedPath {
            path,
            mtime: record.mtime.or(name.mtime),
            atime: record.atime.or(name.atime),
        });
    }
    resolved.sort_by(|left, right| left.path.cmp(&right.path));
    resolved.dedup_by(|left, right| left.path == right.path);

    let kind = entry_kind(&record);

    if record.directory || kind == KIND_DIR {
        let Some(new_path) = resolved.into_iter().next().map(|resolved| resolved.path) else {
            // Do not wipe descendants when the parent cannot be resolved from the
            // snapshot; explicit USN deletes still remove subtrees via delete_file.
            return Ok(());
        };

        for (old_path, _) in &old_rows {
            if old_path != &new_path && old_path != "." {
                tx.execute(
                    "UPDATE entry
                        SET path = ?1 || substr(path, length(?2) + 1)
                      WHERE snapshot_id = ?3
                        AND (path = ?2
                             OR substr(path, 1, length(?2) + 1) = ?2 || '/')",
                    params![new_path, old_path, snapshot_id],
                )?;
            }
        }
        insert_entry(
            tx,
            snapshot_id,
            &EntryWithId {
                path: new_path,
                kind,
                size: record.size,
                allocated: record.allocated,
                mtime: record.mtime,
                atime: record.atime,
                sid: record.owner_sid.clone(),
                file_id: canonical_id,
            },
        )?;
        return Ok(());
    }

    if resolved.is_empty() {
        delete_file(tx, snapshot_id, file_id)?;
        return Ok(());
    }
    let paths: Vec<&str> = resolved.iter().map(|entry| entry.path.as_str()).collect();

    let mut old_paths: Vec<String> = old_rows.into_iter().map(|(path, _)| path).collect();
    old_paths.sort();
    for old_path in old_paths {
        if !paths.contains(&old_path.as_str()) {
            tx.execute(
                "DELETE FROM entry WHERE snapshot_id = ?1 AND path = ?2",
                params![snapshot_id, old_path],
            )?;
        }
    }
    for (index, resolved) in resolved.into_iter().enumerate() {
        let (size, allocated) = if index == 0 {
            (record.size, record.allocated)
        } else {
            (0, 0)
        };
        insert_entry(
            tx,
            snapshot_id,
            &EntryWithId {
                path: resolved.path,
                kind,
                size,
                allocated,
                mtime: resolved.mtime,
                atime: resolved.atime,
                sid: record.owner_sid.clone(),
                file_id: canonical_id.clone(),
            },
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use crate::KIND_FILE;

    const SECTOR: usize = 512;
    const RECORD: usize = 1024;

    fn boot_sector(mft_lcn: u64, serial: u64, record_size_byte: i8) -> Vec<u8> {
        let mut boot = vec![0u8; 512];
        boot[3..11].copy_from_slice(b"NTFS    ");
        boot[0x0B..0x0D].copy_from_slice(&(SECTOR as u16).to_le_bytes());
        boot[0x0D] = 1; // sectors per cluster (512-byte clusters keep fixtures small)
        boot[0x30..0x38].copy_from_slice(&mft_lcn.to_le_bytes());
        boot[0x40] = record_size_byte as u8;
        boot[0x48..0x50].copy_from_slice(&serial.to_le_bytes());
        boot
    }

    fn filetime(unix: i64) -> u64 {
        ((unix + 11_644_473_600) as u64) * 10_000_000
    }

    fn resident_attr(attr_type: u32, content: &[u8]) -> Vec<u8> {
        let mut attr = vec![0u8; 24 + content.len()];
        attr[0..4].copy_from_slice(&attr_type.to_le_bytes());
        let len = attr.len() as u32;
        attr[4..8].copy_from_slice(&len.to_le_bytes());
        attr[8] = 0;
        attr[20..22].copy_from_slice(&24u16.to_le_bytes());
        attr[16..20].copy_from_slice(&(content.len() as u32).to_le_bytes());
        attr[24..].copy_from_slice(content);
        attr
    }

    fn nonresident_attr_with_vcn(
        attr_type: u32,
        starting_vcn: u64,
        allocated: u64,
        size: u64,
        runs: &[u8],
    ) -> Vec<u8> {
        let run_offset = 64u16;
        let len = 64 + runs.len();
        let mut attr = vec![0u8; len];
        attr[0..4].copy_from_slice(&attr_type.to_le_bytes());
        attr[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        attr[8] = 1;
        attr[16..24].copy_from_slice(&starting_vcn.to_le_bytes());
        attr[32..34].copy_from_slice(&run_offset.to_le_bytes());
        attr[40..48].copy_from_slice(&allocated.to_le_bytes());
        attr[48..56].copy_from_slice(&size.to_le_bytes());
        attr[56..64].copy_from_slice(&size.to_le_bytes());
        attr[64..].copy_from_slice(runs);
        attr
    }

    fn nonresident_attr(attr_type: u32, allocated: u64, size: u64, runs: &[u8]) -> Vec<u8> {
        nonresident_attr_with_vcn(attr_type, 0, allocated, size, runs)
    }

    fn file_ref(record_number: u64, sequence: u16) -> u64 {
        record_number | ((sequence as u64) << 48)
    }

    fn encode_run(lcn: u64, clusters: u64) -> Vec<u8> {
        // one-byte length, two-byte signed offset delta from previous LCN
        let mut out = vec![0u8; 4];
        out[0] = 0x21;
        out[1] = clusters as u8;
        let delta = lcn as u16;
        out[2] = delta as u8;
        out[3] = (delta >> 8) as u8;
        out.push(0);
        out
    }

    fn standard_info(mtime: i64, atime: i64, flags: u32) -> Vec<u8> {
        let mut content = vec![0u8; 48];
        content[8..16].copy_from_slice(&filetime(mtime).to_le_bytes());
        content[24..32].copy_from_slice(&filetime(atime).to_le_bytes());
        content[32..36].copy_from_slice(&flags.to_le_bytes());
        resident_attr(ATTR_STANDARD_INFORMATION, &content)
    }

    fn file_name_attr(parent: u64, name: &str, namespace: u8, size: u64, allocated: u64) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let mut content = vec![0u8; 66 + units.len() * 2];
        content[0..8].copy_from_slice(&parent.to_le_bytes());
        content[40..48].copy_from_slice(&allocated.to_le_bytes());
        content[48..56].copy_from_slice(&size.to_le_bytes());
        content[64] = units.len() as u8;
        content[65] = namespace;
        for (index, unit) in units.iter().enumerate() {
            let start = 66 + index * 2;
            content[start..start + 2].copy_from_slice(&unit.to_le_bytes());
        }
        resident_attr(ATTR_FILE_NAME, &content)
    }

    fn security_content(sid: &str) -> Vec<u8> {
        // parse "S-1-5-21-1" into a binary SID
        let parts: Vec<&str> = sid.split('-').collect();
        let revision: u8 = parts[1].parse().unwrap();
        let authority: u64 = parts[2].parse().unwrap();
        let subs: Vec<u32> = parts[3..].iter().map(|part| part.parse().unwrap()).collect();
        let mut sid_bytes = vec![revision, subs.len() as u8];
        let authority_bytes = authority.to_be_bytes();
        sid_bytes.extend_from_slice(&authority_bytes[2..8]);
        for sub in subs {
            sid_bytes.extend_from_slice(&sub.to_le_bytes());
        }
        let owner_offset = 20u32;
        let mut content = vec![0u8; 20];
        content[0] = 1;
        content[2..4].copy_from_slice(&0x8000u16.to_le_bytes());
        content[4..8].copy_from_slice(&owner_offset.to_le_bytes());
        content.extend_from_slice(&sid_bytes);
        content
    }

    fn security_attr(sid: &str) -> Vec<u8> {
        resident_attr(ATTR_SECURITY_DESCRIPTOR, &security_content(sid))
    }

    fn data_attr(size: u64, allocated: u64) -> Vec<u8> {
        if size <= 64 {
            resident_attr(ATTR_DATA, &vec![7u8; size as usize])
        } else {
            nonresident_attr(
                ATTR_DATA,
                allocated,
                size,
                &encode_run(100, allocated.max(512) / 512),
            )
        }
    }

    fn raw_record(
        record_number: u64,
        flags: u16,
        base_record: u64,
        attrs: &[Vec<u8>],
    ) -> Vec<u8> {
        let mut record = vec![0u8; RECORD];
        record[0..4].copy_from_slice(b"FILE");
        record[0x2C..0x30].copy_from_slice(&(record_number as u32).to_le_bytes());
        let usa_offset = 0x30u16;
        let usa_count = (RECORD / SECTOR + 1) as u16;
        record[4..6].copy_from_slice(&usa_offset.to_le_bytes());
        record[6..8].copy_from_slice(&usa_count.to_le_bytes());
        record[0x10..0x12].copy_from_slice(&1u16.to_le_bytes());
        record[0x12..0x14].copy_from_slice(&1u16.to_le_bytes());
        record[0x14..0x16].copy_from_slice(&(usa_offset + usa_count * 2).to_le_bytes());
        record[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
        record[0x20..0x28].copy_from_slice(&base_record.to_le_bytes());
        record[0x28..0x2A].copy_from_slice(&1u16.to_le_bytes());
        let mut offset = (usa_offset + usa_count * 2) as usize;
        for attr in attrs {
            record[offset..offset + attr.len()].copy_from_slice(attr);
            offset += attr.len();
        }
        record[offset..offset + 4].copy_from_slice(&ATTRIBUTE_END.to_le_bytes());
        offset += 4;
        record[0x18..0x1C].copy_from_slice(&(offset as u32).to_le_bytes());
        record[0x1C..0x20].copy_from_slice(&(RECORD as u32).to_le_bytes());
        record[usa_offset as usize..usa_offset as usize + 2]
            .copy_from_slice(&[0xAA, 0xBB]);
        for sector in 1..usa_count as usize {
            let tail = sector * SECTOR - 2;
            let original = [record[tail], record[tail + 1]];
            record[usa_offset as usize + sector * 2..usa_offset as usize + sector * 2 + 2]
                .copy_from_slice(&original);
            record[tail..tail + 2].copy_from_slice(&[0xAA, 0xBB]);
        }
        record
    }

    struct MemoryVolume {
        data: Vec<u8>,
        journal: Option<UsnJournal>,
        usn: Vec<u8>,
    }

    impl NtfsVolume for MemoryVolume {
        fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> Result<()> {
            let start = offset as usize;
            let end = start + buffer.len();
            if end > self.data.len() {
                return Err("memory read out of range".into());
            }
            buffer.copy_from_slice(&self.data[start..end]);
            Ok(())
        }

        fn query_usn_journal(&mut self) -> Result<UsnJournal> {
            self.journal
                .clone()
                .ok_or_else(|| "no journal".into())
        }

        fn read_usn_journal(&mut self, start_usn: i64) -> Result<UsnChunk> {
            let records = parse_usn_records(&self.usn)?;
            let filtered: Vec<UsnRecord> = records
                .into_iter()
                .filter(|record| record.usn >= start_usn)
                .collect();
            let next_usn = self
                .journal
                .as_ref()
                .map(|journal| journal.next_usn)
                .unwrap_or(start_usn);
            Ok(UsnChunk {
                next_usn,
                records: filtered,
            })
        }
    }

    fn fixture_volume(records: &[Vec<u8>]) -> MemoryVolume {
        let cluster = 512usize;
        let mft_lcn = 2u64;
        let mft_offset = mft_lcn as usize * cluster;
        let mut data = vec![0u8; mft_offset + 16 * RECORD];
        data[..512].copy_from_slice(&boot_sector(mft_lcn, 42, -10));
        for (index, record) in records.iter().enumerate() {
            let offset = mft_offset + index * RECORD;
            data[offset..offset + RECORD].copy_from_slice(record);
        }
        MemoryVolume {
            data,
            journal: None,
            usn: Vec::new(),
        }
    }

    fn sample_records() -> Vec<Vec<u8>> {
        // record 0: $MFT itself with a contiguous data run covering records 0..8
        let mft_runs = encode_run(2, 32);
        let record0 = raw_record(
            0,
            FILE_RECORD_IN_USE,
            0,
            &[
                standard_info(100, 90, 0),
                file_name_attr(5, "$MFT", 1, 16384, 16384),
                nonresident_attr(ATTR_DATA, 16384, 16384, &mft_runs),
            ],
        );
        let root = raw_record(
            5,
            FILE_RECORD_IN_USE | FILE_RECORD_DIRECTORY,
            0,
            &[
                standard_info(100, 90, FILE_ATTRIBUTE_DIRECTORY),
                file_name_attr(5, ".", 1, 0, 0),
            ],
        );
        let docs_dir = raw_record(
            6,
            FILE_RECORD_IN_USE | FILE_RECORD_DIRECTORY,
            0,
            &[
                standard_info(100, 90, FILE_ATTRIBUTE_DIRECTORY),
                file_name_attr(5, "docs", 1, 0, 0),
                security_attr("S-1-5-21-1-2"),
            ],
        );
        let report = raw_record(
            7,
            FILE_RECORD_IN_USE,
            0,
            &[
                standard_info(200, 150, 0),
                file_name_attr(6, "report.txt", 1, 1000, 1024),
                security_attr("S-1-5-21-1-2"),
                data_attr(1000, 1024),
            ],
        );
        let dos_alias = raw_record(
            8,
            FILE_RECORD_IN_USE,
            0,
            &[
                standard_info(200, 150, 0),
                file_name_attr(5, "LONGFI~1.TXT", 2, 1000, 1024),
                file_name_attr(5, "longfile.txt", 1, 1000, 1024),
                data_attr(1000, 1024),
            ],
        );
        let deleted = raw_record(
            9,
            FILE_RECORD_IN_USE & !FILE_RECORD_IN_USE,
            0,
            &[
                standard_info(200, 150, 0),
                file_name_attr(5, "gone.bin", 1, 50, 50),
                data_attr(50, 50),
            ],
        );
        let mut records = vec![vec![0u8; RECORD]; 10];
        records[0] = record0;
        records[5] = root;
        records[6] = docs_dir;
        records[7] = report;
        records[8] = dos_alias;
        records[9] = deleted;
        records
    }

    #[test]
    fn boot_sector_parses_record_and_cluster_size() {
        let boot = boot_sector(4, 77, -10);
        let parsed = parse_boot_sector(&boot).unwrap();
        assert_eq!(parsed.cluster_size, 512);
        assert_eq!(parsed.record_size, 1024);
        assert_eq!(parsed.mft_lcn, 4);
        assert_eq!(parsed.volume_serial, 77);
        assert!(parse_boot_sector(&[0u8; 512]).is_err());
    }

    #[test]
    fn data_runs_decode_deltas_and_sparse_runs() {
        // length 2 at LCN 10, then length 3 at LCN 8 (delta -2), then sparse 1
        let runs = [0x11, 2, 10, 0x11, 3, (-2i8) as u8, 0x01, 1, 0x00];
        let parsed = decode_data_runs(&runs).unwrap();
        assert_eq!(
            parsed,
            vec![
                DataRun { vcn: 0, lcn: Some(10), clusters: 2 },
                DataRun { vcn: 2, lcn: Some(8), clusters: 3 },
                DataRun { vcn: 5, lcn: None, clusters: 1 },
            ]
        );
    }

    #[test]
    fn fixups_restore_sector_tails_and_reject_mismatches() {
        let mut record = raw_record(1, FILE_RECORD_IN_USE, 0, &[]);
        assert_eq!(apply_fixups(&mut record, SECTOR).unwrap(), ());
        let mut corrupt = raw_record(1, FILE_RECORD_IN_USE, 0, &[]);
        corrupt[RECORD - 1] ^= 0xFF;
        assert!(apply_fixups(&mut corrupt, SECTOR).is_err());
    }

    #[test]
    fn mft_scan_reconstructs_paths_and_skips_deleted_records() {
        let records = sample_records();
        let mut volume = fixture_volume(&records);
        let reader = MftReader::open(&mut volume).unwrap();
        assert_eq!(reader.record_count, 16);
        let (raw, errors) = read_mft_entries(&reader, &mut volume);
        assert_eq!(errors, 0);
        let (entries, _, _) =
            rebase_and_filter(raw, "", &GlobSet::new::<&str>(&[])).unwrap();

        let paths: Vec<&str> = entries.iter().map(|entry| entry.path.as_str()).collect();
        assert!(paths.contains(&"."), "{paths:?}");
        assert!(paths.contains(&"docs"), "{paths:?}");
        assert!(paths.contains(&"docs/report.txt"), "{paths:?}");
        assert!(paths.contains(&"longfile.txt"), "{paths:?}");
        assert!(!paths.contains(&"$MFT"), "{paths:?}");
        assert!(!paths.contains(&"LONGFI~1.TXT"), "{paths:?}");
        assert!(!paths.contains(&"gone.bin"), "{paths:?}");

        let report = entries.iter().find(|entry| entry.path == "docs/report.txt").unwrap();
        assert_eq!(report.kind, KIND_FILE);
        assert_eq!(report.size, 1000);
        assert_eq!(report.allocated, 1024);
        assert_eq!(report.mtime, Some(200));
        assert_eq!(report.atime, Some(150));
        assert_eq!(report.sid.as_deref(), Some("S-1-5-21-1-2"));
        assert_eq!(report.file_id, "7:1");
    }

    #[test]
    fn mft_scan_rebases_root_and_applies_excludes() {
        let mut volume = fixture_volume(&sample_records());
        let reader = MftReader::open(&mut volume).unwrap();
        let (raw, _) = read_mft_entries(&reader, &mut volume);
        let glob = GlobSet::new(&["*.txt"]);
        let (entries, _, _) = rebase_and_filter(raw, "docs", &glob).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, ".");
        assert_eq!(entries[0].kind, KIND_DIR);
    }

    #[test]
    fn extension_records_merge_into_their_base_record() {
        let mut records = sample_records();
        // record 10 is an extension for record 7 carrying the data attribute.
        records[7] = raw_record(
            7,
            FILE_RECORD_IN_USE,
            0,
            &[file_name_attr(6, "report.txt", 1, 1000, 1024)],
        );
        let extension = raw_record(
            10,
            FILE_RECORD_IN_USE,
            7,
            &[
                standard_info(300, 250, 0),
                security_attr("S-1-5-21-9"),
                data_attr(2000, 2048),
            ],
        );
        records.push(extension);
        let mut volume = fixture_volume(&records);
        let reader = MftReader::open(&mut volume).unwrap();
        let (raw, _) = read_mft_entries(&reader, &mut volume);
        let report = raw.iter().find(|entry| entry.path == "docs/report.txt").unwrap();
        assert_eq!(report.size, 2000);
        assert_eq!(report.mtime, Some(300));
        assert_eq!(report.sid.as_deref(), Some("S-1-5-21-9"));
        assert!(!raw.iter().any(|entry| entry.file_id == "a"));
    }

    fn usn_v2(_record_len: usize, file_id: u64, parent: u64, usn: i64, reason: u32, name: &str) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let len = 60 + units.len() * 2;
        let aligned = (len + 7) & !7;
        let mut record = vec![0u8; aligned];
        record[0..4].copy_from_slice(&(aligned as u32).to_le_bytes());
        record[4..6].copy_from_slice(&2u16.to_le_bytes());
        record[8..16].copy_from_slice(&file_id.to_le_bytes());
        record[16..24].copy_from_slice(&parent.to_le_bytes());
        record[24..32].copy_from_slice(&(usn as u64).to_le_bytes());
        record[40..44].copy_from_slice(&reason.to_le_bytes());
        record[52..56].copy_from_slice(&0u32.to_le_bytes());
        record[56..58].copy_from_slice(&(units.len() as u16).to_le_bytes());
        record[58..60].copy_from_slice(&60u16.to_le_bytes());
        for (index, unit) in units.iter().enumerate() {
            let start = 60 + index * 2;
            record[start..start + 2].copy_from_slice(&unit.to_le_bytes());
        }
        record
    }

    #[test]
    fn usn_records_parse_and_decode_names() {
        let first = usn_v2(0, 7, 5, 100, USN_REASON_FILE_CREATE, "a.txt");
        let second = usn_v2(0, 8, 5, 120, USN_REASON_FILE_DELETE, "b.txt");
        let mut buffer = first;
        buffer.extend_from_slice(&second);
        let records = parse_usn_records(&buffer).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].file_id, "7:0");
        assert_eq!(records[0].parent_file_id, "5:0");
        assert_eq!(records[0].usn, 100);
        assert_eq!(records[0].name, "a.txt");
        assert_eq!(records[1].reason, USN_REASON_FILE_DELETE);
        assert!(parse_usn_records(&[0, 0, 0, 0]).unwrap().is_empty());
    }

    #[test]
    fn usn_v3_records_parse_file_ids_and_names() {
        let name_units: Vec<u16> = "v3.txt".encode_utf16().collect();
        let len = ((76 + name_units.len() * 2 + 7) & !7) as u32;
        let mut record = vec![0u8; len as usize];
        record[0..4].copy_from_slice(&len.to_le_bytes());
        record[4..6].copy_from_slice(&3u16.to_le_bytes());
        record[8..16].copy_from_slice(&0x7u64.to_le_bytes());
        record[24..32].copy_from_slice(&0x5u64.to_le_bytes());
        record[40..48].copy_from_slice(&123u64.to_le_bytes());
        record[56..60].copy_from_slice(&USN_REASON_FILE_CREATE.to_le_bytes());
        record[72..74].copy_from_slice(&(name_units.len() as u16).to_le_bytes());
        record[74..76].copy_from_slice(&76u16.to_le_bytes());
        for (index, unit) in name_units.iter().enumerate() {
            let start = 76 + index * 2;
            record[start..start + 2].copy_from_slice(&unit.to_le_bytes());
        }
        let parsed = parse_usn_records(&record).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].file_id, "7:0");
        assert_eq!(parsed[0].parent_file_id, "5:0");
        assert_eq!(parsed[0].usn, 123);
        assert_eq!(parsed[0].name, "v3.txt");
    }

    #[test]
    fn ntfs_state_round_trips_json() {
        let state = NtfsState { volume_serial: 42, journal_id: 99, next_usn: 1234 };
        assert_eq!(NtfsState::decode(&state.encode()), Some(state));
        assert_eq!(NtfsState::decode("not json"), None);
    }

    fn sample_incremental_records() -> Vec<Vec<u8>> {
        let mut records = sample_records();
        // Record 7 is renamed and grows from 1000 to 5000 bytes.
        records[7] = raw_record(
            7,
            FILE_RECORD_IN_USE,
            0,
            &[
                standard_info(400, 350, 0),
                file_name_attr(6, "new.txt", 1, 5000, 5120),
                security_attr("S-1-5-21-7"),
                data_attr(5000, 5120),
            ],
        );
        // Record 8 is deleted.
        records[8] = raw_record(
            8,
            0,
            0,
            &[file_name_attr(5, "gone.txt", 1, 100, 100)],
        );
        // Record 9 is a new file in the root directory. It intentionally has no
        // $STANDARD_INFORMATION attribute so the FILE_NAME timestamp fallback is used.
        records[9] = raw_record(
            9,
            FILE_RECORD_IN_USE,
            0,
            &[
                file_name_attr(5, "fresh.bin", 1, 1234, 1536),
                security_attr("S-1-5-21-9"),
                data_attr(1234, 1536),
            ],
        );
        records
    }

    fn seed_db_for_incremental(path: &Path, state: &NtfsState, scan_options: &str) -> i64 {
        let conn = Connection::open(path).unwrap();
        store::configure_write(&conn).unwrap();
        store::ensure_schema(&conn).unwrap();
        let tx = conn.unchecked_transaction().unwrap();
        let id = store::insert_snapshot(
            &tx,
            &NewSnapshot {
                root: "/data",
                scanned_at: 10,
                host: Some("test"),
                tool_version: "test",
                scan_options: Some(scan_options),
                ntfs_state: Some(&state.encode()),
            },
        )
        .unwrap();
        tx.execute_batch(
            "INSERT INTO entry
                 (snapshot_id, path, kind, size, allocated, mtime, atime, uid, gid, sid, file_id)
             VALUES
                 (1, '.', 1, 0, 0, 1, 1, NULL, NULL, NULL, '5:1'),
                 (1, 'docs', 1, 0, 0, 1, 1, NULL, NULL, NULL, '6:1'),
                 (1, 'docs/old.txt', 0, 1000, 1024, 1, 1, NULL, NULL, 'S-1-5-21-7', '7:1'),
                 (1, 'gone.txt', 0, 100, 100, 1, 1, NULL, NULL, NULL, '8:1')",
        )
        .unwrap();
        tx.execute("UPDATE entry SET snapshot_id = ?1", [id]).unwrap();
        store::write_directory_rollups(&tx, id).unwrap();
        store::finish_snapshot(&tx, id, 1, 4, 1100, 1124, 0).unwrap();
        tx.commit().unwrap();
        id
    }

    #[test]
    fn incremental_usn_applies_create_rename_and_delete() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let db = std::env::temp_dir().join(format!(
            "diskdelta-ntfs-incremental-{}-{nanos}.db",
            std::process::id()
        ));
        let state = NtfsState { volume_serial: 42, journal_id: 7, next_usn: 100 };
        let mut options = ScanOptions::new(PathBuf::from("/data"), db.clone());
        options.ntfs = true;
        options.ntfs_incremental = true;
        let scan_options = store::encode_scan_options_ext(
            options.threads,
            options.batch_size,
            &options.excludes,
            options.cross_mounts,
            options.ntfs,
            options.ntfs_incremental,
        );
        let old_id = seed_db_for_incremental(&db, &state, &scan_options);

        let mut volume = fixture_volume(&sample_incremental_records());
        volume.journal = Some(UsnJournal { id: 7, first_usn: 50, next_usn: 200 });
        let mut usn = usn_v2(0, file_ref(7, 1), file_ref(6, 1), 110, USN_REASON_RENAME_OLD_NAME, "old.txt");
        usn.extend_from_slice(&usn_v2(0, file_ref(7, 1), file_ref(6, 1), 111, USN_REASON_RENAME_NEW_NAME, "new.txt"));
        usn.extend_from_slice(&usn_v2(0, file_ref(8, 1), file_ref(5, 1), 120, USN_REASON_FILE_DELETE, "gone.txt"));
        usn.extend_from_slice(&usn_v2(0, file_ref(9, 1), file_ref(5, 1), 130, USN_REASON_FILE_CREATE, "fresh.bin"));
        volume.usn = usn;

        let stats = try_incremental(&options, &mut volume, "/data", Instant::now())
            .unwrap()
            .expect("incremental path should be usable");
        assert_ne!(stats.snapshot_id, old_id);

        let conn = Connection::open(&db).unwrap();
        let rows: Vec<(String, i64, Option<String>)> = conn
            .prepare("SELECT path, size, file_id FROM entry WHERE snapshot_id = ?1 ORDER BY path")
            .unwrap()
            .query_map([stats.snapshot_id], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .unwrap()
            .map(|row| row.unwrap())
            .collect();
        let paths: Vec<&str> = rows.iter().map(|(path, _, _)| path.as_str()).collect();
        assert!(paths.contains(&"docs/new.txt"), "{paths:?}");
        assert!(paths.contains(&"fresh.bin"), "{paths:?}");
        assert!(!paths.contains(&"docs/old.txt"), "{paths:?}");
        assert!(!paths.contains(&"gone.txt"), "{paths:?}");
        let new_file = rows.iter().find(|(path, _, _)| path == "docs/new.txt").unwrap();
        assert_eq!(new_file.1, 5000);
        let fresh_mtime: Option<i64> = conn
            .query_row(
                "SELECT mtime FROM entry WHERE snapshot_id = ?1 AND path = 'fresh.bin'",
                [stats.snapshot_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(fresh_mtime, Some(-11_644_473_600));
        let meta = store::read_snapshot(&conn, Some(stats.snapshot_id)).unwrap();
        assert_eq!(meta.total_bytes, 5000 + 1234);
        let new_state = NtfsState::decode(meta.ntfs_state.as_deref().unwrap()).unwrap();
        assert_eq!(new_state.next_usn, 200);
        drop(conn);

        // A changed journal id forces the caller back to a full MFT scan.
        volume.journal = Some(UsnJournal { id: 99, first_usn: 0, next_usn: 300 });
        assert!(try_incremental(&options, &mut volume, "/data", Instant::now())
            .unwrap()
            .is_none());

        // A wrapped journal (saved checkpoint before FirstUsn) also falls back.
        volume.journal = Some(UsnJournal { id: 7, first_usn: 250, next_usn: 300 });
        assert!(try_incremental(&options, &mut volume, "/data", Instant::now())
            .unwrap()
            .is_none());

        // Changing excludes must not silently keep previously included rows.
        volume.journal = Some(UsnJournal { id: 7, first_usn: 150, next_usn: 300 });
        let mut changed = options.clone();
        changed.excludes.push("*.tmp".to_string());
        assert!(try_incremental(&changed, &mut volume, "/data", Instant::now())
            .unwrap()
            .is_none());

        let _ = fs::remove_file(&db);
    }

    #[test]
    fn parse_sid_formats_standard_sid() {
        let bytes = [1u8, 2, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0];
        assert_eq!(parse_sid_string(&bytes).as_deref(), Some("S-1-5-21-1"));
    }

    #[test]
    fn boot_sector_rejects_out_of_range_record_size_bytes() {
        for byte in [-128i8, -127, -64, -63, -1] {
            let boot = boot_sector(4, 77, byte);
            assert!(parse_boot_sector(&boot).is_err(), "byte {byte}");
        }
        assert_eq!(parse_boot_sector(&boot_sector(4, 77, -9)).unwrap().record_size, 512);
        assert_eq!(parse_boot_sector(&boot_sector(4, 77, -10)).unwrap().record_size, 1024);
        assert_eq!(parse_boot_sector(&boot_sector(4, 77, -12)).unwrap().record_size, 4096);
        assert_eq!(parse_boot_sector(&boot_sector(4, 77, 1)).unwrap().record_size, 512);
    }

    #[test]
    fn mft_open_rejects_overflowing_and_absurd_sizes() {
        for size in [u64::MAX, 1u64 << 63, (1u64 << 48) + 1] {
            let record0 = raw_record(
                0,
                FILE_RECORD_IN_USE,
                0,
                &[nonresident_attr(ATTR_DATA, 16384, size, &encode_run(2, 32))],
            );
            let mut records = vec![vec![0u8; RECORD]; 16];
            records[0] = record0;
            let mut volume = fixture_volume(&records);
            assert!(MftReader::open(&mut volume).is_err(), "size {size}");
        }
        let record0 = raw_record(
            0,
            FILE_RECORD_IN_USE,
            0,
            &[nonresident_attr(ATTR_DATA, 16384, 1 << 20, &encode_run(2, 32))],
        );
        let mut records = vec![vec![0u8; RECORD]; 16];
        records[0] = record0;
        let mut volume = fixture_volume(&records);
        assert!(MftReader::open(&mut volume).is_err());
    }

    #[test]
    fn malformed_runlists_error_without_overflow() {
        let mut runs = vec![0x08];
        runs.extend_from_slice(&u64::MAX.to_le_bytes());
        runs.extend_from_slice(&[0x01, 1]);
        assert!(decode_data_runs(&runs).is_err());

        let mut lcn_overflow = vec![0x81, 1];
        lcn_overflow.extend_from_slice(&i64::MAX.to_le_bytes());
        lcn_overflow.extend_from_slice(&[0x81, 1]);
        lcn_overflow.extend_from_slice(&1i64.to_le_bytes());
        assert!(decode_data_runs(&lcn_overflow).is_err());

        assert!(decode_data_runs(&[0x21, 1, 2]).is_err());

        let mut volume = MemoryVolume {
            data: vec![0u8; 1024],
            journal: None,
            usn: Vec::new(),
        };
        let mut buffer = [0u8; 4];
        let overflow_lcn = [DataRun { vcn: 0, lcn: Some(u64::MAX), clusters: 1 }];
        assert!(read_runs_into(&mut volume, 512, &overflow_lcn, 0, &mut buffer).is_err());
        let sparse = [DataRun { vcn: 0, lcn: None, clusters: 1 }];
        assert!(read_runs_into(&mut volume, 512, &sparse, 0, &mut buffer).is_err());
        let short = [DataRun { vcn: 0, lcn: Some(1), clusters: 1 }];
        assert!(read_runs_into(&mut volume, 512, &short, 1024, &mut buffer).is_err());
    }

    #[test]
    fn nonresident_security_descriptor_resolves_owner_sid() {
        let mut records = sample_records();
        let content = security_content("S-1-5-21-44");
        records[7] = raw_record(
            7,
            FILE_RECORD_IN_USE,
            0,
            &[
                standard_info(200, 150, 0),
                file_name_attr(6, "report.txt", 1, 1000, 1024),
                nonresident_attr(
                    ATTR_SECURITY_DESCRIPTOR,
                    512,
                    content.len() as u64,
                    &encode_run(40, 1),
                ),
                data_attr(1000, 1024),
            ],
        );
        let mut volume = fixture_volume(&records);
        volume.data.resize(41 * 512, 0);
        volume.data[40 * 512..40 * 512 + content.len()].copy_from_slice(&content);
        let reader = MftReader::open(&mut volume).unwrap();
        let record = reader.read_record(&mut volume, 7).unwrap().unwrap();
        assert_eq!(record.owner_sid.as_deref(), Some("S-1-5-21-44"));
    }

    #[test]
    fn mft_attribute_list_merges_split_mft_data_runs() {
        let mut records = vec![vec![0u8; RECORD]; 32];
        let mut list_entry = vec![0u8; 26];
        list_entry[0..4].copy_from_slice(&ATTR_DATA.to_le_bytes());
        list_entry[4..6].copy_from_slice(&26u16.to_le_bytes());
        list_entry[8..16].copy_from_slice(&32u64.to_le_bytes());
        list_entry[16..24].copy_from_slice(&file_ref(10, 1).to_le_bytes());
        records[0] = raw_record(
            0,
            FILE_RECORD_IN_USE,
            0,
            &[
                standard_info(100, 90, 0),
                file_name_attr(5, "$MFT", 1, 32768, 32768),
                resident_attr(ATTR_ATTRIBUTE_LIST, &list_entry),
                nonresident_attr(ATTR_DATA, 16384, 32768, &encode_run(2, 32)),
            ],
        );
        records[5] = raw_record(
            5,
            FILE_RECORD_IN_USE | FILE_RECORD_DIRECTORY,
            0,
            &[
                standard_info(100, 90, FILE_ATTRIBUTE_DIRECTORY),
                file_name_attr(5, ".", 1, 0, 0),
            ],
        );
        records[10] = raw_record(
            10,
            FILE_RECORD_IN_USE,
            file_ref(0, 1),
            &[nonresident_attr_with_vcn(
                ATTR_DATA,
                32,
                16384,
                32768,
                &encode_run(100, 32),
            )],
        );
        records[20] = raw_record(
            20,
            FILE_RECORD_IN_USE,
            0,
            &[
                standard_info(200, 150, 0),
                file_name_attr(5, "deep.txt", 1, 77, 512),
                data_attr(77, 512),
            ],
        );

        let cluster = 512usize;
        let mft_lcn = 2usize;
        let mut data = vec![0u8; 140 * cluster];
        data[..512].copy_from_slice(&boot_sector(mft_lcn as u64, 42, -10));
        for index in 0..16 {
            let offset = mft_lcn * cluster + index * RECORD;
            data[offset..offset + RECORD].copy_from_slice(&records[index]);
        }
        let record20_vcn = (20 * RECORD / cluster) as u64;
        let record20_offset = (100 + (record20_vcn - 32)) as usize * cluster;
        data[record20_offset..record20_offset + RECORD].copy_from_slice(&records[20]);

        let mut volume = MemoryVolume {
            data,
            journal: None,
            usn: Vec::new(),
        };
        let reader = MftReader::open(&mut volume).unwrap();
        assert_eq!(reader.record_count, 32);
        assert_eq!(reader.runs.len(), 2);
        let (raw, errors) = read_mft_entries(&reader, &mut volume);
        assert_eq!(errors, 0);
        let (entries, _, _) =
            rebase_and_filter(raw, "", &GlobSet::new::<&str>(&[])).unwrap();
        let deep = entries.iter().find(|entry| entry.path == "deep.txt").unwrap();
        assert_eq!(deep.file_id, "14:1");
        assert_eq!(deep.size, 77);
    }

    #[test]
    fn file_ids_encode_sequence_and_parse_legacy_ids() {
        assert_eq!(file_id_for_record(7, 1), "7:1");
        assert_eq!(usn_file_id(file_ref(0xabc, 5)), "abc:5");
        assert_eq!(parse_file_id("7:1"), Some((7, Some(1))));
        assert_eq!(parse_file_id("7"), Some((7, None)));
        assert_eq!(parse_file_id("not-a-file-id"), None);
    }

    fn incremental_options(db: &Path) -> (ScanOptions, String) {
        let mut options = ScanOptions::new(PathBuf::from("/data"), db.to_path_buf());
        options.ntfs = true;
        options.ntfs_incremental = true;
        let scan_options = store::encode_scan_options_ext(
            options.threads,
            options.batch_size,
            &options.excludes,
            options.cross_mounts,
            options.ntfs,
            options.ntfs_incremental,
        );
        (options, scan_options)
    }

    fn temp_ntfs_db(label: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "diskdelta-ntfs-{label}-{}-{nanos}.db",
            std::process::id()
        ))
    }

    #[test]
    fn incremental_refresh_error_does_not_commit_partial_snapshot() {
        let db = temp_ntfs_db("incremental-error");
        let state = NtfsState { volume_serial: 42, journal_id: 7, next_usn: 100 };
        let (options, scan_options) = incremental_options(&db);
        let old_id = seed_db_for_incremental(&db, &state, &scan_options);

        let mut records = sample_incremental_records();
        records[7][0..4].copy_from_slice(b"BAAD");
        let mut volume = fixture_volume(&records);
        volume.journal = Some(UsnJournal { id: 7, first_usn: 50, next_usn: 200 });
        volume.usn = usn_v2(
            0,
            file_ref(7, 1),
            file_ref(6, 1),
            110,
            USN_REASON_DATA_EXTEND,
            "old.txt",
        );

        let result = try_incremental(&options, &mut volume, "/data", Instant::now()).unwrap();
        assert!(result.is_none(), "refresh errors should fall back to a full scan");
        let conn = Connection::open(&db).unwrap();
        let latest = store::read_snapshot(&conn, None).unwrap();
        assert_eq!(latest.id, old_id);
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM snapshot", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 1);
        drop(conn);
        let _ = fs::remove_file(&db);
    }

    #[test]
    fn incremental_rejects_usn_reference_for_reused_record_sequence() {
        let db = temp_ntfs_db("incremental-sequence");
        let state = NtfsState { volume_serial: 42, journal_id: 7, next_usn: 100 };
        let (options, scan_options) = incremental_options(&db);
        seed_db_for_incremental(&db, &state, &scan_options);

        let mut records = sample_incremental_records();
        records[7][0x10..0x12].copy_from_slice(&2u16.to_le_bytes());
        let mut volume = fixture_volume(&records);
        volume.journal = Some(UsnJournal { id: 7, first_usn: 50, next_usn: 200 });
        volume.usn = usn_v2(
            0,
            file_ref(7, 1),
            file_ref(6, 1),
            110,
            USN_REASON_RENAME_NEW_NAME,
            "new.txt",
        );

        let stats = try_incremental(&options, &mut volume, "/data", Instant::now())
            .unwrap()
            .expect("sequence mismatch should delete the stale generation");
        let conn = Connection::open(&db).unwrap();
        let paths: Vec<String> = conn
            .prepare("SELECT path FROM entry WHERE snapshot_id = ?1 ORDER BY path")
            .unwrap()
            .query_map([stats.snapshot_id], |row| row.get(0))
            .unwrap()
            .map(|row| row.unwrap())
            .collect();
        assert!(!paths.contains(&"docs/old.txt".to_string()), "{paths:?}");
        assert!(!paths.contains(&"docs/new.txt".to_string()), "{paths:?}");
        drop(conn);
        let _ = fs::remove_file(&db);
    }

    #[test]
    fn incremental_directory_refresh_does_not_wipe_unresolved_subtree() {
        let db = temp_ntfs_db("incremental-dir");
        let state = NtfsState { volume_serial: 42, journal_id: 7, next_usn: 100 };
        let (options, scan_options) = incremental_options(&db);
        let old_id = seed_db_for_incremental(&db, &state, &scan_options);

        let mut records = sample_incremental_records();
        records[6] = raw_record(
            6,
            FILE_RECORD_IN_USE | FILE_RECORD_DIRECTORY,
            0,
            &[
                standard_info(100, 90, FILE_ATTRIBUTE_DIRECTORY),
                file_name_attr(99, "moved", 1, 0, 0),
            ],
        );
        let mut volume = fixture_volume(&records);
        volume.journal = Some(UsnJournal { id: 7, first_usn: 50, next_usn: 200 });
        volume.usn = usn_v2(
            0,
            file_ref(6, 1),
            file_ref(5, 1),
            110,
            USN_REASON_RENAME_NEW_NAME,
            "moved",
        );

        let stats = try_incremental(&options, &mut volume, "/data", Instant::now())
            .unwrap()
            .expect("incremental scan should still commit unrelated state safely");
        assert_ne!(stats.snapshot_id, old_id);
        let conn = Connection::open(&db).unwrap();
        let paths: Vec<String> = conn
            .prepare("SELECT path FROM entry WHERE snapshot_id = ?1 ORDER BY path")
            .unwrap()
            .query_map([stats.snapshot_id], |row| row.get(0))
            .unwrap()
            .map(|row| row.unwrap())
            .collect();
        assert!(paths.contains(&"docs".to_string()), "{paths:?}");
        assert!(paths.contains(&"docs/old.txt".to_string()), "{paths:?}");
        assert!(!paths.contains(&"moved".to_string()), "{paths:?}");
        drop(conn);
        let _ = fs::remove_file(&db);
    }
}
