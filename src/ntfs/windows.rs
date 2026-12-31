//! Windows raw-volume access for the NTFS fast path.
//!
//! Raw volume I/O requires sector alignment and administrator rights. Reads go
//! through a 4 KiB aligned bounce block (cached for sequential MFT records),
//! and the two USN journal ioctls wrap the documented Win32 structures.

use std::ffi::c_void;
use std::ptr;

use super::{parse_usn_records, NtfsVolume, UsnChunk, UsnJournal};
use crate::Result;

const GENERIC_READ: u32 = 0x8000_0000;
const FILE_SHARE_READ_WRITE_DELETE: u32 = 0x0000_0007;
const OPEN_EXISTING: u32 = 3;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
const FSCTL_QUERY_USN_JOURNAL: u32 = 0x0009_00F4;
const FSCTL_READ_USN_JOURNAL: u32 = 0x0009_00BB;
const BLOCK_SIZE: usize = 4096;

#[link(name = "kernel32")]
extern "system" {
    fn CreateFileW(
        file_name: *const u16,
        desired_access: u32,
        share_mode: u32,
        security_attributes: *mut c_void,
        creation_disposition: u32,
        flags_and_attributes: u32,
        template_file: *mut c_void,
    ) -> *mut c_void;
    fn DeviceIoControl(
        device: *mut c_void,
        io_control_code: u32,
        in_buffer: *const c_void,
        in_buffer_size: u32,
        out_buffer: *mut c_void,
        out_buffer_size: u32,
        bytes_returned: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn ReadFile(
        file: *mut c_void,
        buffer: *mut c_void,
        bytes_to_read: u32,
        bytes_read: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn SetFilePointerEx(
        file: *mut c_void,
        distance: i64,
        new_pointer: *mut i64,
        move_method: u32,
    ) -> i32;
    fn GetFileSizeEx(file: *mut c_void, file_size: *mut i64) -> i32;
    fn CloseHandle(object: *mut c_void) -> i32;
    fn GetLastError() -> u32;
}

#[repr(align(4096))]
struct AlignedBlock([u8; BLOCK_SIZE]);

struct WindowsVolume {
    handle: *mut c_void,
    size: u64,
    cache: Option<(u64, Box<AlignedBlock>)>,
}

impl Drop for WindowsVolume {
    fn drop(&mut self) {
        if !self.handle.is_null() && self.handle as isize != -1 {
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

fn last_error(context: &str) -> crate::Error {
    let code = unsafe { GetLastError() };
    if code == 5 {
        format!("{context}: access denied (run DiskDelta as administrator)").into()
    } else {
        format!("{context}: Windows error {code}").into()
    }
}

pub(super) fn open_volume(device: &str) -> Result<Box<dyn NtfsVolume>> {
    let wide: Vec<u16> = device.encode_utf16().chain(std::iter::once(0)).collect();
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ_WRITE_DELETE,
            ptr::null_mut(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if handle.is_null() || handle as isize == -1 {
        return Err(last_error(&format!("could not open raw volume {device}")));
    }
    let mut size = 0i64;
    let ok = unsafe { GetFileSizeEx(handle, &mut size) };
    if ok == 0 || size <= 0 {
        let err: crate::Error = if ok == 0 {
            last_error("GetFileSizeEx on raw volume")
        } else {
            "raw volume has an invalid size".into()
        };
        unsafe {
            CloseHandle(handle);
        }
        return Err(err);
    }
    Ok(Box::new(WindowsVolume {
        handle,
        size: size as u64,
        cache: None,
    }))
}

impl WindowsVolume {
    fn read_block(&mut self, block_offset: u64) -> Result<()> {
        if let Some((cached_offset, _)) = &self.cache {
            if *cached_offset == block_offset {
                return Ok(());
            }
        }
        let remaining = self
            .size
            .checked_sub(block_offset)
            .filter(|remaining| *remaining > 0)
            .ok_or("read past the end of the raw volume")?;
        let read_len = remaining.min(BLOCK_SIZE as u64) as usize;
        let distance = i64::try_from(block_offset)
            .map_err(|_| "raw volume offset exceeds i64::MAX")?;
        let mut block = Box::new(AlignedBlock([0u8; BLOCK_SIZE]));
        let moved = unsafe {
            SetFilePointerEx(self.handle, distance, ptr::null_mut(), 0)
        };
        if moved == 0 {
            return Err(last_error("SetFilePointerEx on raw volume"));
        }
        let mut read = 0u32;
        let ok = unsafe {
            ReadFile(
                self.handle,
                block.0.as_mut_ptr() as *mut c_void,
                read_len as u32,
                &mut read,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(last_error("ReadFile on raw volume"));
        }
        if read as usize != read_len {
            return Err("short read from raw volume".into());
        }
        self.cache = Some((block_offset, block));
        Ok(())
    }
}

impl NtfsVolume for WindowsVolume {
    fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> Result<()> {
        let end = offset
            .checked_add(buffer.len() as u64)
            .ok_or("raw volume read overflow")?;
        if end > self.size {
            return Err("read past the end of the raw volume".into());
        }
        let mut filled = 0usize;
        let mut cursor = offset;
        while filled < buffer.len() {
            let block_offset = cursor / BLOCK_SIZE as u64 * BLOCK_SIZE as u64;
            let within = (cursor % BLOCK_SIZE as u64) as usize;
            self.read_block(block_offset)?;
            let (_, block) = self.cache.as_ref().expect("block cache filled");
            let take = (buffer.len() - filled).min(BLOCK_SIZE - within);
            buffer[filled..filled + take]
                .copy_from_slice(&block.0[within..within + take]);
            filled += take;
            cursor += take as u64;
        }
        Ok(())
    }

    fn query_usn_journal(&mut self) -> Result<UsnJournal> {
        let mut output = [0u8; 128];
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                self.handle,
                FSCTL_QUERY_USN_JOURNAL,
                ptr::null(),
                0,
                output.as_mut_ptr() as *mut c_void,
                output.len() as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(last_error(
                "could not query the USN journal (create it with `fsutil usn createjournal`)",
            ));
        }
        let returned = returned as usize;
        if returned < 24 || returned > output.len() {
            return Err("invalid FSCTL_QUERY_USN_JOURNAL response length".into());
        }
        Ok(UsnJournal {
            id: u64::from_le_bytes(output[0..8].try_into().unwrap()),
            first_usn: i64::from_le_bytes(output[8..16].try_into().unwrap()),
            next_usn: i64::from_le_bytes(output[16..24].try_into().unwrap()),
        })
    }

    fn read_usn_journal(&mut self, start_usn: i64) -> Result<UsnChunk> {
        let journal = self.query_usn_journal()?;
        // READ_USN_JOURNAL_DATA_V0: StartUsn, ReasonMask, ReturnOnlyOnClose,
        // Timeout, BytesToWaitFor, UsnJournalID.
        let mut input = [0u8; 40];
        input[0..8].copy_from_slice(&start_usn.to_le_bytes());
        input[8..12].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        input[12..16].copy_from_slice(&0u32.to_le_bytes());
        input[16..24].copy_from_slice(&0u64.to_le_bytes());
        input[24..32].copy_from_slice(&0u64.to_le_bytes());
        input[32..40].copy_from_slice(&journal.id.to_le_bytes());

        let mut output = vec![0u8; 64 * 1024];
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                self.handle,
                FSCTL_READ_USN_JOURNAL,
                input.as_ptr() as *const c_void,
                input.len() as u32,
                output.as_mut_ptr() as *mut c_void,
                output.len() as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            if unsafe { GetLastError() } == 38 {
                return Ok(UsnChunk {
                    next_usn: journal.next_usn,
                    records: Vec::new(),
                });
            }
            return Err(last_error("FSCTL_READ_USN_JOURNAL failed"));
        }
        let returned = returned as usize;
        if returned < 8 || returned > output.len() {
            return Err("invalid FSCTL_READ_USN_JOURNAL response length".into());
        }
        let next_usn = i64::from_le_bytes(output[0..8].try_into().unwrap());
        let records = parse_usn_records(&output[8..returned])?;
        Ok(UsnChunk { next_usn, records })
    }
}
