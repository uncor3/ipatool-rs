//! Use the permanent hardware address from Windows interface metadata.
use super::*;
use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_TABLE2};
pub(super) fn candidates() -> Result<Vec<Candidate>, IpaToolError> {
    let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
    // SAFETY: GetIfTable2 supplies a system-owned, counted allocation, freed
    // exactly once below. The row layout is supplied by the Windows SDK.
    unsafe {
        if GetIfTable2(&mut table) != 0 || table.is_null() {
            return mac_address::MacAddressIterator::new()
                .map(|iter| {
                    iter.map(|mac| Candidate {
                        priority: 2,
                        address: mac.bytes(),
                    })
                    .collect()
                })
                .map_err(|_| IpaToolError::NoGuid);
        }
        let count = (*table).NumEntries as usize;
        if count > 65536 {
            FreeMibTable(table.cast());
            return Err(IpaToolError::NoGuid);
        }
        let rows = std::slice::from_raw_parts(
            std::ptr::addr_of!((*table).Table)
                .cast::<windows_sys::Win32::NetworkManagement::IpHelper::MIB_IF_ROW2>(),
            count,
        );
        let result = rows
            .iter()
            .filter(|row| row.PhysicalAddressLength == 6 && row.Type != 24 && row.AccessType != 2)
            .map(|row| {
                let current: [u8; 6] = row.PhysicalAddress[..6].try_into().unwrap();
                let permanent: [u8; 6] = row.PermanentPhysicalAddress[..6].try_into().unwrap();
                let physical = row.InterfaceAndOperStatusFlags._bitfield & 3 == 1
                    && row.PhysicalMediumType != 10
                    && (row.Type == 6 || row.Type == 71);
                Candidate {
                    priority: if physical { 1 } else { 2 },
                    address: if usable(&permanent) {
                        permanent
                    } else {
                        current
                    },
                }
            })
            .collect();
        FreeMibTable(table.cast());
        Ok(result)
    }
}
