use crate::error::IpaToolError;

/// The GUID sent to Apple and the hardware ID the SAP handshake binds its
/// session key to are two encodings of the same MAC address bytes. Deriving
/// them separately would let them drift apart, which Apple rejects, so they are
/// produced together and carried together.
#[derive(Debug, Clone)]
pub struct MachineIdentity {
    pub guid: String,
    pub hardware_id: Vec<u8>,
}

pub fn generate_machine_identity() -> Result<MachineIdentity, IpaToolError> {
    #[cfg(feature = "test-machine-identity")]
    let mac = random_mac()?;
    #[cfg(not(feature = "test-machine-identity"))]
    let mac = select(candidates()?).ok_or(IpaToolError::NoGuid)?;
    let hardware_id = mac.to_vec();

    // Apple's SAP setup call rejects anything outside this range.
    if hardware_id.is_empty() || hardware_id.len() > 20 {
        return Err(IpaToolError::Unexpected(format!(
            "hardware address must be 1-20 bytes, got {}",
            hardware_id.len()
        )));
    }

    let guid = hardware_id.iter().map(|b| format!("{b:02X}")).collect();

    Ok(MachineIdentity { guid, hardware_id })
}

#[cfg(feature = "test-machine-identity")]
fn random_mac() -> Result<[u8; 6], IpaToolError> {
    loop {
        let mut mac = [0; 6];
        getrandom::fill(&mut mac).map_err(|_| {
            IpaToolError::Unexpected("cannot generate test machine identity".into())
        })?;
        // Locally administered, unicast. Avoid the redacted-address placeholder.
        mac[0] = (mac[0] & 0xfc) | 0x02;
        if mac != [0x02, 0, 0, 0, 0, 0] {
            return Ok(mac);
        }
    }
}

pub fn generate_guid() -> Result<String, IpaToolError> {
    Ok(generate_machine_identity()?.guid)
}

#[cfg(all(target_os = "macos", not(feature = "test-machine-identity")))]
mod darwin;
#[cfg(all(windows, not(feature = "test-machine-identity")))]
mod windows;
#[cfg(any(not(feature = "test-machine-identity"), test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Candidate {
    priority: u8,
    address: [u8; 6],
}
#[cfg(any(not(feature = "test-machine-identity"), test))]
fn usable(address: &[u8; 6]) -> bool {
    address[0] & 1 == 0 && *address != [0; 6] && *address != [2, 0, 0, 0, 0, 0]
}
#[cfg(any(not(feature = "test-machine-identity"), test))]
fn select(candidates: Vec<Candidate>) -> Option<[u8; 6]> {
    candidates
        .into_iter()
        .filter(|c| usable(&c.address))
        .min()
        .map(|c| c.address)
}
#[cfg(all(not(windows), not(feature = "test-machine-identity")))]
fn candidates() -> Result<Vec<Candidate>, IpaToolError> {
    let interfaces = mac_address::MacAddressIterator::new().map_err(|_| IpaToolError::NoGuid)?;
    let mut candidates = Vec::new();
    for mac in interfaces {
        let name = mac_address::name_by_mac_address(&mac).ok().flatten();
        #[allow(unused_mut)]
        let mut candidate = Candidate {
            address: mac.bytes(),
            priority: 2,
        };
        #[cfg(target_os = "linux")]
        if let Some(name) = name {
            let root = std::path::Path::new("/sys/class/net").join(name);
            let flags = std::fs::read_to_string(root.join("flags"))
                .ok()
                .and_then(|s| u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok())
                .unwrap_or_default();
            if flags & (0x8 | 0x10) != 0 {
                continue;
            }
            if root.join("device").exists() {
                candidate.priority = 1;
            }
        }
        #[cfg(target_os = "macos")]
        if let Some(name) = name {
            if name == "lo0" || name.starts_with("utun") || name.starts_with("ppp") {
                continue;
            }
            if let Some(address) = darwin::hardware(&name).filter(usable) {
                candidate.address = address;
                candidate.priority = if name == "en0" { 0 } else { 1 };
            }
        }
        candidates.push(candidate);
    }
    Ok(candidates)
}
#[cfg(all(windows, not(feature = "test-machine-identity")))]
fn candidates() -> Result<Vec<Candidate>, IpaToolError> {
    windows::candidates()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "test-machine-identity")]
    #[test]
    fn random_identities_are_valid_distinct_and_keep_guid_and_hardware_together() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..64 {
            let identity = generate_machine_identity().unwrap();
            let mac: [u8; 6] = identity.hardware_id.as_slice().try_into().unwrap();
            assert!(usable(&mac));
            assert_eq!(mac[0] & 3, 2);
            assert_eq!(
                identity.guid,
                mac.iter()
                    .map(|byte| format!("{byte:02X}"))
                    .collect::<String>()
            );
            assert!(seen.insert(mac));
        }
    }
    #[test]
    fn selection_is_independent_of_enumeration_and_link_state() {
        let a = Candidate {
            priority: 1,
            address: [0, 9, 8, 7, 6, 5],
        };
        let b = Candidate {
            priority: 1,
            address: [0, 2, 3, 4, 5, 6],
        };
        let virtual_adapter = Candidate {
            priority: 2,
            address: [0, 0, 0, 0, 0, 1],
        };
        assert_eq!(select(vec![a, b, virtual_adapter]), Some(b.address));
        assert_eq!(select(vec![virtual_adapter, b, a]), Some(b.address));
        assert_eq!(
            select(vec![
                a,
                Candidate {
                    priority: 0,
                    address: [0, 8, 7, 6, 5, 4]
                }
            ]),
            Some([0, 8, 7, 6, 5, 4])
        );
    }
    #[test]
    fn rejects_randomized_placeholder_zero_and_multicast() {
        for address in [[0; 6], [2, 0, 0, 0, 0, 0], [1, 2, 3, 4, 5, 6], [255; 6]] {
            assert!(!usable(&address));
        }
        assert!(usable(&[2, 1, 2, 3, 4, 5]));
    }
}
