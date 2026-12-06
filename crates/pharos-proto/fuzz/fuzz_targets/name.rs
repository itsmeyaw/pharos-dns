#![forbid(unsafe_code)]
#![no_main]

use libfuzzer_sys::fuzz_target;
use pharos_proto::{Name, NameRef};

fuzz_target!(|data: &[u8]| {
    let offset = data.first().copied().map_or(0, usize::from);
    for offset in [0, 12, offset] {
        // RFC 4343 §2.1: Presentation escapes represent unusual DNS label octets without loss.
        // RFC 1035 §2.3.4: DNS labels are at most 63 octets and wire names at most 255 octets.
        if let Ok(name) = NameRef::parse(data, offset) {
            let owned = name.to_name();
            // RFC 4343 §4.1: DNS presentation output preserves label case without compression.
            let parsed: Name = name.to_string().parse().unwrap();
            assert_eq!(owned.as_wire(), parsed.as_wire());
        }
    }
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(name) = text.parse::<Name>() {
            let parsed: Name = name.to_string().parse().unwrap();
            assert_eq!(name.as_wire(), parsed.as_wire());
        }
        let root: Name = ".".parse().unwrap();
        // RFC 1035 §5.1: Relative names append the origin, and @ denotes the current origin.
        if let Ok(name) = Name::parse(text, &root) {
            let parsed: Name = name.to_string().parse().unwrap();
            assert_eq!(name.as_wire(), parsed.as_wire());
        }
    }
});
