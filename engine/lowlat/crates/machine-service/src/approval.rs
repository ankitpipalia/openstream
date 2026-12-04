//! Where the session approval comes from, and where it must not come from.
//!
//! The control plane signs a grant when the owner approves a Secure Connect
//! request. The agent writes it into the pairing file it hands to this service,
//! and this service relays it to the broker without reading it: nothing here can
//! produce a grant or verify one, which is precisely what makes the broker's
//! check worth anything.
//!
//! This module is the seam where the grant is chosen and decoded. It is separate
//! from the Linux-only peer loop so it can be tested on any platform -- the rule
//! it encodes is a security rule, and a security rule that is only exercised on
//! the maintainer's least-available machine is one that rots. The `broker_smoke`
//! example uses it too, so the approval it presents is chosen and decoded
//! exactly as the service's would be.

/// Where a relayed approval came from, for the log line and for the tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalSource {
    /// The pairing file the agent wrote. The product path.
    Pairing,
    /// `OPENSTREAM_SESSION_APPROVAL`, the development override.
    Environment,
    /// Neither carried one. The broker will refuse the session, which is the
    /// intended posture rather than a fault.
    None,
}

/// Choose the approval to relay to the broker.
///
/// The pairing wins whenever it carries one. An environment variable must not
/// be able to substitute for a real approval on a machine that has one --
/// otherwise anything that can set this service's environment can choose which
/// approval the broker sees, and the grant stops being evidence that the owner
/// approved *this* session.
///
/// `None` from both is not an error. A broker with no approval refuses the
/// session, so the failure is closed either way, and reporting it here as a
/// hard error would stop the service before it could log why.
#[must_use]
pub fn select(pairing_grant: Option<&str>, environment_grant: Option<&str>) -> ApprovalSource {
    if pairing_grant.is_some_and(|grant| !grant.trim().is_empty()) {
        return ApprovalSource::Pairing;
    }
    if environment_grant.is_some_and(|grant| !grant.trim().is_empty()) {
        return ApprovalSource::Environment;
    }
    ApprovalSource::None
}

/// Decode a hex-encoded approval: the form the control plane issues one in, and
/// the form the pairing file and `OPENSTREAM_SESSION_APPROVAL` carry it in.
///
/// `None` unless the input, once surrounding whitespace is trimmed, is a
/// non-empty, even-length run of hex digits. What to do about `None` is the
/// caller's decision: the service relays an empty approval, which the broker
/// refuses, and `broker_smoke` stops before it contacts the broker. Nothing here
/// repairs a malformed approval, because a repaired approval is one nobody
/// issued.
#[must_use]
pub fn decode(hex: &str) -> Option<Vec<u8>> {
    let hex = hex.trim();
    if hex.is_empty() || hex.len() % 2 != 0 {
        return None;
    }
    hex.as_bytes()
        .chunks_exact(2)
        .map(|pair| match pair {
            [high, low] => {
                let high = char::from(*high).to_digit(16)?;
                let low = char::from(*low).to_digit(16)?;
                u8::try_from(high * 16 + low).ok()
            }
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{ApprovalSource, decode, select};

    #[test]
    fn the_pairing_grant_is_the_product_path() {
        assert_eq!(select(Some("ab01"), None), ApprovalSource::Pairing);
    }

    #[test]
    fn the_environment_cannot_override_a_real_approval() {
        // The point of the grant is that it names one approved session. If the
        // environment could displace the pairing's, then anything able to set
        // this service's environment -- a compromised unit file, an operator
        // debugging in a hurry -- would choose which approval the broker sees,
        // and the broker's check would be verifying a statement the attacker
        // picked.
        assert_eq!(
            select(Some("pairing"), Some("environment")),
            ApprovalSource::Pairing,
            "a pairing that carries a grant must win over the override"
        );
    }

    #[test]
    fn the_environment_is_used_only_when_the_pairing_carries_nothing() {
        assert_eq!(select(None, Some("ab01")), ApprovalSource::Environment);
        assert_eq!(select(Some(""), Some("ab01")), ApprovalSource::Environment);
        assert_eq!(
            select(Some("   "), Some("ab01")),
            ApprovalSource::Environment,
            "a whitespace-only grant is not a grant"
        );
    }

    #[test]
    fn no_approval_anywhere_is_reported_rather_than_invented() {
        assert_eq!(select(None, None), ApprovalSource::None);
        assert_eq!(select(Some(""), Some("")), ApprovalSource::None);
    }

    #[test]
    fn a_hex_approval_decodes_to_its_bytes() {
        assert_eq!(decode("a1ff00"), Some(vec![0xa1, 0xff, 0x00]));
        assert_eq!(
            decode("A1FF"),
            Some(vec![0xa1, 0xff]),
            "case does not matter"
        );
        assert_eq!(
            decode(" a1ff\n"),
            Some(vec![0xa1, 0xff]),
            "a trailing newline from `cat` or an editor is not part of it"
        );
    }

    /// Anything that is not exactly hex is refused whole, not decoded as far as
    /// it goes: a prefix of an approval is not an approval.
    #[test]
    fn anything_but_hex_is_refused_rather_than_repaired() {
        for (malformed, why) in [
            ("", "empty"),
            ("   ", "only whitespace"),
            ("a1f", "an odd number of digits"),
            ("zz", "not hex digits"),
            ("0x", "a radix prefix"),
            ("+f", "a sign, which u8::from_str_radix would accept"),
            ("-1", "a sign"),
            ("a1 ff", "whitespace inside"),
            ("a1\u{e9}", "a non-ASCII pair, in an even number of bytes"),
        ] {
            assert_eq!(decode(malformed), None, "{malformed:?} ({why}) decoded");
        }
    }
}
