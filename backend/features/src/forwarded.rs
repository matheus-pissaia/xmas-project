pub const HEADER: &str = "x-forwarded-for";

pub const NETWORKS_MAX: usize = 64;

pub const HOPS_MAX: usize = 64;

const NONE: &str = "none";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    first: std::net::IpAddr,
    prefix: u8,
}

const fn width(address: std::net::IpAddr) -> u8 {
    match address {
        std::net::IpAddr::V4(_) => 32,
        std::net::IpAddr::V6(_) => 128,
    }
}

impl Network {
    #[must_use]
    pub fn contains(self, address: std::net::IpAddr) -> bool {
        assert!(self.prefix <= width(self.first), "{self:?}: a prefix fits its address");
        match (self.first, address) {
            (std::net::IpAddr::V4(first), std::net::IpAddr::V4(address)) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.prefix)).unwrap_or(0);
                u32::from(address) & mask == u32::from(first)
            },
            (std::net::IpAddr::V6(first), std::net::IpAddr::V6(address)) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(self.prefix)).unwrap_or(0);
                u128::from(address) & mask == u128::from(first)
            },
            (std::net::IpAddr::V4(_), std::net::IpAddr::V6(_))
            | (std::net::IpAddr::V6(_), std::net::IpAddr::V4(_)) => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkError {
    NotAnAddress(String),
    NotAPrefix(String),
    PrefixTooLong { prefix: u8, width: u8 },
    HostBits(String),
    Ipv4Mapped(String),
}

impl std::fmt::Display for NetworkError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAnAddress(text) => write!(formatter, "{text:?} isn't an IP address"),
            Self::NotAPrefix(text) => {
                write!(formatter, "{text:?} isn't a prefix length: digits, with no leading zero")
            },
            Self::PrefixTooLong { prefix, width } => {
                write!(formatter, "a prefix of {prefix} bits, in an address of {width}")
            },
            Self::HostBits(text) => {
                write!(formatter, "{text} sets bits past its prefix: name its first address")
            },
            Self::Ipv4Mapped(text) => write!(formatter, "{text} is IPv4-mapped: write it as IPv4"),
        }
    }
}

impl std::error::Error for NetworkError {}

impl std::str::FromStr for Network {
    type Err = NetworkError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let first: std::net::IpAddr =
            address.parse().map_err(|_| NetworkError::NotAnAddress(address.to_owned()))?;
        if let std::net::IpAddr::V6(v6) = first
            && v6.to_ipv4_mapped().is_some()
        {
            return Err(NetworkError::Ipv4Mapped(text.to_owned()));
        }
        let width = width(first);
        let prefix = match prefix {
            None => width,
            Some(prefix) => {
                let parsed = match prefix.as_bytes() {
                    [b'0'] => Some(0),
                    [b'1'..=b'9', ..] => prefix.parse().ok(),
                    _ => None,
                };
                parsed.ok_or_else(|| NetworkError::NotAPrefix(prefix.to_owned()))?
            },
        };
        if prefix > width {
            return Err(NetworkError::PrefixTooLong { prefix, width });
        }
        let network = Self { first, prefix };
        if network.contains(first) {
            Ok(network)
        } else {
            Err(NetworkError::HostBits(text.to_owned()))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedProxies(Vec<Network>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustedProxiesError {
    Network(NetworkError),
    Empty,
    TooMany(usize),
}

impl std::fmt::Display for TrustedProxiesError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Network(error) => error.fmt(formatter),
            Self::Empty => write!(
                formatter,
                "networks are separated by one comma, with none empty, or the list is {NONE:?}"
            ),
            Self::TooMany(count) => {
                write!(formatter, "{count} networks, and at most {NETWORKS_MAX} are trusted")
            },
        }
    }
}

impl std::error::Error for TrustedProxiesError {}

impl std::str::FromStr for TrustedProxies {
    type Err = TrustedProxiesError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text == NONE {
            return Ok(Self(Vec::new()));
        }
        let count = text.split(',').count();
        if count > NETWORKS_MAX {
            return Err(TrustedProxiesError::TooMany(count));
        }
        let mut networks = Vec::with_capacity(count);
        for network in text.split(',') {
            if network.is_empty() {
                return Err(TrustedProxiesError::Empty);
            }
            networks.push(network.parse().map_err(TrustedProxiesError::Network)?);
        }
        assert_eq!(networks.len(), count);
        Ok(Self(networks))
    }
}

impl TrustedProxies {
    #[must_use]
    pub const fn none() -> Self {
        Self(Vec::new())
    }

    fn trust(&self, address: std::net::IpAddr) -> bool {
        assert!(self.0.len() <= NETWORKS_MAX, "{} networks", self.0.len());
        self.0.iter().any(|network| network.contains(address))
    }
}

const GARBLED: &str = "";

#[must_use]
pub fn client_address<'header>(
    peer: std::net::IpAddr,
    lines: impl DoubleEndedIterator<Item = &'header [u8]>,
    trusted: &TrustedProxies,
) -> std::net::IpAddr {
    let peer = peer.to_canonical();
    if !trusted.trust(peer) {
        return peer;
    }
    let client = 'walk: {
        let mut last = peer;
        let hops =
            lines.rev().flat_map(|line| std::str::from_utf8(line).unwrap_or(GARBLED).rsplit(','));
        for (walked, entry) in hops.enumerate() {
            assert!(walked <= HOPS_MAX, "{walked} hops walked");
            assert!(trusted.trust(last), "{last}: the walk reads past trusted hops only");
            if walked == HOPS_MAX {
                break 'walk last;
            }
            let entry = entry.trim_matches([' ', '\t']);
            let Ok(address) = entry.parse::<std::net::IpAddr>() else {
                break 'walk last;
            };
            let address = address.to_canonical();
            if !trusted.trust(address) {
                break 'walk address;
            }
            last = address;
        }
        last
    };
    assert_eq!(client, client.to_canonical(), "a client's address is canonical");
    client
}

#[cfg(test)]
mod tests {
    fn ip(text: &str) -> std::net::IpAddr {
        text.parse().unwrap()
    }

    fn trusted(text: &str) -> crate::forwarded::TrustedProxies {
        text.parse().unwrap()
    }

    fn client(peer: &str, lines: &[&str], proxies: &str) -> std::net::IpAddr {
        let lines = lines.iter().map(|line| line.as_bytes());
        crate::forwarded::client_address(ip(peer), lines, &trusted(proxies))
    }

    #[test]
    fn a_peer_that_isn_t_trusted_is_the_client_whatever_its_header_says() {
        assert_eq!(client("203.0.113.7", &["198.51.100.4"], "none"), ip("203.0.113.7"));
        assert_eq!(client("203.0.113.7", &["198.51.100.4"], "10.0.0.0/8"), ip("203.0.113.7"));
        assert_eq!(client("::ffff:203.0.113.7", &[], "none"), ip("203.0.113.7"));
    }

    #[test]
    fn behind_trusted_proxies_the_client_is_the_first_address_from_the_right_that_isn_t_one() {
        let proxies = "10.0.0.0/8,fd00::/8";

        assert_eq!(client("10.0.0.5", &["198.51.100.4"], proxies), ip("198.51.100.4"));
        let chain = ["192.0.2.1, 198.51.100.4, 10.1.2.3"];
        assert_eq!(client("10.0.0.5", &chain, proxies), ip("198.51.100.4"));
        let lines = ["192.0.2.1, 198.51.100.4", "10.1.2.3,fd00::7"];
        assert_eq!(client("fd00::1", &lines, proxies), ip("198.51.100.4"));
        assert_eq!(client("10.0.0.5", &["2001:db8::9"], proxies), ip("2001:db8::9"));
        assert_eq!(client("10.0.0.5", &["::ffff:198.51.100.4"], proxies), ip("198.51.100.4"));
        assert_eq!(client("::ffff:10.0.0.5", &["198.51.100.4"], proxies), ip("198.51.100.4"));
        assert_eq!(client("10.0.0.5", &["\t198.51.100.4 "], proxies), ip("198.51.100.4"));
    }

    #[test]
    fn with_no_header_or_only_trusted_hops_the_leftmost_trusted_one_is_the_client() {
        let proxies = "10.0.0.0/8";

        assert_eq!(client("10.0.0.5", &[], proxies), ip("10.0.0.5"));
        assert_eq!(client("10.0.0.5", &["10.9.9.9, 10.1.2.3"], proxies), ip("10.9.9.9"));
    }

    #[test]
    fn a_garbled_hop_stops_the_walk_at_the_last_trusted_one() {
        let proxies = "10.0.0.0/8";
        let garbled = [
            "198.51.100.4:443",
            "[2001:db8::9]",
            "[2001:db8::9]:443",
            "unknown",
            "",
            "198.51.100.4 198.51.100.5",
            "fe80::1%eth0",
            "010.1.2.3",
            "198.51.100.04",
        ];

        for entry in garbled {
            let line = format!("192.0.2.1, {entry}, 10.1.2.3");
            assert_eq!(client("10.0.0.5", &[&line], proxies), ip("10.1.2.3"), "{entry:?}");
            assert_eq!(client("10.0.0.5", &[entry], proxies), ip("10.0.0.5"), "{entry:?}");
        }
        let lines = [b"192.0.2.1".as_slice(), b"\xff10.1.2.3", b"10.1.2.3"];
        let found =
            crate::forwarded::client_address(ip("10.0.0.5"), lines.into_iter(), &trusted(proxies));
        assert_eq!(found, ip("10.1.2.3"));
    }

    #[test]
    fn the_walk_stops_at_its_bound_at_the_last_trusted_hop() {
        let proxies = "10.0.0.0/8";
        let hops = |count: usize| {
            let trusted = (0..count).map(|index| format!("10.0.0.{}", index + 1));
            std::iter::once("198.51.100.4".to_owned()).chain(trusted).collect::<Vec<_>>().join(",")
        };
        let max = crate::forwarded::HOPS_MAX;

        assert_eq!(client("10.0.0.200", &[&hops(max - 1)], proxies), ip("198.51.100.4"));
        assert_eq!(client("10.0.0.200", &[&hops(max)], proxies), ip("10.0.0.1"));
        assert_eq!(client("10.0.0.200", &[&hops(max + 1)], proxies), ip("10.0.0.2"));
    }

    #[test]
    fn a_network_holds_the_addresses_under_its_prefix_and_no_others() {
        let network: crate::forwarded::Network = "10.0.0.0/8".parse().unwrap();
        assert!(network.contains(ip("10.0.0.0")));
        assert!(network.contains(ip("10.255.255.255")));
        assert!(!network.contains(ip("11.0.0.0")));
        assert!(!network.contains(ip("9.255.255.255")));
        assert!(!network.contains(ip("::ffff:10.0.0.1")));

        let host: crate::forwarded::Network = "192.0.2.1".parse().unwrap();
        assert!(host.contains(ip("192.0.2.1")));
        assert!(!host.contains(ip("192.0.2.0")));
        assert!(!host.contains(ip("192.0.2.2")));
        let every: crate::forwarded::Network = "0.0.0.0/0".parse().unwrap();
        assert!(every.contains(ip("255.255.255.255")));
        assert!(!every.contains(ip("::")));
        let v6: crate::forwarded::Network = "fd00::/8".parse().unwrap();
        assert!(v6.contains(ip("fdff:ffff::1")));
        assert!(!v6.contains(ip("fe00::")));
        let every_v6: crate::forwarded::Network = "::/0".parse().unwrap();
        assert!(every_v6.contains(ip("ffff::1")));
        let one_v6: crate::forwarded::Network = "2001:db8::1/128".parse().unwrap();
        assert!(one_v6.contains(ip("2001:db8::1")));
        assert!(!one_v6.contains(ip("2001:db8::")));
    }

    #[test]
    fn a_network_is_its_first_address_and_a_prefix_that_fits_it() {
        let refused = [
            ("10.0.0.1/8", "10.0.0.1/8 sets bits past its prefix: name its first address"),
            ("fd00::1/8", "fd00::1/8 sets bits past its prefix: name its first address"),
            ("10.0.0.0/33", "a prefix of 33 bits, in an address of 32"),
            ("::/129", "a prefix of 129 bits, in an address of 128"),
            ("10.0.0.0/08", "\"08\" isn't a prefix length: digits, with no leading zero"),
            ("10.0.0.0/+8", "\"+8\" isn't a prefix length: digits, with no leading zero"),
            ("10.0.0.0/8x", "\"8x\" isn't a prefix length: digits, with no leading zero"),
            ("10.0.0.0/", "\"\" isn't a prefix length: digits, with no leading zero"),
            ("10.0.0.0/1000", "\"1000\" isn't a prefix length: digits, with no leading zero"),
            ("10.0.0.0/256", "\"256\" isn't a prefix length: digits, with no leading zero"),
            ("10.0.0/8", "\"10.0.0\" isn't an IP address"),
            (" 10.0.0.0/8", "\" 10.0.0.0\" isn't an IP address"),
            ("::ffff:10.0.0.0/104", "::ffff:10.0.0.0/104 is IPv4-mapped: write it as IPv4"),
        ];
        for (text, error) in refused {
            let refused = text.parse::<crate::forwarded::Network>().unwrap_err();
            assert_eq!(refused.to_string(), error, "{text}");
        }
        assert!("0.0.0.0/0".parse::<crate::forwarded::Network>().is_ok());
        assert!("10.0.0.0/32".parse::<crate::forwarded::Network>().is_ok());
    }

    #[test]
    fn trusted_proxies_are_none_or_a_list_of_networks() {
        assert_eq!(trusted("none"), crate::forwarded::TrustedProxies::none());
        assert_eq!(trusted("10.0.0.0/8,fd00::/8").0.len(), 2);
        let full = vec!["10.0.0.0/8"; crate::forwarded::NETWORKS_MAX].join(",");
        assert_eq!(trusted(&full).0.len(), crate::forwarded::NETWORKS_MAX);

        let refused = [
            (
                "10.0.0.0/8,",
                "networks are separated by one comma, with none empty, or the list is \"none\"",
            ),
            ("10.0.0.0/8, fd00::/8", "\" fd00::\" isn't an IP address"),
            ("none,10.0.0.0/8", "\"none\" isn't an IP address"),
            ("", "networks are separated by one comma, with none empty, or the list is \"none\""),
        ];
        for (text, error) in refused {
            let refused = text.parse::<crate::forwarded::TrustedProxies>().unwrap_err();
            assert_eq!(refused.to_string(), error, "{text}");
        }
        let over = vec!["10.0.0.0/8"; crate::forwarded::NETWORKS_MAX + 1].join(",");
        let refused = over.parse::<crate::forwarded::TrustedProxies>().unwrap_err();
        assert_eq!(refused.to_string(), "65 networks, and at most 64 are trusted");
    }

    fn runner() -> proptest::test_runner::TestRunner {
        proptest::test_runner::TestRunner::new(proptest::test_runner::Config {
            failure_persistence: None,
            ..proptest::test_runner::Config::default()
        })
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Family {
        V4,
        V6,
    }

    impl Family {
        const fn width(self) -> u32 {
            match self {
                Self::V4 => 32,
                Self::V6 => 128,
            }
        }

        const fn fits(self, bits: u128) -> bool {
            match self {
                Self::V4 => bits >> 32 == 0,
                Self::V6 => true,
            }
        }
    }

    fn address(family: Family, bits: u128) -> std::net::IpAddr {
        assert!(family.fits(bits), "{family:?} does not hold {bits}");
        match family {
            Family::V4 => std::net::IpAddr::V4(u32::try_from(bits).unwrap().into()),
            Family::V6 => std::net::IpAddr::V6(bits.into()),
        }
    }

    fn first_bits(family: Family, bits: u128, prefix: u32) -> u128 {
        let width = family.width();
        assert!(prefix <= width, "{prefix} exceeds {width}");
        assert!(family.fits(bits), "{family:?} does not hold {bits}");
        let host = width - prefix;
        bits.checked_shr(host).and_then(|kept| kept.checked_shl(host)).unwrap_or(0)
    }

    fn share_prefix(family: Family, first: u128, other: u128, prefix: u32) -> bool {
        let width = family.width();
        assert!(prefix <= width, "{prefix} exceeds {width}");
        assert!(family.fits(first), "{family:?} does not hold {first}");
        assert!(family.fits(other), "{family:?} does not hold {other}");
        ((first ^ other) << (128 - width)).leading_zeros() >= prefix
    }

    fn families() -> impl proptest::strategy::Strategy<Value = (Family, u32)> {
        use proptest::strategy::Strategy as _;

        proptest::prop_oneof![
            proptest::strategy::Just(Family::V4),
            proptest::strategy::Just(Family::V6),
        ]
        .prop_flat_map(|family| {
            let width = family.width();
            let prefix = proptest::prop_oneof![
                proptest::strategy::Just(0),
                proptest::strategy::Just(width),
                0..=width,
            ];
            (proptest::strategy::Just(family), prefix)
        })
    }

    #[test]
    fn a_network_parses_exactly_when_no_bit_past_its_prefix_is_set() {
        let networks =
            (families(), proptest::arbitrary::any::<u128>(), proptest::arbitrary::any::<bool>());
        let seen = std::cell::RefCell::new(std::collections::BTreeSet::new());
        runner()
            .run(&networks, |((family, prefix), raw, cleared)| {
                let raw = raw >> (128 - family.width());
                let bits = if cleared { first_bits(family, raw, prefix) } else { raw };
                let written = address(family, bits);
                let text = format!("{written}/{prefix}");

                let parsed = text.parse::<crate::forwarded::Network>();

                let mapped =
                    matches!(written, std::net::IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some());
                let past = bits != first_bits(family, bits, prefix);
                let expected = if mapped {
                    Err(crate::forwarded::NetworkError::Ipv4Mapped(text.clone()))
                } else if past {
                    Err(crate::forwarded::NetworkError::HostBits(text.clone()))
                } else {
                    Ok(())
                };
                seen.borrow_mut().insert(match expected {
                    Ok(()) => "parsed",
                    Err(_) => "refused",
                });
                proptest::prop_assert_eq!(parsed.map(|_| ()), expected, "{}", text);
                Ok(())
            })
            .unwrap();

        assert_eq!(seen.into_inner(), ["parsed", "refused"].into_iter().collect());
    }

    #[test]
    fn a_network_holds_exactly_the_addresses_of_its_family_that_share_its_prefix() {
        use proptest::strategy::Strategy as _;

        let flipped =
            proptest::prop_oneof![(0..128_u32).prop_map(Some), proptest::strategy::Just(None),];
        let cases = (
            families(),
            proptest::arbitrary::any::<u128>(),
            flipped,
            proptest::arbitrary::any::<u128>(),
        );
        let seen = std::cell::RefCell::new(std::collections::BTreeSet::new());
        runner()
            .run(&cases, |((family, prefix), raw, flipped, random)| {
                let width = family.width();
                let first = first_bits(family, raw >> (128 - width), prefix);
                let network: crate::forwarded::Network =
                    match format!("{}/{prefix}", address(family, first)).parse() {
                        Ok(network) => network,
                        Err(crate::forwarded::NetworkError::Ipv4Mapped(_)) => return Ok(()),
                        Err(error) => {
                            return Err(proptest::test_runner::TestCaseError::fail(
                                error.to_string(),
                            ));
                        },
                    };
                let other = match flipped {
                    Some(bit) => first ^ (1 << (bit % width)),
                    None => random >> (128 - width),
                };
                let held = share_prefix(family, first, other, prefix);
                seen.borrow_mut().insert((held, prefix == 0, prefix == width));

                proptest::prop_assert_eq!(
                    network.contains(address(family, other)),
                    held,
                    "{:?} {}",
                    network,
                    other
                );
                proptest::prop_assert!(network.contains(address(family, first)));
                let crossed = match family {
                    Family::V4 => std::net::IpAddr::V6(
                        std::net::Ipv4Addr::from(u32::try_from(other).unwrap()).to_ipv6_mapped(),
                    ),
                    Family::V6 => address(Family::V4, other >> 96),
                };
                proptest::prop_assert!(!network.contains(crossed), "{:?} {}", network, crossed);
                Ok(())
            })
            .unwrap();

        let seen = seen.into_inner();
        for kind in
            [(true, false, false), (false, false, false), (true, true, false), (false, false, true)]
        {
            assert!(seen.contains(&kind), "{kind:?} in {seen:?}");
        }
    }

    fn trusted_hops() -> impl proptest::strategy::Strategy<Value = String> {
        use proptest::strategy::Strategy as _;

        proptest::prop_oneof![
            proptest::arbitrary::any::<[u8; 3]>().prop_map(|[b, c, d]| format!("10.{b}.{c}.{d}")),
            proptest::arbitrary::any::<[u8; 3]>()
                .prop_map(|[b, c, d]| format!("::ffff:10.{b}.{c}.{d}")),
            proptest::arbitrary::any::<u16>().prop_map(|last| format!("fd00::{last:x}")),
        ]
    }

    fn clients() -> impl proptest::strategy::Strategy<Value = (String, std::net::IpAddr)> {
        use proptest::strategy::Strategy as _;

        let v4 = |text: String| (text.clone(), text.parse().unwrap());
        proptest::prop_oneof![
            proptest::arbitrary::any::<u8>().prop_map(move |last| v4(format!("198.51.100.{last}"))),
            proptest::arbitrary::any::<u8>().prop_map(|last| {
                (format!("::ffff:203.0.113.{last}"), format!("203.0.113.{last}").parse().unwrap())
            }),
            proptest::arbitrary::any::<u16>().prop_map(|last| {
                let text = format!("2001:db8::{last:x}");
                (text.clone(), text.parse().unwrap())
            }),
        ]
    }

    #[test]
    fn what_is_written_left_of_the_client_never_changes_who_the_client_is() {
        use proptest::strategy::Strategy as _;

        let junk = proptest::prop_oneof![
            trusted_hops(),
            clients().prop_map(|(text, _)| text),
            proptest::collection::vec(proptest::arbitrary::any::<char>(), 0..12)
                .prop_map(String::from_iter),
        ];
        let left = proptest::prop_oneof![
            proptest::strategy::Just(Vec::new()),
            proptest::collection::vec(junk, 1..6),
        ];
        let hops = proptest::prop_oneof![
            proptest::strategy::Just(Vec::new()),
            proptest::collection::vec(trusted_hops(), 1..6),
        ];
        let breaks = proptest::prop_oneof![
            proptest::strategy::Just(vec![false; 12]),
            proptest::collection::vec(proptest::arbitrary::any::<bool>(), 12),
        ];
        let cases = (
            (trusted_hops(), left, clients()),
            (hops, breaks, proptest::sample::select(vec![",", ", ", " ,\t"])),
        );
        let trusted = trusted("10.0.0.0/8,fd00::/8");
        let seen = std::cell::RefCell::new(std::collections::BTreeSet::new());
        runner()
            .run(&cases, |((peer, left, (client, expected)), (hops, breaks, comma))| {
                let lines_of = |entries: &[String]| {
                    let mut lines = vec![String::new()];
                    for (index, entry) in entries.iter().enumerate() {
                        let line = lines.last_mut().unwrap();
                        if !line.is_empty() {
                            line.push_str(comma);
                        }
                        line.push_str(entry);
                        if breaks[index % breaks.len()] && index + 1 < entries.len() {
                            lines.push(String::new());
                        }
                    }
                    lines
                };
                let behind: Vec<String> =
                    std::iter::once(client.clone()).chain(hops.iter().cloned()).collect();
                let written: Vec<String> =
                    left.iter().cloned().chain(behind.iter().cloned()).collect();
                let (lines, bare) = (lines_of(&written), lines_of(&behind));
                seen.borrow_mut().insert((left.is_empty(), hops.is_empty(), lines.len() > 1));
                let client_of = |lines: &[String]| {
                    crate::forwarded::client_address(
                        ip(&peer),
                        lines.iter().map(String::as_bytes),
                        &trusted,
                    )
                };

                proptest::prop_assert_eq!(client_of(&lines), expected, "{:?}", lines);
                proptest::prop_assert_eq!(client_of(&bare), expected, "{:?}", bare);
                Ok(())
            })
            .unwrap();

        let seen = seen.into_inner();
        for kind in [
            (false, false, true),
            (false, true, false),
            (true, false, false),
            (false, false, false),
        ] {
            assert!(seen.contains(&kind), "{kind:?} in {seen:?}");
        }
    }
}
