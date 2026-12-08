const PROXIES_MAX: usize = features::forwarded::NETWORKS_MAX + 4;

#[derive(Debug, arbitrary::Arbitrary)]
struct Input<'bytes> {
    proxies: &'bytes str,
    peer: std::net::IpAddr,
    lines: Vec<&'bytes [u8]>,
}

pub fn run(data: &[u8]) {
    let Ok(Input { proxies, peer, lines }) =
        <Input<'_> as arbitrary::Arbitrary>::arbitrary_take_rest(arbitrary::Unstructured::new(
            data,
        ))
    else {
        return;
    };
    for text in proxies.split(',').take(PROXIES_MAX) {
        let Ok(network) = text.parse::<features::forwarded::Network>() else {
            continue;
        };
        let first = text.split_once('/').map_or(text, |(address, _)| address);
        let first = first
            .parse::<std::net::IpAddr>()
            .unwrap_or_else(|error| unreachable!("{text}: {error}"));
        assert!(network.contains(first), "{text}: a network holds its first address");
        if network.contains(peer) {
            assert_eq!(peer.is_ipv4(), first.is_ipv4(), "{text} holds {peer}");
        }
    }
    let Ok(trusted) = proxies.parse::<features::forwarded::TrustedProxies>() else {
        return;
    };
    if proxies != "none" {
        assert!(proxies.split(',').count() <= features::forwarded::NETWORKS_MAX);
    }
    let client = features::forwarded::client_address(peer, lines.iter().copied(), &trusted);
    assert_eq!(client, client.to_canonical());
    if lines.is_empty() || trusted == features::forwarded::TrustedProxies::none() {
        assert_eq!(client, peer.to_canonical(), "with no hop to read, the peer is the client");
    }
}
