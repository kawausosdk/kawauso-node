//! Platform-independent seccomp-bpf socket and clone policy tables.

/// Linux `AF_INET` (2) and `AF_INET6` (10) — the only `socket()` address families permitted.
pub const ALLOWED_SOCKET_DOMAINS: [u64; 2] = [2, 10];

/// Linux `clone(2)` namespace-creation flags forbidden inside the sandbox:
/// `CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET`.
pub const FORBIDDEN_CLONE_NS_FLAGS: u64 = 0x0002_0000
    | 0x0200_0000
    | 0x0400_0000
    | 0x0800_0000
    | 0x1000_0000
    | 0x2000_0000
    | 0x4000_0000;

/// Linux `socket(domain, type)` argument pairs permitted by seccomp-bpf.
///
/// Pins `arg 0` (`domain`) strictly to `AF_INET` (2) and `AF_INET6` (10), blocking
/// `AF_UNIX`, `AF_NETLINK`, `AF_PACKET`, and `AF_VSOCK`.
#[must_use]
pub fn allowed_socket_domain_type_pairs(tor_only: bool) -> Vec<(u64, u64)> {
    #[cfg(target_os = "linux")]
    let (domains, stream, dgram, flags) = (
        [libc::AF_INET as u64, libc::AF_INET6 as u64],
        libc::SOCK_STREAM,
        libc::SOCK_DGRAM,
        [
            0_i32,
            libc::SOCK_NONBLOCK,
            libc::SOCK_CLOEXEC,
            libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
        ],
    );
    #[cfg(not(target_os = "linux"))]
    let (domains, stream, dgram, flags) = (
        ALLOWED_SOCKET_DOMAINS,
        1_i32,
        2_i32,
        [0_i32, 0o4000, 0o2_000_000, 0o4000 | 0o2_000_000],
    );
    let mut pairs = Vec::with_capacity(if tor_only { 8 } else { 16 });
    for domain in domains {
        for f in flags {
            pairs.push((
                domain,
                u64::from(u32::from_ne_bytes((stream | f).to_ne_bytes())),
            ));
            if !tor_only {
                pairs.push((
                    domain,
                    u64::from(u32::from_ne_bytes((dgram | f).to_ne_bytes())),
                ));
            }
        }
    }
    pairs
}

/// Linux `socket(domain, type, protocol)` triples permitted by seccomp-bpf (TCP/UDP/0 only).
#[must_use]
pub fn allowed_socket_triples(tor_only: bool) -> Vec<(u64, u64, u64)> {
    #[cfg(target_os = "linux")]
    let (stream_id, tcp, udp) = (
        u64::from(u32::from_ne_bytes(libc::SOCK_STREAM.to_ne_bytes())),
        u64::from(u32::from_ne_bytes(libc::IPPROTO_TCP.to_ne_bytes())),
        u64::from(u32::from_ne_bytes(libc::IPPROTO_UDP.to_ne_bytes())),
    );
    #[cfg(not(target_os = "linux"))]
    let (stream_id, tcp, udp) = (1_u64, 6_u64, 17_u64);
    let pairs = allowed_socket_domain_type_pairs(tor_only);
    let mut triples = Vec::with_capacity(pairs.len() * 2);
    for (domain, sock_type) in pairs {
        let proto = if (sock_type & 0xff) == stream_id {
            tcp
        } else {
            udp
        };
        triples.push((domain, sock_type, 0));
        triples.push((domain, sock_type, proto));
    }
    triples
}
