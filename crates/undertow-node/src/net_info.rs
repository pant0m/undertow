//! Pure-safe-Rust host OS/arch and multi-NIC LAN IP discovery for `MyInfo` telemetry.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};

/// Returns normalized `(os, arch)` strings matching Undertow platform keys
/// (e.g. `("linux", "amd64")`, `("darwin", "arm64")`, `("windows", "amd64")`).
pub fn system_os_arch() -> (String, String) {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        other => other,
    };
    (os.to_string(), arch.to_string())
}

/// Discovers usable non-loopback/non-link-local IP addresses on local network interfaces,
/// sorted with private LAN IPv4 addresses first so multi-hop cascade UI can offer 1-click picks.
pub fn system_lan_ips() -> Vec<String> {
    let mut found: Vec<IpAddr> = Vec::new();
    #[cfg(unix)]
    collect_unix_ifaddrs(&mut found);
    #[cfg(windows)]
    collect_windows_ipconfig(&mut found);
    collect_udp_route_probes(&mut found);
    filter_and_sort_ips(found)
}

#[cfg(unix)]
fn collect_unix_ifaddrs(out: &mut Vec<IpAddr>) {
    if let Ok(iter) = nix::ifaddrs::getifaddrs() {
        for ifa in iter {
            if !ifa.flags.contains(nix::net::if_::InterfaceFlags::IFF_UP) {
                continue;
            }
            let Some(addr) = ifa.address else {
                continue;
            };
            if let Some(v4) = addr.as_sockaddr_in() {
                out.push(IpAddr::V4(v4.ip()));
            } else if let Some(v6) = addr.as_sockaddr_in6() {
                out.push(IpAddr::V6(v6.ip()));
            }
        }
    }
}

#[cfg(windows)]
fn collect_windows_ipconfig(out: &mut Vec<IpAddr>) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let ipconfig_exe = std::env::var_os("SystemRoot")
        .map(|sr| {
            std::path::PathBuf::from(sr)
                .join("System32")
                .join("ipconfig.exe")
        })
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows\System32\ipconfig.exe"));
    let mut cmd = std::process::Command::new(ipconfig_exe);
    cmd.creation_flags(CREATE_NO_WINDOW);
    if let Ok(output) = cmd.output() {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            if let Some((_, rhs)) = line.split_once(':') {
                let token = rhs
                    .trim()
                    .split(['(', '%', ' '])
                    .next()
                    .unwrap_or("")
                    .trim();
                if let Ok(ip) = token.parse::<IpAddr>() {
                    // Locale-independent ownership check: only keep IPs actually bound to a
                    // local interface, rejecting Subnet Masks, Default Gateways, DNS & DHCP IPs.
                    if is_usable_ip(ip) && UdpSocket::bind((ip, 0)).is_ok() {
                        out.push(ip);
                    }
                }
            }
        }
    }
}

/// Zero-packet UDP `connect()` route probes to discover default egress interface IPv4/IPv6.
fn collect_udp_route_probes(out: &mut Vec<IpAddr>) {
    for target in [
        "10.255.255.254:80",
        "172.16.0.1:80",
        "192.168.0.1:80",
        "192.0.2.1:80",
    ] {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(target).is_ok() {
                if let Ok(local) = sock.local_addr() {
                    out.push(local.ip());
                }
            }
        }
    }
    if let Ok(sock) = UdpSocket::bind("[::]:0") {
        if sock.connect("[2001:db8::1]:80").is_ok() {
            if let Ok(local) = sock.local_addr() {
                out.push(local.ip());
            }
        }
    }
}

fn is_usable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_loopback()
                && !v4.is_unspecified()
                && !v4.is_link_local()
                && !v4.is_multicast()
                && !v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            !v6.is_loopback() && !v6.is_unspecified() && !v6.is_multicast() && !is_link_local
        }
    }
}

fn is_cgnat(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 100 && (64..=127).contains(&o[1])
}

fn is_ula(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xfe00) == 0xfc00
}

fn ip_priority(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(v4) if v4.is_private() => 0,
        IpAddr::V4(v4) if is_cgnat(v4) => 1,
        IpAddr::V4(_) => 2,
        IpAddr::V6(v6) if is_ula(v6) => 3,
        IpAddr::V6(_) => 4,
    }
}

pub(crate) fn filter_and_sort_ips(raw: Vec<IpAddr>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut usable: Vec<IpAddr> = raw
        .into_iter()
        .filter(|&ip| is_usable_ip(ip) && seen.insert(ip))
        .collect();
    usable.sort_by_key(|&ip| (ip_priority(ip), ip.to_string()));
    usable.truncate(16);
    usable.into_iter().map(|ip| ip.to_string()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorts_private_ipv4_before_public_and_filters_loopback_link_local() {
        let ips = vec![
            "127.0.0.1".parse().unwrap(),
            "169.254.1.2".parse().unwrap(),
            "fe80::1".parse().unwrap(),
            "8.8.8.8".parse().unwrap(),
            "192.168.1.20".parse().unwrap(),
            "10.0.0.5".parse().unwrap(),
            "10.0.0.5".parse().unwrap(),
            "fd00::10".parse().unwrap(),
            "100.64.0.9".parse().unwrap(),
        ];
        let out = filter_and_sort_ips(ips);
        assert_eq!(
            out,
            vec![
                "10.0.0.5",
                "192.168.1.20",
                "100.64.0.9",
                "8.8.8.8",
                "fd00::10"
            ]
        );
    }

    #[test]
    fn os_arch_is_normalized() {
        let (os, arch) = system_os_arch();
        assert!(!os.is_empty());
        assert!(!arch.is_empty());
        assert_ne!(os, "macos");
        assert_ne!(arch, "x86_64");
        assert_ne!(arch, "aarch64");
    }
}
