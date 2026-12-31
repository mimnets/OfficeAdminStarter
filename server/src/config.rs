use std::{net::IpAddr, path::PathBuf};

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The address PCs and the browser use. It goes into the certificate and the client zip.
    pub public_ip: IpAddr,
    #[serde(default = "default_port")]
    pub port: u16,
    pub data_dir: PathBuf,
    /// Networks that may connect, for example the office LAN and the VPN.
    pub allowed_networks: Vec<String>,
    /// Shown times are UTC plus this many minutes. Bangladesh is 360.
    #[serde(default = "default_offset")]
    pub utc_offset_minutes: i32,
    #[serde(default)]
    pub thresholds: Thresholds,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Thresholds {
    pub disk_warning_percent: f64,
    pub disk_critical_percent: f64,
    pub disk_critical_gb: f64,
    /// The GB rule is skipped for drives smaller than this, such as recovery partitions.
    pub disk_gb_rule_min_size_gb: f64,
    pub threat_recent_days: i64,
    pub signature_warning_days: i64,
    pub signature_critical_days: i64,
    pub stale_report_days: i64,
    pub keep_reports_days: i64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            disk_warning_percent: 15.0,
            disk_critical_percent: 5.0,
            disk_critical_gb: 5.0,
            disk_gb_rule_min_size_gb: 32.0,
            threat_recent_days: 30,
            signature_warning_days: 3,
            signature_critical_days: 14,
            stale_report_days: 10,
            keep_reports_days: 180,
        }
    }
}

fn default_port() -> u16 {
    8443
}
fn default_offset() -> i32 {
    360
}

impl Config {
    pub fn load(path: &str) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
        Self::parse(&text).map_err(|e| format!("{path}: {e}"))
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let c: Self = toml::from_str(text).map_err(|e| e.to_string())?;
        if c.allowed_networks.is_empty() {
            return Err("allowed_networks is empty, so nobody could connect".into());
        }
        for n in &c.allowed_networks {
            parse_cidr(n).ok_or_else(|| format!("allowed_networks: \"{n}\" is not like 192.168.0.0/24"))?;
        }
        Ok(c)
    }

    pub fn origin(&self) -> String {
        match (self.public_ip, self.port) {
            (IpAddr::V4(ip), 443) => format!("https://{ip}"),
            (IpAddr::V4(ip), p) => format!("https://{ip}:{p}"),
            (IpAddr::V6(ip), 443) => format!("https://[{ip}]"),
            (IpAddr::V6(ip), p) => format!("https://[{ip}]:{p}"),
        }
    }

    pub fn allows(&self, ip: IpAddr) -> bool {
        self.allowed_networks
            .iter()
            .filter_map(|n| parse_cidr(n))
            .any(|(net, bits)| match (net, ip) {
                (IpAddr::V4(n), IpAddr::V4(i)) => {
                    let shift = 32 - u32::from(bits);
                    (u64::from(u32::from(n)) >> shift) == (u64::from(u32::from(i)) >> shift)
                }
                (IpAddr::V6(n), IpAddr::V6(i)) => {
                    let mask = u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0);
                    u128::from(n) & mask == u128::from(i) & mask
                }
                _ => false,
            })
    }
}

fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let (ip, bits) = s.split_once('/')?;
    let ip: IpAddr = ip.trim().parse().ok()?;
    let bits: u8 = bits.trim().parse().ok()?;
    (bits <= if ip.is_ipv4() { 32 } else { 128 }).then_some((ip, bits))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(nets: &str) -> Result<Config, String> {
        Config::parse(&format!(
            "public_ip = \"192.168.0.50\"\ndata_dir = \"x\"\nallowed_networks = {nets}"
        ))
    }

    #[test]
    fn network_check() {
        let c = cfg(r#"["192.168.0.0/24", "10.8.0.0/16"]"#).unwrap();
        assert!(c.allows("192.168.0.7".parse().unwrap()));
        assert!(c.allows("10.8.200.1".parse().unwrap()));
        assert!(!c.allows("192.168.1.7".parse().unwrap()));
        assert!(!c.allows("8.8.8.8".parse().unwrap()));
        assert!(!c.allows("fe80::1".parse().unwrap()));
        assert_eq!(c.origin(), "https://192.168.0.50:8443");
    }

    #[test]
    fn bad_networks_are_refused() {
        assert!(cfg("[]").is_err());
        assert!(cfg(r#"["192.168.0.0"]"#).is_err());
        assert!(cfg(r#"["192.168.0.0/33"]"#).is_err());
        assert!(cfg(r#"["0.0.0.0/0"]"#).unwrap().allows("8.8.8.8".parse().unwrap()));
    }
}
