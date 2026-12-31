//! Builds the zip the owner uploads to a PC through MeshCentral.

use std::io::{Cursor, Write};

use serde_json::json;
use zip::{ZipWriter, write::SimpleFileOptions};

pub const FILES: &[(&str, &str)] = &[
    ("Install-OfficeAdminStarter.ps1", include_str!("../../client/Install-OfficeAdminStarter.ps1")),
    ("Uninstall-OfficeAdminStarter.ps1", include_str!("../../client/Uninstall-OfficeAdminStarter.ps1")),
    ("Invoke-OfficeAdminStarter.ps1", include_str!("../../client/Invoke-OfficeAdminStarter.ps1")),
    ("Repair-UsbDrive.ps1", include_str!("../../client/Repair-UsbDrive.ps1")),
    ("OfficeAdminStarter.Common.ps1", include_str!("../../client/OfficeAdminStarter.Common.ps1")),
    ("checks/sec.defender.realtime.ps1", include_str!("../../client/checks/sec.defender.realtime.ps1")),
    ("checks/sec.defender.threats.ps1", include_str!("../../client/checks/sec.defender.threats.ps1")),
    ("checks/sec.defender.exclusions.ps1", include_str!("../../client/checks/sec.defender.exclusions.ps1")),
    ("checks/_shared.ps1", include_str!("../../client/checks/_shared.ps1")),
    ("checks/sec.defender.signatures.ps1", include_str!("../../client/checks/sec.defender.signatures.ps1")),
    ("checks/sec.shortcut_worm.ps1", include_str!("../../client/checks/sec.shortcut_worm.ps1")),
    ("checks/sec.startup.tasks.ps1", include_str!("../../client/checks/sec.startup.tasks.ps1")),
    ("checks/sec.startup.registry.ps1", include_str!("../../client/checks/sec.startup.registry.ps1")),
    ("checks/sec.startup.folders.ps1", include_str!("../../client/checks/sec.startup.folders.ps1")),
    ("checks/sec.files.scripts.ps1", include_str!("../../client/checks/sec.files.scripts.ps1")),
    ("checks/sec.remote_tools.ps1", include_str!("../../client/checks/sec.remote_tools.ps1")),
    ("checks/sec.admins.ps1", include_str!("../../client/checks/sec.admins.ps1")),
    ("checks/sec.hardening.ps1", include_str!("../../client/checks/sec.hardening.ps1")),
    ("checks/sys.disk_space.ps1", include_str!("../../client/checks/sys.disk_space.ps1")),
];

pub fn build(server_url: &str, cert_sha256: &str, token: &str) -> Result<Vec<u8>, String> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default();
    let enrol = json!({ "server_url": server_url, "cert_sha256": cert_sha256, "token": token }).to_string();
    let mut add = |name: &str, text: &str| -> Result<(), String> {
        zip.start_file(name, options).map_err(|e| e.to_string())?;
        zip.write_all(text.as_bytes()).map_err(|e| e.to_string())
    };
    for (name, text) in FILES {
        // Windows line endings, whatever git did to the files.
        add(name, &text.replace("\r\n", "\n").replace('\n', "\r\n"))?;
    }
    add("enrol.json", &enrol)?;
    Ok(zip.finish().map_err(|e| e.to_string())?.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn zip_holds_everything_in_ascii() {
        for (name, text) in FILES {
            assert!(text.is_ascii(), "{name} must be ASCII");
        }
        let data = build("https://192.168.0.50:8443", "ab", "secret").unwrap();
        let mut z = zip::ZipArchive::new(Cursor::new(data)).unwrap();
        assert_eq!(z.len(), FILES.len() + 1);
        let mut s = String::new();
        z.by_name("enrol.json").unwrap().read_to_string(&mut s).unwrap();
        assert!(s.contains("secret"));
        s.clear();
        z.by_name("Invoke-OfficeAdminStarter.ps1").unwrap().read_to_string(&mut s).unwrap();
        assert_eq!(s.matches('\n').count(), s.matches("\r\n").count());
    }
}
