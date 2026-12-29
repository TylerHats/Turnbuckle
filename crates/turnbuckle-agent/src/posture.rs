//! Endpoint Device Posture Collector across Windows, Linux, and macOS.

use chrono::Utc;
use std::process::Command;
use sysinfo::System;
use turnbuckle_proto::PostureReport;

pub fn collect_posture_report() -> PostureReport {
    let os = std::env::consts::OS.to_string();
    let os_version = System::long_os_version().unwrap_or_else(|_| os.clone());
    let kernel_version = System::kernel_version().ok();

    let mut procs: Vec<String> = match System::new_all() {
        Ok(mut sys) => {
            sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
            sys.processes()
                .values()
                .map(|p| p.name().to_string_lossy().to_string())
                .collect()
        }
        Err(_) => Vec::new(),
    };
    procs.sort();
    procs.dedup();
    procs.truncate(1024);

    let windows_build = detect_windows_build();
    let disk_encrypted = detect_disk_encryption();
    let firewall_enabled = detect_firewall();
    let domain_or_mdm_joined = detect_domain_join();

    PostureReport {
        os,
        os_version,
        kernel_version,
        windows_build,
        disk_encrypted,
        firewall_enabled,
        domain_or_mdm_joined,
        running_processes: procs,
        reported_at: Utc::now(),
    }
}

fn detect_windows_build() -> Option<u32> {
    #[cfg(target_os = "windows")]
    {
        let out = Command::new("cmd")
            .args(["/C", "ver"])
            .output()
            .ok()?;
        let txt = String::from_utf8_lossy(&out.stdout);
        // Extract e.g. 22631 from "Microsoft Windows [Version 10.0.22631.4317]"
        let ver_part = txt.split("10.0.").nth(1)?;
        let build_str = ver_part.split('.').next()?;
        return build_str.trim().parse::<u32>().ok();
    }
    #[cfg(not(target_os = "windows"))]
    None
}

fn detect_disk_encryption() -> Option<bool> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = Command::new("lsblk").args(["-no", "TYPE"]).output() {
            let txt = String::from_utf8_lossy(&out.stdout);
            return Some(txt.lines().any(|l| l.trim() == "crypt"));
        }
        None
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(out) = Command::new("manage-bde").args(["-status", "C:"]).output() {
            let txt = String::from_utf8_lossy(&out.stdout);
            return Some(txt.contains("Protection On") || txt.contains("Fully Encrypted"));
        }
        None
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("fdesetup").arg("status").output() {
            let txt = String::from_utf8_lossy(&out.stdout);
            return Some(txt.contains("FileVault is On"));
        }
        None
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    None
}

fn detect_firewall() -> Option<bool> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = Command::new("ufw").arg("status").output() {
            let txt = String::from_utf8_lossy(&out.stdout);
            if txt.contains("Status: active") {
                return Some(true);
            }
        }
        if let Ok(out) = Command::new("systemctl").args(["is-active", "firewalld"]).output() {
            if String::from_utf8_lossy(&out.stdout).trim() == "active" {
                return Some(true);
            }
        }
        if let Ok(out) = Command::new("systemctl").args(["is-active", "nftables"]).output() {
            if String::from_utf8_lossy(&out.stdout).trim() == "active" {
                return Some(true);
            }
        }
        if let Ok(out) = Command::new("nft").args(["list", "ruleset"]).output() {
            if out.status.success() && !String::from_utf8_lossy(&out.stdout).trim().is_empty() {
                return Some(true);
            }
        }
        Some(false)
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(out) = Command::new("netsh")
            .args(["advfirewall", "show", "allprofiles", "state"])
            .output()
        {
            let txt = String::from_utf8_lossy(&out.stdout);
            return Some(txt.contains("ON"));
        }
        None
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("/usr/libexec/ApplicationFirewall/socketfilterfw")
            .arg("--getglobalstate")
            .output()
        {
            return Some(String::from_utf8_lossy(&out.stdout).contains("enabled"));
        }
        None
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    None
}

fn detect_domain_join() -> Option<bool> {
    #[cfg(target_os = "windows")]
    {
        if let Ok(out) = Command::new("dsregcmd").arg("/status").output() {
            let txt = String::from_utf8_lossy(&out.stdout);
            return Some(txt.contains("AzureAdJoined : YES") || txt.contains("DomainJoined : YES"));
        }
        None
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = Command::new("realm").arg("list").output() {
            return Some(!String::from_utf8_lossy(&out.stdout).trim().is_empty());
        }
        Some(false)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    None
}
