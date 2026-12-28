#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::Serialize;
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use sysinfo::{Disks, System};

const CREATE_NO_WINDOW: u32 = 0x08000000;

#[derive(Serialize)]
struct SystemMetrics {
    cpu_usage: f32,
    mem_used_gb: f64,
    mem_total_gb: f64,
    mem_percent: f64,
    disk_free_gb: f64,
    disk_total_gb: f64,
    disk_percent: f64,
    hostname: String,
    uptime_hours: f64,
}

#[derive(Serialize)]
struct SecurityStatus {
    defender_active: bool,
    realtime_active: bool,
    firewall_public_block: bool,
    hermes_active: bool,
    backup_exists: bool,
    backup_last_modified: String,
    smart_cached: String,
    recent_logs: Vec<String>,
}

#[tauri::command]
fn get_system_metrics() -> SystemMetrics {
    let mut sys = System::new_all();
    sys.refresh_cpu_usage();
    std::thread::sleep(std::time::Duration::from_millis(120));
    sys.refresh_cpu_usage();
    sys.refresh_memory();

    let cpu_usage = sys.global_cpu_usage();
    let mem_total_gb = sys.total_memory() as f64 / 1_073_741_824.0;
    let mem_used_gb = sys.used_memory() as f64 / 1_073_741_824.0;
    let mem_percent = if mem_total_gb > 0.0 {
        (mem_used_gb / mem_total_gb) * 100.0
    } else {
        0.0
    };

    let disks = Disks::new_with_refreshed_list();
    let mut disk_total_gb = 0.0;
    let mut disk_free_gb = 0.0;
    for disk in disks.list() {
        if disk.mount_point().to_string_lossy().starts_with("C:") {
            disk_total_gb = disk.total_space() as f64 / 1_073_741_824.0;
            disk_free_gb = disk.available_space() as f64 / 1_073_741_824.0;
            break;
        }
    }
    let disk_percent = if disk_total_gb > 0.0 {
        ((disk_total_gb - disk_free_gb) / disk_total_gb) * 100.0
    } else {
        0.0
    };

    SystemMetrics {
        cpu_usage: (cpu_usage * 10.0).round() / 10.0,
        mem_used_gb: (mem_used_gb * 100.0).round() / 100.0,
        mem_total_gb: (mem_total_gb * 100.0).round() / 100.0,
        mem_percent: (mem_percent * 10.0).round() / 10.0,
        disk_free_gb: (disk_free_gb * 100.0).round() / 100.0,
        disk_total_gb: (disk_total_gb * 100.0).round() / 100.0,
        disk_percent: (disk_percent * 10.0).round() / 10.0,
        hostname: System::host_name().unwrap_or_else(|| "Windows-PC".into()),
        uptime_hours: ((System::uptime() as f64 / 3600.0) * 10.0).round() / 10.0,
    }
}

#[tauri::command]
fn get_security_status() -> SecurityStatus {
    let ps_script = r#"
        $mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
        $fw = Get-NetFirewallProfile -Name Public -ErrorAction SilentlyContinue
        $bdir = 'C:\LocalBackup'
        $bexists = Test-Path $bdir
        $blast = if ($bexists) { (Get-Item $bdir).LastWriteTime.ToString('yyyy-MM-dd HH:mm') } else { 'Belum ada' }
        "$($mp.AntivirusEnabled)|$($mp.RealTimeProtectionEnabled)|$($fw.Enabled -and $fw.DefaultInboundAction -eq 'Block')|$bexists|$blast"
    "#;

    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", ps_script])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    let mut defender_active = false;
    let mut realtime_active = false;
    let mut firewall_public_block = false;
    let mut backup_exists = false;
    let mut backup_last_modified = "Tidak diketahui".to_string();

    if let Ok(out) = output {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let parts: Vec<&str> = s.split('|').collect();
        if parts.len() >= 5 {
            defender_active = parts[0].eq_ignore_ascii_case("true");
            realtime_active = parts[1].eq_ignore_ascii_case("true");
            firewall_public_block = parts[2].eq_ignore_ascii_case("true");
            backup_exists = parts[3].eq_ignore_ascii_case("true");
            backup_last_modified = parts[4].to_string();
        }
    }

    let logs_dir = Path::new(r"C:\Users\revan\Documents\SecurityLogs");
    let smart_path = logs_dir.join("smart_check.txt");
    let smart_cached = fs::read_to_string(&smart_path)
        .unwrap_or_else(|_| "Belum ada data SMART. Klik tombol 'Cek SMART (Sidik Jari)'.".into());

    let mut recent_logs = Vec::new();
    if let Ok(entries) = fs::read_dir(logs_dir) {
        let mut files: Vec<_> = entries.filter_map(|e| e.ok()).collect();
        files.sort_by_key(|e| e.metadata().and_then(|m| m.modified()).ok());
        files.reverse();
        for entry in files.into_iter().take(6) {
            let name = entry.file_name().to_string_lossy().to_string();
            if name == "smart_check.txt" {
                continue;
            }
            if let Ok(content) = fs::read_to_string(entry.path()) {
                let first_line = content.lines().next().unwrap_or("(kosong)");
                recent_logs.push(format!("{}: {}", name, first_line));
            }
        }
    }
    if recent_logs.is_empty() {
        recent_logs.push("Belum ada log OpenSource Gatekeeper.".into());
    }

    let sys = System::new_all();
    let hermes_active = sys
        .processes()
        .values()
        .any(|p| p.name().to_string_lossy().to_lowercase().contains("hermes"));

    SecurityStatus {
        defender_active,
        realtime_active,
        firewall_public_block,
        hermes_active,
        backup_exists,
        backup_last_modified,
        smart_cached,
        recent_logs,
    }
}

#[tauri::command]
fn launch_app(app: String) -> Result<String, String> {
    let userprofile = std::env::var("USERPROFILE").unwrap_or_default();
    let localappdata = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let target = match app.as_str() {
        "obsidian" => format!(r"{}\Programs\obsidian\Obsidian.exe", localappdata),
        "zotero" => r"C:\Program Files\Zotero\zotero.exe".to_string(),
        "jasp" => r"C:\Program Files\JASP\JASP.exe".to_string(),
        "mullvad" => format!(r"{}\Mullvad\MullvadBrowser\Release\mullvadbrowser.exe", localappdata),
        "tor" => format!(r"{}\Desktop\Tor Browser\Browser\firefox.exe", userprofile),
        "brave" => r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe".to_string(),
        _ => return Err("Aplikasi tidak dikenal.".into()),
    };
    if !Path::new(&target).exists() {
        return Err(format!("File tidak ditemukan di {}", target));
    }
    Command::new(&target)
        .spawn()
        .map_err(|e| e.to_string())?;
    Ok(format!("Membuka {}...", app))
}

#[tauri::command]
fn run_local_backup() -> Result<String, String> {
    let script = r"C:\Users\revan\Documents\SecurityShield\AutoBackup-Local.ps1";
    if !Path::new(script).exists() {
        return Err("Skrip AutoBackup-Local.ps1 tidak ditemukan.".into());
    }
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| e.to_string())?;

    if out.status.success() {
        Ok("Backup lokal ke C:\\LocalBackup selesai!".into())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

#[tauri::command]
fn run_smart_check() -> Result<String, String> {
    let cmd = r#"
        $out = 'C:\Users\revan\Documents\SecurityLogs\smart_check.txt'
        $inner = "Get-PhysicalDisk | Select-Object FriendlyName,HealthStatus,OperationalStatus | Out-String | Set-Content '$out'; Get-PhysicalDisk | Get-StorageReliabilityCounter | Select-Object Temperature,Wear,ReadErrorsTotal,WriteErrorsTotal | Out-String | Add-Content '$out'"
        $p = Start-Process powershell.exe -Verb RunAs -WindowStyle Hidden -ArgumentList '-NoProfile','-Command',$inner -PassThru
        if (-not $p.WaitForExit(30000)) { throw 'Timeout menunggu konfirmasi UAC/Sidik Jari (30 detik).' }
        Get-Content $out -Raw
    "#;

    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", cmd])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| e.to_string())?;

    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

#[tauri::command]
fn clear_local_traces() -> Result<String, String> {
    let ps = r#"
        $removed = 0
        $targets = @("$env:TEMP\*", "$env:APPDATA\Microsoft\Windows\Recent\*")
        foreach ($t in $targets) {
            Get-Item $t -ErrorAction SilentlyContinue | ForEach-Object {
                try { Remove-Item $_.FullName -Recurse -Force -ErrorAction Stop; $removed++ } catch {}
            }
        }
        ipconfig /flushdns | Out-Null
        Set-Clipboard -Value $null -ErrorAction SilentlyContinue
        $bb = "C:\Program Files (x86)\BleachBit\bleachbit_console.exe"
        if (-not (Test-Path $bb)) { $bb = "C:\Program Files\BleachBit\bleachbit_console.exe" }
        if (Test-Path $bb) { & $bb --clean system.tmp system.logs 2>$null | Out-Null }
        "Jejak lokal + BleachBit dibersihkan ($removed item temp/recent, DNS cache & clipboard dikosongkan)."
    "#;
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

#[tauri::command]
async fn ask_local_ai(prompt: String, model: Option<String>) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let m = model.unwrap_or_else(|| "qwen2.5:1.5b".to_string());
        let ps = format!(
            r#"$body = @{{ model = '{}'; prompt = '{}'; stream = $false }} | ConvertTo-Json; $r = Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/generate' -Method Post -Body $body -ContentType 'application/json' -TimeoutSec 120; $r.response"#,
            m.replace("'", "''"),
            prompt.replace("'", "''")
        );
        let out = Command::new("powershell.exe")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
        } else {
            Err("Pastikan Ollama berjalan. ".to_string() + String::from_utf8_lossy(&out.stderr).trim())
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

fn augmented_path() -> String {
    let up = std::env::var("USERPROFILE").unwrap_or_default();
    let la = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let cur = std::env::var("PATH").unwrap_or_default();
    format!(r"{}\.cargo\bin;{}\Microsoft\WinGet\Links;{}\.local\bin;{}", up, la, up, cur)
}

#[tauri::command]
fn list_journals() -> String {
    let out = Command::new("revan-cli")
        .arg("journals")
        .env("PATH", augmented_path())
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    match out {
        Ok(o) => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        Err(e) => format!("Gagal menjalankan revan-cli: {}", e),
    }
}

#[tauri::command]
fn trim_ram_processes() -> Result<String, String> {
    let ps = r#"
        $targets = @('CrossDeviceService','CompatTelRunner','OneDrive','PowerToys','PowerToys.MouseWithoutBorders','PowerToys.MouseWithoutBordersHelper','Widgets','WidgetService')
        $stopped = @()
        foreach ($t in $targets) {
            $p = Get-Process -Name $t -ErrorAction SilentlyContinue
            if ($p) {
                try { $p | Stop-Process -Force -ErrorAction Stop; $stopped += $t } catch {}
            }
        }
        Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public class MemTrim { [DllImport("psapi.dll")] public static extern bool EmptyWorkingSet(IntPtr hwProc); }' -ErrorAction SilentlyContinue
        $trimmed = 0
        Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
            try { if ([MemTrim]::EmptyWorkingSet($_.Handle)) { $trimmed++ } } catch {}
        }
        if ($stopped.Count -gt 0) { "Dihentikan: $($stopped -join ', ') • $trimmed proses diringankan RAM-nya." }
        else { "$trimmed proses diringankan RAM-nya (target pengganggu sudah bersih)." }
    "#;
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[tauri::command]
async fn summarize_latest_journal() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let out = Command::new("revan-cli")
            .arg("summarize")
            .env("PATH", augmented_path())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Gagal menjalankan revan-cli: {}", e))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn search_vault(query: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let q = query.trim().to_string();
        if q.is_empty() {
            return Ok("Masukkan kata kunci pencarian.".into());
        }
        let vault = r"C:\Users\revan\Documents\Obsidian Vault";
        let out = Command::new("rg")
            .args(["-i", "--max-count", "2", "--no-heading", "-n", &q, vault])
            .env("PATH", augmented_path())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Pastikan ripgrep (rg) terpasang: {}", e))?;
        let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if text.is_empty() {
            Ok(format!("Tidak ditemukan hasil untuk '{}'.", q))
        } else {
            Ok(text.lines().take(25).collect::<Vec<_>>().join("\n"))
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            get_system_metrics,
            get_security_status,
            run_local_backup,
            run_smart_check,
            launch_app,
            clear_local_traces,
            ask_local_ai,
            list_journals,
            trim_ram_processes,
            summarize_latest_journal,
            search_vault
        ])
        .run(tauri::generate_context!())
        .expect("error while running Security Shield Dashboard");
}
