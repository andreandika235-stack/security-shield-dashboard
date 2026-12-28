# Security & System Shield (Revan Local Hub)

![Tauri Rust CI](https://github.com/andreandika235-stack/security-shield-dashboard/actions/workflows/ci.yml/badge.svg)

Aplikasi desktop native ringan (~5 MB) berbasis **Rust + Tauri v2** dengan antarmuka **Dark Glass-Neumorphism** untuk memantau keamanan, efisiensi RAM, pencarian instan catatan riset, dan menjalankan AI lokal secara offline.

## Fitur Utama
- **Telemetri Native Real-Time**: CPU, RAM, dan kapasitas SSD `C:`.
- **RAM & Process Trimmer (1-Klik)**: Membersihkan proses latar belakang pengganggu & memangkas *working set* RAM (`EmptyWorkingSet`).
- **Proteksi, BleachBit & SMART**: Status Microsoft Defender, Firewall Public, Hermes Agent `v1.1.1`, pembersih jejak terintegrasi **BleachBit**, dan pengecekan NVMe SMART (*Hybrid Mode*).
- **Pencarian Instan & Ringkasan Jurnal**: Pencarian milidetik ke **Obsidian Vault** (`ripgrep`) dan peringkas PDF jurnal 1-klik ke Obsidian.
- **AI Lokal Offline (`async` non-blocking)**: Terintegrasi langsung dengan **Ollama (`qwen2.5:1.5b` & `qwen3.5:4b`)** tanpa kuota cloud.
- **Pintas Kerja & Privasi**: Akses cepat ke Obsidian, Zotero, Mullvad Browser, Tor Browser, dan kurasi Jurnal PDF.

## Build
```bash
cd src-tauri
cargo build --release
```
