# Security & System Shield (Revan Local Hub)

Aplikasi desktop native ringan (~5 MB) berbasis **Rust + Tauri v2** dengan antarmuka **Dark Glass-Neumorphism** untuk memantau keamanan, efisiensi RAM, dan menjalankan AI lokal secara offline.

## Fitur Utama
- **Telemetri Native Real-Time**: CPU, RAM, dan kapasitas SSD `C:`.
- **RAM & Process Trimmer (1-Klik)**: Membersihkan proses latar belakang pengganggu & memangkas *working set* RAM (`EmptyWorkingSet`).
- **Proteksi & SMART**: Status Microsoft Defender, Firewall Public, log Gatekeeper, dan pengecekan NVMe SMART (*Hybrid Mode*).
- **AI Lokal Offline**: Terintegrasi langsung dengan **Ollama (`qwen2.5:1.5b`)** tanpa kuota cloud.
- **Pintas Kerja & Privasi**: Akses cepat ke Obsidian, Zotero, Mullvad Browser, Tor Browser, dan kurasi Jurnal PDF.

## Build
```bash
cd src-tauri
cargo build --release
```
