# Chonkster

**Chonkster** is a modular exfiltration toolkit that hides data channels in DNS, NTP, and ICMP protocols—fully encrypted, optionally compressed, and easily extensible. Perfect for red teams, security researchers, or anyone wanting to sneak data through standard network traffic.

---

## 🚀 Features

- **Multi-Protocol**: DNS, NTP, ICMP handlers all in one suite
- **AES-GCM Encryption**: End-to-end encryption with optional key per protocol (falls back to a master key)
- **Optional Compression**: Zlib compression to reduce payload size
- **Helpers**: Auto-generate OS-specific download/upload stubs for DNS
- **Pluggable Architecture**: Add new protocol handlers by dropping in a new `protocols/*.py`
- **Rolling Log Files**: Logs captured in `logs/current.log`, auto-rotate at 1 MB (keep 000–999)
- **Debug Mode**: Enable verbose per-packet tracing in the config

---

## 📦 Installation

1. **Clone the repo**
   ```bash
   git clone https://github.com/yourusername/chonkster.git
   cd chonkster
