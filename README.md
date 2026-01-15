# Staged Nmap Scanner with Auto-Tuning

An intelligent, staged Nmap wrapper that automatically adapts to network conditions using pre-scan calibration. Designed for efficient large-scale network reconnaissance with minimal false negatives.

## Key Features

### 🎯 4-Stage Scanning Process
1. **Stage 0 - Calibration**: Uses `nping` to measure network reliability (packet loss, RTT, jitter). A small sampled subset of targets is probed first to find real responders quickly.
2. **Stage 1 - Discovery**: Host discovery with safe defaults for internal networks (ARP + ICMP + TCP SYN; TCP ACK is only used on non-private targets)
3. **Stage 2 - Port Discovery**: Scans top 1000 ports + custom important ports (no duplicates)
4. **Stage 3 - Deep Enumeration**: Parallel version/script scanning (-sV -sC) on discovered open ports only

### 🧠 Auto-Tuning Intelligence
- **Network Classification**: Automatically categorizes networks as high/medium/low reliability
- **Dynamic Parameter Adjustment**: Sets optimal timing template (-T), max-rate, and RTT timeouts based on measured conditions
- **Packet Loss Awareness**: Adjusts aggressiveness based on observed packet loss and jitter
- **RTT-Based Timeouts**: Calculates initial-rtt-timeout and max-rtt-timeout using 2x and 4x measured RTT

### 🛡️ Discovery Fallback Logic
- **Automatic -Pn Detection**: If host discovery finds fewer than 1% of targets (configurable), assumes discovery is blocked and switches to -Pn mode
- **Force -Pn Option**: Manual override for networks known to block ICMP/probes

### 🚀 Performance Optimizations
- **Parallel Enumeration**: Stage 3 runs multiple Nmap instances in parallel (configurable with `-j`)
- **Smart Port Selection**: Focuses on 27 critical ports (SSH, HTTP, HTTPS, RDP, MySQL, MongoDB, Docker, etc.) plus top 1000
- **Efficient Targeting**: Only enumerates hosts with open ports, skipping dead hosts

### 🔧 Flexible Controls
- **Full Auto Mode**: Let the scanner decide everything (recommended)
- **Manual Override**: Force specific timing, rates, or timeouts when needed
- **Root/Non-Root Support**: Automatically uses -sS (SYN) if root, -sT (connect) otherwise

## Quick Start

### 1. Prepare Your Target List
```bash
echo "10.0.2.0/24" > targets.txt
# Supports: single IPs, CIDR notation, one per line
```

### 2. Run with Auto-Everything (Recommended)
```bash
sudo python3 staged_nmap.py -i targets.txt -o out_bigscan -j 8
```
> **Note**: `sudo` enables faster SYN scans (-sS). Without sudo, the script automatically falls back to connect scans (-sT).

**This will:**
- Test network reliability with nping
- Automatically tune scan parameters
- Discover live hosts
- Find open ports efficiently
- Deep scan only hosts with open ports

### 3. Force Conservative Mode for Restricted Networks
```bash
sudo python3 staged_nmap.py -i targets.txt -o out_bigscan -j 6 --force-pn
```
**Use when:** ICMP/probes are blocked, you know hosts are up but discovery fails

### 4. Manual Mode (Disable Auto-Tuning)
```bash
sudo python3 staged_nmap.py -i targets.txt -o out_bigscan -j 8 --no-autotune -T 3 --max-rate 200
```
**Use when:** You want full control over scan parameters

### 5. Monitor Progress (During Long Scans)
```bash
# Watch calibration results
tail -f out_bigscan/00_calibration.log

# Check which hosts are being enumerated
ls -lh out_bigscan/03_enum/

# View open ports found so far
cat out_bigscan/open_ports_summary.txt
```

## Output Structure

```
out_bigscan/
├── 00_calibration.log          # Nping test results & tuning decisions
├── 01_discovery.log/xml        # Host discovery output
├── 02_top.log/xml              # Top 1000 ports scan
├── 02_custom.log/xml           # Custom ports scan
├── 03_enum/                    # Per-host detailed scans
│   ├── 10.0.2.15.nmap/xml/gnmap
│   └── 10.0.2.100.nmap/xml/gnmap
├── live_hosts.txt              # Discovered or assumed live hosts
└── open_ports_summary.txt      # Quick reference: IP <-> open ports
```

## Advanced Options

```bash
# Calibration tuning
--calib-samples 10              # Test this many targets during calibration
--calib-min-responders 3        # Stop after N successful probes
--calib-count 10                # Probes per target

# Force specific parameters
-T 4                            # Force timing template (0-5)
--max-rate 500                  # Force max packets/sec
--max-retries 2                 # Force retransmission count
--initial-rtt-timeout 200ms     # Force initial RTT timeout
--max-rtt-timeout 800ms         # Force max RTT timeout

# Timeouts
--host-timeout 30m              # Per-host timeout (default: 30m)
--script-timeout 2m             # Per-NSE-script timeout (default: 2m)

# Parallelization
-j 12                           # Run 12 parallel Stage 3 scans
```

## Requirements

- Python 3.6+
- Nmap 7.x+
- Nping (bundled with Nmap)
- Root/sudo for SYN scans (optional but recommended)

## Important Notes

⚠️ **Authorization Required**: Only use on networks you own or have written permission to scan
📊 **Resource Usage**: Stage 3 spawns multiple Nmap processes; adjust `-j` based on CPU/RAM
🔍 **Custom Ports**: Edit `CUSTOM_PORTS` in the script to add your target-specific ports
⏱️ **Scan Duration**: Large networks can take hours; check logs for progress
🔎 **Discovery Probes**: Internal/private targets use ARP + ICMP + TCP SYN by default to avoid TCP ACK false positives; TCP ACK is only used for non-private targets.
⚡ **Calibration Sampling**: Calibration probes a small sampled subset (written to `00_calib_targets.txt`) and does a quick discovery on that list; if no responders are found, calibration may fall back to defaults.

## Troubleshooting

**"Discovery likely blocked"**: Normal on firewalled networks, scanner auto-switches to -Pn
**High packet loss detected**: Scanner will auto-tune to slower, more reliable settings
**Stage 3 hanging**: Check per-host logs in `03_enum/`, adjust `--host-timeout` if needed
**No open ports found**: Verify targets are reachable, consider `--force-pn`, check firewall rules
