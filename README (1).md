# Network Traffic Monitor & Lab Test Suite

> ⚠️ **CRITICAL — READ BEFORE RUNNING ANYTHING**  
> This repository contains defensive code (a network monitor / auto-blocker) **and offensive test scripts provided by the repository owner for lab testing only**.  
> **Do NOT** run the offensive scripts anywhere except a private, isolated, and authorized lab environment you control. Misuse may be illegal and harmful. The author and maintainers are NOT responsible for misuse.

## One-line summary
A simple Scapy-based packet monitor that can detect a Nimda-like signature and block high-rate sources with `iptables`, plus example test scripts for isolated lab validation.


## Repository layout

```bash
├── firewall.py         # Defensive script (sniffs, detects, blocks via iptables)
├── whitelist.txt       # Optional: one allowed IP per line
├── blacklist.txt       # Optional: one always-block IP per line
├── README.md           # Local instructions + safety checklist (keep attack/ private)
├── logs/               # Log files created by firewall.py (add to .gitignore)
├── attack/             # FOR-LAB-USE-ONLY (keep private)
│ ├── nimda_test.py     # Offensive test: single Nimda-like HTTP GET payload (provided)
│ ├──dos_flood.py       # Offensive test: simple packet flood script (provided)
│ └──dos-test.py        # Optional test scripts or experiments
├── Test(Eg_Learning)/  # Optional test scripts or experiments
│  ├── firewalltest.py
│  └── firewalltest2.py
```

> **Important:** If you publish this repo publicly, remove or exclude `attack/` before pushing and keep only the defensive code or a sanitized test suite.

---

## Purpose

**firewall.py** — A Python-based monitor that:
- Sniffs IP packets on a configured interface (uses `scapy`).
- Detects a simple Nimda-like signature in TCP payloads (literal substring match).
- Tracks packets per source IP and blocks IPs that exceed a configurable packets-per-second threshold by inserting `iptables` DROP rules.
- Supports `whitelist.txt` / `blacklist.txt`.
- Writes timestamped logs to `logs/`.

**attack/** — Contains offensive test scripts (provided as-is). These are included only for controlled lab validation and are **not** modified or improved by this repository.

---

## Safety & legal (MUST READ)

- **Only run offensive scripts in an isolated lab** (host-only or internal virtual network with **no internet** and no other production devices).
- **Snapshot/backup VMs** before testing so you can revert any changes.
- **Never** run offensive test scripts against production networks or systems you do not own or are not authorized to test.
- Keep `attack/` private or in a separate private repository. Add a `FOR-LAB-USE-ONLY` marker file to that folder.
- If you share the repo, clearly warn collaborators and restrict access.

---

## Requirements

### Firewall VM (Ubuntu recommended)
- Python 3.x
- `scapy` — `pip3 install scapy`
- `iptables` (native on most Linux distros)
- Root privileges to run the firewall script (it edits `iptables`)

### Attacker VM (Kali or other)
- Python 3.x
- `scapy` (if running the provided attack scripts)
- Root privileges on the attacker VM to send crafted packets

---

## Configuration (edit `firewall.py`)

- `INTERFACE` — network interface to sniff (e.g., `enp0s3`, `eth0`, `wlan0`)
- `THRESHOLD` — allowed packets per second before blocking
- `BLOCK_TIME` — interval (seconds) over which packet counts are measured
- `whitelist.txt` / `blacklist.txt` — one IP per line. Whitelist IPs are always allowed; blacklist IPs will be blocked when seen.

---

## How to run

### Defensive (firewall)
```bash
# on the firewall VM
sudo python3 firewall.py
```
You will see console output of packet counts and blocking events. Logs are written under logs/ with filenames like log_YYYY-MM-DD_HH-MM-SS.txt.

## Offensive (test scripts) — ONLY IN ISOLATED LAB

**Important:** Replace placeholder IPs inside the attack scripts with the firewall VM's private IP before running.
```bash
# on the attacker VM (inside isolated VM network)
cd attack

# Nimda-like single packet test (non-exploitative payload string)
sudo python3 nimda_test.py

# Short flood test (use small DURATION and confirm isolated network)
sudo python3 dos_flood.py
```

## Recommended safe alternatives for testing

If you prefer not to use the offensive scripts, use these safe tools inside your isolated lab:

**iperf3 (generate high-rate benign traffic):**
```bash
# On firewall VM
iperf3 -s

# On attacker VM
iperf3 -c <firewall-ip> -u -b 100M

```
**curl loop (many HTTP requests):**
```bash
for i in {1..1000}; do curl -s http://<firewall-ip>/ >/dev/null & done
```
**netcat to simulate the Nimda-like GET without exploit code:**
```bash
printf 'GET /scripts/root.exe HTTP/1.1\r\nHost: example\r\n\r\n' | nc -w1 <firewall-ip> 80
```

## Logging & inspection

**Logs:** logs/log_YYYY-MM-DD_HH-MM-SS.txt — each blocking event is appended to a timestamped log file.

**Inspect iptables rules:**
```bash
sudo iptables -L INPUT -n --line-numbers
```
**Remove a rule by line number:**
```bash
sudo iptables -D INPUT <line-number>
```

## Cleanup & recovery

**Remove all iptables rules (dangerous — restores firewall to default):**
```bash
sudo iptables -F
```
**Remove DROP rules for a specific IP:**

**List rules with numbers:** sudo iptables -L INPUT -n --line-numbers

**Delete specific rule(s) by number:** sudo iptables -D INPUT <line-number>

If anything goes wrong, revert the VM snapshot.

## Security & repo hygiene recommendations

Place attack/ in a private repository or encrypt it. Consider adding a big red FOR-LAB-USE-ONLY marker file.

Add logs/ to .gitignore unless you intentionally want logs versioned.

Consider storing blacklist/whitelist in a secure location if they contain sensitive network info.

**Suggested .gitignore snippet:**
```bash
logs/
*.pyc
__pycache__/
attack/  # optionally keep attack folder out of public repo
```
## Limitations & suggested defensive improvements

The Nimda detection is a literal substring match — can produce false positives/negatives.

Uses os.system("iptables ...") which is workable but brittle. Consider using python-iptables for safer programmatic control.

Blocks are permanent for the running session; consider adding timed unblocks or TTL-based rules.

Packet counting resets every BLOCK_TIME seconds; tune to your traffic patterns.

Consider switching to a BPF filter (e.g., tcp port 80) to reduce overhead.

## License & disclaimer

This project is intended for educational and defensive lab use only. Choose an appropriate license (MIT recommended for permissive sharing), but be mindful of legal and ethical responsibilities. By using the offensive test scripts you are explicitly acknowledging you will run them only in authorized environments.

## Credits & Inspiration

This project was inspired by **Faanross** and **George K Saji**
