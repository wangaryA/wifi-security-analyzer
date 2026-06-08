# WiFi Security Analyzer

A Windows-based Python tool that scans nearby WiFi networks and analyzes their security configuration. Built for educational demonstrations and security awareness content.

---

## What It Does

- Scans all visible WiFi networks in range
- Identifies security type for each network (WPA3, WPA2, WPA, WEP, Open)
- Assigns a risk rating to each network (CRITICAL, HIGH, MEDIUM, LOW)
- Shows signal strength, channel, and radio type
- Displays your currently connected network's full configuration
- Provides a plain English summary with defensive recommendations

---

## Risk Ratings

| Rating | Security Type | Why It Matters |
|---|---|---|
| CRITICAL | Open | No encryption, anyone can intercept traffic |
| CRITICAL | WEP | Broken protocol, crackable in minutes |
| HIGH | WPA | Outdated, vulnerable to dictionary attacks |
| MEDIUM | WPA2 | Standard but weak if password is short |
| LOW | WPA3 | Current best practice |

---

## Requirements

- Windows 10 or 11
- Python 3.x
- No extra packages needed -- uses built-in Windows `netsh` command

---

## Setup

```bash
# Clone the repo
git clone https://github.com/wangaryA/wifi-security-analyzer.git
cd wifi-security-analyzer
```

---

## Usage

```bash
# Basic scan
python wifi_scanner.py

# Verbose mode (shows BSSID and encryption details)
python wifi_scanner.py --verbose
```

---

## Example Output

```
  [!!!] xfinitywifi
        Security  : Open (Open)
        Signal    : [####------] 39%
        Channel   : 157  |  Radio: 802.11ax
        Risk      : CRITICAL -- No encryption -- anyone can intercept traffic

  [~]   HomeNetwork
        Security  : WPA2 (WPA2-Personal)
        Signal    : [########--] 82%
        Channel   : 6  |  Radio: 802.11ax
        Risk      : MEDIUM -- WPA2 is standard but vulnerable if weak password is used

  [+]   SecureHome
        Security  : WPA3 (WPA3-Personal)
        Signal    : [#########-] 91%
        Channel   : 36  |  Radio: 802.11ax
        Risk      : LOW -- WPA3 is current best practice

  SUMMARY
  CRITICAL : 1 network(s)
  MEDIUM   : 1 network(s)
  LOW      : 1 network(s)
```

---

## How To Stay Secure

1. Use WPA3 if your router supports it
2. Use a strong password (20+ characters, mixed)
3. Disable WPS -- it is brute forceable
4. Hide your SSID for an extra layer of obscurity
5. Use a guest network for IoT devices
6. Keep your router firmware updated

---

## Legal

For educational and authorized use only. Only scan networks you own or have explicit permission to test. The author is not responsible for misuse.

---

## Author

**Wangary** | [GoodStack YouTube](https://youtube.com/@GoodStack) | [Webgari](https://webgari.site) | Cybersecurity and Web Development
