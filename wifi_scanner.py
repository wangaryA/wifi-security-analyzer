#!/usr/bin/env python3
"""
wifi_scanner.py -- WiFi Network Security Analyzer
Author: Wangary / GoodStack

Scans nearby WiFi networks and analyzes their security configuration.
Built for educational demonstrations on YOUR OWN network only.

Usage:
    python wifi_scanner.py
    python wifi_scanner.py --verbose

Dependencies:
    No extra installs needed on Windows -- uses built-in netsh commands.
"""

import subprocess
import re
import argparse
from datetime import datetime


# Security ratings
SECURITY_RATINGS = {
    "Open":    ("CRITICAL", "No encryption -- anyone can intercept traffic"),
    "WEP":     ("CRITICAL", "WEP is broken and crackable in minutes"),
    "WPA":     ("HIGH",     "WPA is outdated and vulnerable to dictionary attacks"),
    "WPA2":    ("MEDIUM",   "WPA2 is standard but vulnerable if weak password is used"),
    "WPA3":    ("LOW",      "WPA3 is current best practice"),
    "WPA2/WPA3": ("LOW",   "Mixed mode WPA2/WPA3 is secure"),
    "Unknown": ("UNKNOWN",  "Could not determine security type"),
}

RISK_COLORS = {
    "CRITICAL": "[!!!]",
    "HIGH":     "[!]  ",
    "MEDIUM":   "[~]  ",
    "LOW":      "[+]  ",
    "UNKNOWN":  "[?]  ",
}


def print_banner():
    print(r"""
  _      _____ ______ _____   _____
 | | /| / /  _/ __/ //  _/  / ___/______ ____  ___  ___ ____
 | |/ |/ // // _// __ _/ /   \__ \/ __/ _ `/ _ \/ _ \/ -_) __/
 |__/|__/___/_/ /_//_/___/  /____/\__/\_,_/_//_/_//_/\__/_/

  WiFi Network Security Analyzer
  Author  : Wangary / GoodStack (YouTube)
  WARNING : Scan only networks you own or have permission to test.
""")


def get_wifi_networks() -> list:
    """Uses Windows netsh to get all visible WiFi networks."""
    networks = []
    try:
        result = subprocess.run(
            ["netsh", "wlan", "show", "networks", "mode=bssid"],
            capture_output=True,
            text=True,
            timeout=15
        )
        output = result.stdout
        blocks = re.split(r"SSID \d+ :", output)[1:]

        for block in blocks:
            network = {}

            # SSID
            ssid_match = re.search(r"^\s*(.+)", block)
            network["ssid"] = ssid_match.group(1).strip() if ssid_match else "Hidden Network"

            # Network type
            type_match = re.search(r"Network type\s*:\s*(.+)", block)
            network["type"] = type_match.group(1).strip() if type_match else "Unknown"

            # Authentication
            auth_match = re.search(r"Authentication\s*:\s*(.+)", block)
            network["auth"] = auth_match.group(1).strip() if auth_match else "Unknown"

            # Encryption
            enc_match = re.search(r"Encryption\s*:\s*(.+)", block)
            network["encryption"] = enc_match.group(1).strip() if enc_match else "Unknown"

            # BSSID and Signal
            bssid_match = re.search(r"BSSID \d+\s*:\s*(.+)", block)
            network["bssid"] = bssid_match.group(1).strip() if bssid_match else "Unknown"

            signal_match = re.search(r"Signal\s*:\s*(\d+)%", block)
            network["signal"] = int(signal_match.group(1)) if signal_match else 0

            # Radio type
            radio_match = re.search(r"Radio type\s*:\s*(.+)", block)
            network["radio"] = radio_match.group(1).strip() if radio_match else "Unknown"

            # Channel
            channel_match = re.search(r"Channel\s*:\s*(\d+)", block)
            network["channel"] = channel_match.group(1).strip() if channel_match else "Unknown"

            # Determine security level
            auth = network["auth"]
            if "WPA3" in auth and "WPA2" in auth:
                sec_key = "WPA2/WPA3"
            elif "WPA3" in auth:
                sec_key = "WPA3"
            elif "WPA2" in auth:
                sec_key = "WPA2"
            elif "WPA" in auth:
                sec_key = "WPA"
            elif "WEP" in auth:
                sec_key = "WEP"
            elif auth in ("Open", ""):
                sec_key = "Open"
            else:
                sec_key = "Unknown"

            network["security_type"] = sec_key
            network["risk"], network["risk_detail"] = SECURITY_RATINGS.get(
                sec_key, ("UNKNOWN", "Could not determine security type")
            )

            networks.append(network)

    except subprocess.TimeoutExpired:
        print("  [!] netsh timed out. Make sure WiFi is enabled.")
    except Exception as e:
        print(f"  [!] Error scanning networks: {e}")

    return networks


def get_connected_network() -> dict:
    """Gets details about the currently connected WiFi network."""
    info = {}
    try:
        result = subprocess.run(
            ["netsh", "wlan", "show", "interfaces"],
            capture_output=True,
            text=True,
            timeout=10
        )
        output = result.stdout

        ssid_match = re.search(r"SSID\s*:\s*(.+)", output)
        bssid_match = re.search(r"BSSID\s*:\s*(.+)", output)
        signal_match = re.search(r"Signal\s*:\s*(\d+)%", output)
        speed_match = re.search(r"Receive rate \(Mbps\)\s*:\s*(.+)", output)
        radio_match = re.search(r"Radio type\s*:\s*(.+)", output)
        auth_match = re.search(r"Authentication\s*:\s*(.+)", output)
        channel_match = re.search(r"Channel\s*:\s*(\d+)", output)

        info = {
            "ssid":     ssid_match.group(1).strip() if ssid_match else "Not connected",
            "bssid":    bssid_match.group(1).strip() if bssid_match else "Unknown",
            "signal":   signal_match.group(1).strip() + "%" if signal_match else "Unknown",
            "speed":    speed_match.group(1).strip() + " Mbps" if speed_match else "Unknown",
            "radio":    radio_match.group(1).strip() if radio_match else "Unknown",
            "auth":     auth_match.group(1).strip() if auth_match else "Unknown",
            "channel":  channel_match.group(1).strip() if channel_match else "Unknown",
        }
    except Exception as e:
        print(f"  [!] Could not get connected network info: {e}")
    return info


def signal_bar(signal: int) -> str:
    """Converts signal percentage to a visual bar."""
    filled = round(signal / 10)
    return "[" + "#" * filled + "-" * (10 - filled) + f"] {signal}%"


def print_report(networks: list, connected: dict, verbose: bool):
    print("=" * 65)
    print("  WIFI SECURITY SCAN REPORT")
    print("=" * 65)
    print(f"  Scan Time  : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Networks   : {len(networks)} visible")
    print("=" * 65)

    # Connected network
    if connected.get("ssid") and connected["ssid"] != "Not connected":
        print(f"\n  YOUR CONNECTED NETWORK")
        print(f"  SSID       : {connected['ssid']}")
        print(f"  BSSID      : {connected['bssid']}")
        print(f"  Signal     : {connected['signal']}")
        print(f"  Speed      : {connected['speed']}")
        print(f"  Radio      : {connected['radio']}")
        print(f"  Auth       : {connected['auth']}")
        print(f"  Channel    : {connected['channel']}")

    # All networks
    print(f"\n  NEARBY NETWORKS\n")

    # Sort by risk severity then signal
    risk_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
    networks.sort(key=lambda n: (risk_order.get(n["risk"], 4), -n["signal"]))

    for i, net in enumerate(networks, 1):
        prefix = RISK_COLORS.get(net["risk"], "[?]  ")
        print(f"  {prefix} {net['ssid']}")
        print(f"        Security  : {net['security_type']} ({net['auth']})")
        print(f"        Signal    : {signal_bar(net['signal'])}")
        print(f"        Channel   : {net['channel']}  |  Radio: {net['radio']}")
        if verbose:
            print(f"        BSSID     : {net['bssid']}")
            print(f"        Encryption: {net['encryption']}")
        print(f"        Risk      : {net['risk']} -- {net['risk_detail']}")
        print()

    # Summary
    print("-" * 65)
    print("  SUMMARY")
    critical = [n for n in networks if n["risk"] == "CRITICAL"]
    high     = [n for n in networks if n["risk"] == "HIGH"]
    medium   = [n for n in networks if n["risk"] == "MEDIUM"]
    low      = [n for n in networks if n["risk"] == "LOW"]

    print(f"  CRITICAL : {len(critical)} network(s) -- {', '.join(n['ssid'] for n in critical) or 'none'}")
    print(f"  HIGH     : {len(high)} network(s)")
    print(f"  MEDIUM   : {len(medium)} network(s)")
    print(f"  LOW      : {len(low)} network(s) -- most secure")

    print("\n  HOW TO STAY SECURE:")
    print("  1. Use WPA3 if your router supports it")
    print("  2. Use a strong password (20+ characters, mixed)")
    print("  3. Disable WPS -- it is brute forceable")
    print("  4. Hide your SSID for an extra layer of obscurity")
    print("  5. Use a guest network for IoT devices")
    print("  6. Keep your router firmware updated")
    print("\n" + "=" * 65)
    print("  END OF REPORT -- For educational use only.")
    print("=" * 65 + "\n")


def main():
    print_banner()
    parser = argparse.ArgumentParser(description="WiFi Network Security Analyzer")
    parser.add_argument("--verbose", action="store_true", help="Show BSSID and extra details")
    args = parser.parse_args()

    print("[*] Scanning nearby WiFi networks...")
    networks = get_wifi_networks()

    print("[*] Getting connected network info...")
    connected = get_connected_network()

    if not networks:
        print("[!] No networks found. Make sure WiFi is enabled on your machine.")
        return

    print_report(networks, connected, args.verbose)


if __name__ == "__main__":
    main()
