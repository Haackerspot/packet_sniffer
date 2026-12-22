# packet_sniffer
A lightweight IPv4 packet sniffer for Windows and Linux, built with Python's standard library.  Suggested topics: python, packet-sniffer, networking, raw-sockets, cybersecurity
# Python Packet Sniffer

A lightweight IPv4 packet sniffer for **Windows** and **Linux**, written with the Python standard library.

## Features

- Detects the operating system automatically
- Shows source and destination IP, TTL, protocol and header length
- Names common protocols (ICMP, IGMP, TCP, UDP)
- Handles permission errors and stops cleanly with `Ctrl+C`
- No third-party packages

## Requirements

- Python 3.6 or later
- Windows or Linux (macOS is not supported)
- Administrator or root privileges

## Usage

Clone the repository and open its folder, then run:

**Linux**

```bash
sudo python3 sniffer.py
```

**Windows** (Command Prompt opened as Administrator)

```cmd
python sniffer.py
```

Press `Ctrl+C` to stop.

## Sample Output

Illustrative example:

```text
Sniffing started on Linux... Press Ctrl+C to stop
IPv4 | TTL: 64 | Protocol: TCP | Header: 20 bytes
Source: 192.168.1.10 -> Destination: 93.184.216.34
------------------------------------------------------------
```

## How It Works

| OS | Method |
|---|---|
| Windows | Raw `AF_INET` socket bound to the local IP, with `SIO_RCVALL` enabled |
| Linux | `AF_PACKET` socket that delivers packets without the link-layer header |

## Troubleshooting

| Problem | Solution |
|---|---|
| Permission denied | Run as Administrator or with `sudo` |
| Only outgoing packets on Windows | Check Windows Firewall rules |
| No packets on Windows | Disconnect any VPN and check the listening IP with `ipconfig` |

## Limitations

- IPv4 only
- Reads the IP header only, not TCP/UDP ports or payload
- On Windows, only the interface used for internet access is monitored

## Disclaimer

For educational use. Capture traffic only on networks you own or have permission to monitor.
