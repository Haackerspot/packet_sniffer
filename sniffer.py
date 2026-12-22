import socket
import struct
import platform

PROTOCOLS = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP"}


def get_local_ip():
    """Get the local IP of the active interface (not 127.0.0.1)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("8.8.8.8", 80))  # sends no data, only selects the interface
        return s.getsockname()[0]


def create_sniffer(system_os):
    if system_os == "Windows":
        host = get_local_ip()
        sniffer = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        sniffer.bind((host, 0))
        sniffer.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        print(f"Listening on {host}")
    else:
        # SOCK_DGRAM strips the link-layer (Ethernet) header for us
        sniffer = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM,
                                socket.htons(0x0003))
    return sniffer


def sniff_packets():
    system_os = platform.system()
    if system_os not in ("Windows", "Linux"):
        print("Unsupported OS")
        return

    try:
        sniffer = create_sniffer(system_os)
    except PermissionError:
        print("Permission denied. Use sudo (Linux) or Administrator (Windows).")
        return
    except OSError as e:
        print(f"Could not start sniffer: {e}")
        return

    sniffer.settimeout(1.0)  # lets Ctrl+C work even when there is no traffic
    print(f"Sniffing started on {system_os}... Press Ctrl+C to stop")

    try:
        while True:
            try:
                packet, addr = sniffer.recvfrom(65535)
            except socket.timeout:
                continue

            # On Linux, addr[1] is the protocol: keep only IPv4
            if system_os == "Linux" and addr[1] != 0x0800:
                continue

            if len(packet) < 20:
                continue

            iph = struct.unpack("!BBHHHBBH4s4s", packet[:20])
            version = iph[0] >> 4
            header_len = (iph[0] & 0x0F) * 4
            if version != 4 or header_len < 20:
                continue

            ttl, protocol = iph[5], iph[6]
            src = socket.inet_ntoa(iph[8])
            dst = socket.inet_ntoa(iph[9])

            print(f"IPv{version} | TTL: {ttl} | "
                  f"Protocol: {PROTOCOLS.get(protocol, protocol)} | "
                  f"Header: {header_len} bytes")
            print(f"Source: {src} -> Destination: {dst}")
            print("-" * 60)

    except KeyboardInterrupt:
        print("\nSniffing stopped.")
    finally:
        if system_os == "Windows":
            sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
        sniffer.close()


if __name__ == "__main__":
    sniff_packets()
