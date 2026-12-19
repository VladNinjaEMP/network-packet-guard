import socket
import struct
import time
from collections import defaultdict

PORT_SCAN_THRESHOLD = 5
TIME_WINDOW = 10

scan_tracker = defaultdict(list)

def parse_ipv4_header(data: bytes):
    version_ihl = data[0]
    ihl = (version_ihl & 0xF) * 4
    protocol = data[9]
    src_ip = socket.inet_ntoa(data[12:16])
    dst_ip = socket.inet_ntoa(data[16:20])
    return ihl, protocol, src_ip, dst_ip

def parse_tcp_header(data: bytes):
    src_port, dst_port, seq, ack, offset_reserved_flags = struct.unpack("!HHLLH", data[:14])
    flags = offset_reserved_flags & 0x3F
    syn_flag = (flags & 0x02) != 0
    ack_flag = (flags & 0x10) != 0
    return src_port, dst_port, syn_flag, ack_flag

def detect_port_scan(src_ip: str, dst_port: int):
    now = time.time()
    scan_tracker[src_ip] = [(p, t) for p, t in scan_tracker[src_ip] if now - t <= TIME_WINDOW]
    scan_tracker[src_ip].append((dst_port, now))

    unique_ports = {p for p, _ in scan_tracker[src_ip]}
    if len(unique_ports) >= PORT_SCAN_THRESHOLD:
        print(f"[!] IDS ALERT: Potential TCP SYN Port Scan from {src_ip} across {len(unique_ports)} ports: {sorted(unique_ports)}")
        scan_tracker[src_ip].clear()

def start_sniffing(max_packets: int = 0):
    sniffer = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    print("[*] Network IDS Sniffer active. Monitoring TCP traffic for port scans...\n")

    count = 0
    try:
        while True:
            raw_data, _ = sniffer.recvfrom(65535)
            ihl, protocol, src_ip, dst_ip = parse_ipv4_header(raw_data)
            if protocol == 6:
                src_port, dst_port, syn, ack = parse_tcp_header(raw_data[ihl:])
                if syn and not ack:
                    print(f"[TCP SYN] {src_ip}:{src_port} -> {dst_ip}:{dst_port}")
                    detect_port_scan(src_ip, dst_port)

            count += 1
            if max_packets > 0 and count >= max_packets:
                break
    except KeyboardInterrupt:
        print("\n[*] Stopping IDS Sniffer.")
    finally:
        sniffer.close()

if __name__ == "__main__":
    start_sniffing()
