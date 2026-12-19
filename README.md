# 📡 Network Packet Guard — Raw Socket IDS & Port Scan Detector

A zero-dependency **Python** Intrusion Detection System (IDS) that captures raw IPv4/TCP packets at the network interface level, unpacks binary headers using `struct`, and detects TCP SYN port scans in real time.

## 🛡️ Security & Networking Concepts
* **Raw Socket Packet Capture (`AF_INET`, `SOCK_RAW`):** Reads incoming Layer 3/4 network packets directly from the Linux kernel.
* **Binary Protocol Parsing (`struct`):** Extracts IPv4 header length (`IHL`), source/destination IP addresses, and TCP flags (`SYN` / `ACK`).
* **Sliding-Window Anomaly Detection:** Tracks unique destination ports per source IP within a 10-second window to alert on reconnaissance scans.
