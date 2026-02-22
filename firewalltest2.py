import os
import sys
import time
import threading
from collections import defaultdict
from scapy.all import sniff, IP

THRESHOLD = 10  # packets per second
INTERFACE = "enp0s3"  # check with `ip a`

packet_count = defaultdict(int)
blocked_ips = set()

def analyze_traffic():
    global packet_count
    for ip, count in packet_count.items():
        print(f"[=] IP: {ip} sent {count} packets")
        if count > THRESHOLD and ip not in blocked_ips:
            print(f"[!!!] Blocking {ip} (count: {count})")
            os.system(f"iptables -I INPUT -s {ip} -j DROP")
            blocked_ips.add(ip)
    packet_count.clear()
    threading.Timer(1.0, analyze_traffic).start()  # repeat every second

def packet_callback(packet):
    if IP in packet:
        src_ip = packet[IP].src
        packet_count[src_ip] += 1
        print(f"[>] Packet from {src_ip}, count = {packet_count[src_ip]}")

if __name__ == "__main__":
    if os.geteuid() != 0:
        print("[-] Run this script with sudo.")
        sys.exit(1)

    print(f"[+] Starting firewall on {INTERFACE}, threshold = {THRESHOLD} pkts/sec")
    analyze_traffic()  # start the timer loop
    sniff(filter="ip", prn=packet_callback, iface=INTERFACE)
