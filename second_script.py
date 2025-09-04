# DoS Blocker
import os
import sys
import time
from scapy.all import sniff, IP
from collections import defaultdict

THRESHOULD = 40 

def packet_callback(packet):
    src_ip = packet[IP].src 
    packet_count[src_ip] +=1 
    current_time = time.time()
    time_interval = current_time - start_time[0]
    if time_interval >= 1:
        for ip, count in packet_count.items():
            packet_rate = count/ time_interval 
            if packet_rate > THRESHOULD and ip not in blocked_ips:
                print(f"Blocking IP: {ip}, packet rate: {packet_rate}")
                os.system(f"echo 'block drop in from {ip} to any' | sudo pfctl -f -")
                blocked_ips.add(ip)
        packet_count.clear()
        start_time[0] = current_time

if __name__ == "__main__":
    if os.getuid() != 0:
        print("This script requires root privileges.")
        sys.exit(1)
    packet_count = defaultdict(int)
    start_time = [time.time()]
    blocked_ips= set()

    print("Monitoring traffic network traffic ...")
    sniff(filter="ip", prn=packet_callback)











