import time
from scapy.all import sniff, IP, TCP,UDP

PROTO_MAP = {6: "TCP", 17: "UDP",1: "ICMP"}
def process_packets(packet):
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        proto_num = packet[IP].proto
        proto_name = PROTO_MAP.get(proto_num, f"Other ({proto_num})")

        src_port = None
        dst_port = None
        if TCP in packet:
            src_ip = packet[TCP].sport
            dst_ip = packet[TCP].dport
        elif UDP in packet:
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
        
        packet_size = len(packet)
        timestamp = time.strftime("%H:%M:%S", time.localtime(packet.time))

        print(f"[{timestamp}] {proto_name:<5} | {src_ip}:{src_port} --> {dst_ip}:{dst_port} | Size: {packet_size} bytes")

def main():
    print("Starting packet sniffer...")
    try:
        sniff(prn = process_packets, filter = "ip", count =20 ,store = 0)
    except PermissionError:
        print("Error: Permission denied. Please run with sudo.")
        print("   - Windows: Open Command Prompt / VS Code as Administrator")
if __name__ == "__main__":
    main()
    