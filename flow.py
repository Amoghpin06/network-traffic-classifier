import time
import csv
from collections import defaultdict
from scapy.all import sniff, IP, TCP,UDP
PROTO_MAP = {6: "TCP", 17: "UDP",1: "ICMP"}
flows = defaultdict(lambda: {"packet_count": 0, "total_bytes":0,"packet_sizes":[],"timestamp":[]})

def process_packet(packet):
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        proto_num = packet[IP].proto
        proto_name = PROTO_MAP.get(proto_num, f"Other ({proto_num})")

        src_port, dst_port = 0,0
        if TCP in packet:
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
        elif UDP in packet:
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport

        flow_key = (src_ip, dst_ip,src_port, dst_port,proto_name)

        pkt_len = len(packet)
        flows[flow_key]["packet_count"] += 1
        flows[flow_key]["total_bytes"] += pkt_len
        flows[flow_key]["packet_sizes"].append(pkt_len)
        flows[flow_key]["timestamp"].append(packet.time)

def summarize_and_export_flows(filename="network_flows.csv"):
    # 1. Print formatted output to console
    print("\n" + "="*80)
    print(f"{'5-TUPLE (Src -> Dst | Proto)':<45} | {'Packets':<8} | {'Bytes':<8} | {'Avg Size':<8}")
    print("="*80)

    for key, data in list(flows.items()):
        src_ip, dst_ip, src_port, dst_port, proto = key
        count = data["packet_count"]
        total_bytes = data["total_bytes"]
        avg_size = total_bytes / count if count > 0 else 0
        
        flow_str = f"{src_ip}:{src_port} -> {dst_ip}:{dst_port} ({proto})"
        print(f"{flow_str:<45} | {count:<8} | {total_bytes:<8} | {avg_size:<8.1f}")

    # 2. Export features to CSV for Phase 2 (ML Model Training)
    with open(filename, mode="w", newline="") as f:
        writer = csv.writer(f)
        # Header row
        writer.writerow(["src_ip", "dst_ip", "src_port", "dst_port", "proto", "packet_count", "total_bytes", "avg_pkt_size"])
        
        for key, data in flows.items():
            src_ip, dst_ip, src_port, dst_port, proto = key
            count = data["packet_count"]
            total_bytes = data["total_bytes"]
            avg_size = total_bytes / count if count > 0 else 0
            
            writer.writerow([src_ip, dst_ip, src_port, dst_port, proto, count, total_bytes, round(avg_size, 2)])
            
    print(f"\n✅ Flow features successfully exported to '{filename}'!")

def main():
    print("Capturing traffic for 10 seconds to aggregate flows...")
    sniff(prn=process_packet, filter= "ip",timeout = 10, store = 0)

    summarize_and_export_flows()

if __name__ == "__main__":
    main()