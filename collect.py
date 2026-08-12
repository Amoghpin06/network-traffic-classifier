import os
import time
import csv
import numpy as np
from collections import defaultdict
from scapy.all import sniff , IP, TCP,UDP

PROTO_MAP = {6:"TCP", 17: "UDP", 1: "ICMP"}

def capture(label, duration = 20, output_csv = "dataset.csv"):
    flows = defaultdict(lambda: {"sizes": [], "timestamps": []})

    def process_packets(packet):
        if IP in packet:
            proto_num = packet[IP].proto
            proto_name = PROTO_MAP.get(proto_num, "OTHER")
            src_ip, dst_ip = packet[IP].src, packet[IP].dst
            src_port, dst_port = 0,0
            
            if TCP in packet:
                src_port, dst_port = packet[TCP].sport , packet[TCP].dport
            elif UDP in packet:
                src_port, dst_port = packet[UDP].sport, packet[UDP].dport

            key = (src_ip, dst_ip, src_port, dst_port, proto_num)
            flows[key]["sizes"].append(len(packet))
            flows[key]["timestamps"].append(packet.time)
        
    print(f"\n Capturing [{label}] traffic for [{duration}] seconds....START NOW")
    sniff(prn = process_packets, filter = "ip",timeout = duration, store = 0)
    
    features_list = []
    for key, data in flows.items():
        sizes = data["sizes"]
        timestamps = data["timestamps"]
        
        if len(sizes) < 2:
            continue  #skip single packet flows

        if label in ["web","streaming"] and sum(sizes)<50000:
            continue
        
        #if collecing web/streaming, ignore idle connections   
        flow_duration = float(timestamps[-1]-timestamps[0])
        safe_duration = max(flow_duration, 0.001) # avoid division for ultra fast bursts

        bytes_persec = sum(sizes)/safe_duration
        pkts_persec = len(sizes)/safe_duration

        is_udp = 1 if key[4] == "UDP" else 0
        
        # Inter arrival times:
        iats = np.diff(timestamps) if len(timestamps) > 1 else [0]
        features_list.append({
            "is_udp": is_udp,
            "total_bytes": sum(sizes),
            "pkt_count":len(sizes),
            "total_bytes":sum(sizes),
            "duration":round(flow_duration ,6),
            "bytes_persec": round(bytes_persec,2),
            "pkts_persec":round(pkts_persec, 2),
            "avg_pkt_size":np.mean(sizes),
            "std_pkt_size":np.std(sizes),
            "max_pkt_size":np.max(sizes),
            "min_pkt_size":np.min(sizes),
            "mean_iat":np.mean(iats),
            "std_iat":np.std(iats),
            "label":label
        })

    if features_list:
        file_exists =(
            os.path.exists(output_csv) and os.path.getsize(output_csv)>0
        )
        with open(output_csv, mode = "a",newline = "") as f:
            writer = csv.DictWriter(f, fieldnames = features_list[0].keys())
            if not file_exists:
                writer.writeheader()
            writer.writerows(features_list)
        print(f"Extracted {len(features_list)} flows labeled as '{label}'into {output_csv}")
    else:
        print("No Multi packet flows captured. Try more traffic.")

if __name__ == "__main__":
    label = input("Enter traffic label(eg 'idle','web','streaming'): ").strip().lower()
    capture(label=label, duration = 20)
    