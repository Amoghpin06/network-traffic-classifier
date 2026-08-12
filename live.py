import warnings
warnings.filterwarnings("ignore", category = UserWarning)

import time 
import sys
from collections import defaultdict
import joblib
import numpy as np
import pandas as pd
from scapy.all import IP,IPv6, UDP,TCP,sniff,IFACES,conf

try:            #bind directly to index 2(wifi)
    TARGET_IFACE = IFACES.dev_from_index(2)
    conf.iface = TARGET_IFACE
    print(f"Bound to network adapter: {TARGET_IFACE.description} ({TARGET_IFACE.name})",flush = True)
except Exception as e:
    print(f"Interface selection error: {e}",flush = True)
    sys.exit(1)


PROTO_MAP = {6:"TCP", 17: "UDP",1: "ICMP",58: "ICMPv6"}

#Load the trained model
MODEL_PATH = "traffic_classifier.pkl"
try:
    model = joblib.load(MODEL_PATH)
    print(f"Loaded model from '{MODEL_PATH}' successfully.",flush = True)
except Exception as e:
    print(f"Error loading model: {e}", flush = True)
    sys.exit(1)
    
    
def classify_window(duration = 5):
    print(f"Sniffing network for {duration} seconds. Open browser tab or Youtube",flush = True)

    try:
        packets = sniff(iface = TARGET_IFACE, timeout = duration)  
    except Exception as e:
        print(f"Sniffing Error: {e}", flush = True)
        return

    print(f"Captured {len(packets)} raw packets. Processing flows...",flush = True)
        
    if not packets or len(packets) == 0:
        print("No packets captured in this time window. Refresh a browser page. \n", flush = True)
        return
        
    flows = defaultdict(lambda: {"sizes": [], "timestamps": []})

    for pkt in packets:
        try:
            src_ip,dst_ip, proto_name = None, None, "OTHER"

            if IP in pkt:
                src_ip, dst_ip = pkt[IP].src, pkt[IP].dst
                proto_name = PROTO_MAP.get(pkt[IP].proto, "OTHER")
            elif IPv6 in pkt:
                src_ip,dst_ip = pkt[IPv6].src, pkt[IPv6].dst
                proto_name = PROTO_MAP.get(pkt[IPv6].nh, "OTHER")
            else:
                continue

            src_port, dst_port = 0,0
            if TCP in pkt:
                src_port, dst_port = pkt[TCP].sport, pkt[TCP].dport
            elif UDP in pkt:
                src_port,dst_port = pkt[UDP].sport, pkt[UDP].dport
                
            #key = (src_ip,dst_ip,src_port,dst_port, proto_name)
            key = (dst_ip, proto_name)
            flows[key]["sizes"].append(len(pkt))
            flows[key]["timestamps"].append(float(pkt.time))
            
        except Exception:
            continue

    if not flows:
        print("No IP/IPv6 traffic detected in this window.",flush = True)
        return
        
    features_list = []
    flow_keys = []

    for key, data in flows.items():
        sizes = data["sizes"]
        timestamps = data["timestamps"]
        total_bytes = sum(sizes)

    #skip single packet noise
        if len(sizes) <2:
            continue

        flow_duration = float(timestamps[-1]-timestamps[0])
        safe_duration = max(flow_duration, 0.001)

        bytes_persec = total_bytes/safe_duration
        pkts_persec = len(sizes)/safe_duration
        is_udp = 1 if key[-1] == "UDP" else 0
        iats = np.diff(timestamps) if len(timestamps) > 1 else [0]

        features_list.append({
            "is_udp": is_udp,
            "total_bytes": total_bytes,
            "pkt_count": len(sizes),
            "duration": round(flow_duration, 6),
            "bytes_persec": round(bytes_persec,2),
            "pkts_persec": round(pkts_persec,2),
            "avg_pkt_size": float(np.mean(sizes)),
            "std_pkt_size": float(np.std(sizes)),
            "max_pkt_size": int(np.max(sizes)),
            "min_pkt_size": int(np.min(sizes)),
            "mean_iat": float(np.mean(iats)),
            "std_iat": float(np.std(iats)),
         })

        flow_keys.append(key)

    if not features_list:
        print("Only minor single packet background noise detected.", flush = True)
        return

    df_live = pd.DataFrame(features_list)

    #make predictions
    predictions =  model.predict(df_live)
    probabilities = model.predict_proba(df_live)
         
        #print dominant result for the window
    print("\n" + "=" *55)
    print(f"{'PREDICTED TRAFFIC': <20} | {'CONFIDENCE': <12} | {'BYTES': <10}", flush = True)
    print("=" *55, flush = True)

    for i, pred in enumerate(predictions):
        conf = max(probabilities[i])*100
        bytes_count = features_list[i]["total_bytes"]

        if pred.lower() == "idle" and bytes_count <5000:
            continue    # Skip printing background idle pings

        #Highlight major active flows:
        if bytes_count >=50000:
            print(f"🔥{pred.upper(): <17}   |   {conf: 5.1f}%   |   {bytes_count} bytes",flush = True)
        else:
            print(f"{pred:<17}   |   {conf:5.1f}%   |   {bytes_count} bytes",flush = True)

    print("="*55,flush = True)
        

if __name__ == "__main__":
    print("Starting Live Network Traffic Classifier. Press Ctrl + C to stop.",flush = True)
    try:
        while True:
            classify_window(duration = 5)
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n Stopping live classification",flush = True)

