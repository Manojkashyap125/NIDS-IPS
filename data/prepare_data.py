"""
Data Preparation Script for NIDS/IPS Platform
Generates synthetic sample datasets mimicking CICIDS2017 and UNSW-NB15 schemas.
Also provides utilities to download and preprocess the real datasets.
"""

import pandas as pd
import numpy as np
import os
import json

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))


def generate_sample_cicids(n_samples=500, output_path=None):
    """Generate synthetic dataset mimicking CICIDS2017 schema."""
    if output_path is None:
        output_path = os.path.join(SCRIPT_DIR, "sample_cicids.csv")

    np.random.seed(42)

    labels = ["BENIGN", "DoS", "PortScan", "DDoS", "Bot", "Infiltration"]
    weights = [0.45, 0.15, 0.12, 0.12, 0.08, 0.08]

    label_list = np.random.choice(labels, size=n_samples, p=weights)

    data = {
        "Flow Duration": np.zeros(n_samples),
        "Total Fwd Packets": np.zeros(n_samples),
        "Total Backward Packets": np.zeros(n_samples),
        "Total Length of Fwd Packets": np.zeros(n_samples),
        "Total Length of Bwd Packets": np.zeros(n_samples),
        "Fwd Packet Length Max": np.zeros(n_samples),
        "Fwd Packet Length Mean": np.zeros(n_samples),
        "Bwd Packet Length Mean": np.zeros(n_samples),
        "Flow Bytes/s": np.zeros(n_samples),
        "Flow Packets/s": np.zeros(n_samples),
        "Flow IAT Mean": np.zeros(n_samples),
        "Flow IAT Std": np.zeros(n_samples),
        "Fwd IAT Mean": np.zeros(n_samples),
        "Bwd IAT Mean": np.zeros(n_samples),
        "Fwd PSH Flags": np.zeros(n_samples, dtype=int),
        "SYN Flag Count": np.zeros(n_samples, dtype=int),
        "FIN Flag Count": np.zeros(n_samples, dtype=int),
        "RST Flag Count": np.zeros(n_samples, dtype=int),
        "PSH Flag Count": np.zeros(n_samples, dtype=int),
        "ACK Flag Count": np.zeros(n_samples, dtype=int),
        "URG Flag Count": np.zeros(n_samples, dtype=int),
        "Packet Length Mean": np.zeros(n_samples),
        "Packet Length Std": np.zeros(n_samples),
        "Packet Length Variance": np.zeros(n_samples),
        "Down/Up Ratio": np.zeros(n_samples),
        "Avg Fwd Segment Size": np.zeros(n_samples),
        "Avg Bwd Segment Size": np.zeros(n_samples),
        "Subflow Fwd Bytes": np.zeros(n_samples),
        "Subflow Bwd Bytes": np.zeros(n_samples),
        "Init_Win_bytes_forward": np.zeros(n_samples, dtype=int),
        "Init_Win_bytes_backward": np.zeros(n_samples, dtype=int),
        "act_data_pkt_fwd": np.zeros(n_samples, dtype=int),
        "min_seg_size_forward": np.zeros(n_samples, dtype=int),
    }

    for i in range(n_samples):
        label = label_list[i]

        if label == "BENIGN":
            data["Flow Duration"][i] = np.random.uniform(1000, 500000)
            data["Total Fwd Packets"][i] = np.random.randint(1, 50)
            data["Total Backward Packets"][i] = np.random.randint(1, 40)
            data["Total Length of Fwd Packets"][i] = np.random.uniform(40, 5000)
            data["Total Length of Bwd Packets"][i] = np.random.uniform(40, 8000)
            data["Fwd Packet Length Max"][i] = np.random.uniform(40, 1500)
            data["Fwd Packet Length Mean"][i] = np.random.uniform(40, 800)
            data["Bwd Packet Length Mean"][i] = np.random.uniform(40, 900)
            data["Flow Bytes/s"][i] = np.random.uniform(100, 50000)
            data["Flow Packets/s"][i] = np.random.uniform(1, 500)
            data["Flow IAT Mean"][i] = np.random.uniform(5000, 200000)
            data["Flow IAT Std"][i] = np.random.uniform(1000, 100000)
            data["Fwd IAT Mean"][i] = np.random.uniform(5000, 300000)
            data["Bwd IAT Mean"][i] = np.random.uniform(5000, 300000)
            data["SYN Flag Count"][i] = np.random.choice([0, 1], p=[0.3, 0.7])
            data["FIN Flag Count"][i] = np.random.choice([0, 1], p=[0.5, 0.5])
            data["RST Flag Count"][i] = np.random.choice([0, 1], p=[0.8, 0.2])
            data["PSH Flag Count"][i] = np.random.choice([0, 1], p=[0.4, 0.6])
            data["ACK Flag Count"][i] = np.random.choice([0, 1], p=[0.2, 0.8])
            data["Packet Length Mean"][i] = np.random.uniform(40, 800)
            data["Packet Length Std"][i] = np.random.uniform(0, 400)
            data["Packet Length Variance"][i] = data["Packet Length Std"][i] ** 2

        elif label == "DoS":
            data["Flow Duration"][i] = np.random.uniform(100, 50000)
            data["Total Fwd Packets"][i] = np.random.randint(50, 5000)
            data["Total Backward Packets"][i] = np.random.randint(0, 10)
            data["Total Length of Fwd Packets"][i] = np.random.uniform(2000, 500000)
            data["Total Length of Bwd Packets"][i] = np.random.uniform(0, 500)
            data["Fwd Packet Length Max"][i] = np.random.uniform(40, 200)
            data["Fwd Packet Length Mean"][i] = np.random.uniform(40, 150)
            data["Bwd Packet Length Mean"][i] = np.random.uniform(0, 50)
            data["Flow Bytes/s"][i] = np.random.uniform(100000, 5000000)
            data["Flow Packets/s"][i] = np.random.uniform(1000, 100000)
            data["Flow IAT Mean"][i] = np.random.uniform(0, 500)
            data["Flow IAT Std"][i] = np.random.uniform(0, 200)
            data["Fwd IAT Mean"][i] = np.random.uniform(0, 500)
            data["Bwd IAT Mean"][i] = np.random.uniform(0, 100)
            data["SYN Flag Count"][i] = np.random.randint(1, 10)
            data["FIN Flag Count"][i] = 0
            data["RST Flag Count"][i] = np.random.choice([0, 1], p=[0.5, 0.5])
            data["PSH Flag Count"][i] = np.random.choice([0, 1])
            data["ACK Flag Count"][i] = np.random.randint(0, 5)
            data["Packet Length Mean"][i] = np.random.uniform(40, 150)
            data["Packet Length Std"][i] = np.random.uniform(0, 50)
            data["Packet Length Variance"][i] = data["Packet Length Std"][i] ** 2

        elif label == "PortScan":
            data["Flow Duration"][i] = np.random.uniform(0, 5000)
            data["Total Fwd Packets"][i] = np.random.randint(1, 5)
            data["Total Backward Packets"][i] = np.random.randint(0, 3)
            data["Total Length of Fwd Packets"][i] = np.random.uniform(40, 200)
            data["Total Length of Bwd Packets"][i] = np.random.uniform(0, 100)
            data["Fwd Packet Length Max"][i] = np.random.uniform(40, 80)
            data["Fwd Packet Length Mean"][i] = np.random.uniform(40, 60)
            data["Bwd Packet Length Mean"][i] = np.random.uniform(0, 60)
            data["Flow Bytes/s"][i] = np.random.uniform(5000, 500000)
            data["Flow Packets/s"][i] = np.random.uniform(500, 50000)
            data["Flow IAT Mean"][i] = np.random.uniform(0, 1000)
            data["Flow IAT Std"][i] = np.random.uniform(0, 500)
            data["Fwd IAT Mean"][i] = np.random.uniform(0, 1000)
            data["Bwd IAT Mean"][i] = np.random.uniform(0, 500)
            data["SYN Flag Count"][i] = np.random.randint(1, 20)
            data["FIN Flag Count"][i] = 0
            data["RST Flag Count"][i] = np.random.randint(0, 15)
            data["PSH Flag Count"][i] = 0
            data["ACK Flag Count"][i] = np.random.choice([0, 1])
            data["Packet Length Mean"][i] = np.random.uniform(40, 80)
            data["Packet Length Std"][i] = np.random.uniform(0, 20)
            data["Packet Length Variance"][i] = data["Packet Length Std"][i] ** 2

        elif label == "DDoS":
            data["Flow Duration"][i] = np.random.uniform(50, 10000)
            data["Total Fwd Packets"][i] = np.random.randint(100, 10000)
            data["Total Backward Packets"][i] = np.random.randint(0, 5)
            data["Total Length of Fwd Packets"][i] = np.random.uniform(5000, 1000000)
            data["Total Length of Bwd Packets"][i] = np.random.uniform(0, 200)
            data["Fwd Packet Length Max"][i] = np.random.uniform(40, 150)
            data["Fwd Packet Length Mean"][i] = np.random.uniform(40, 120)
            data["Bwd Packet Length Mean"][i] = np.random.uniform(0, 30)
            data["Flow Bytes/s"][i] = np.random.uniform(500000, 10000000)
            data["Flow Packets/s"][i] = np.random.uniform(5000, 500000)
            data["Flow IAT Mean"][i] = np.random.uniform(0, 200)
            data["Flow IAT Std"][i] = np.random.uniform(0, 100)
            data["Fwd IAT Mean"][i] = np.random.uniform(0, 200)
            data["Bwd IAT Mean"][i] = np.random.uniform(0, 50)
            data["SYN Flag Count"][i] = np.random.randint(5, 50)
            data["FIN Flag Count"][i] = 0
            data["RST Flag Count"][i] = np.random.choice([0, 1])
            data["PSH Flag Count"][i] = 0
            data["ACK Flag Count"][i] = np.random.randint(0, 3)
            data["Packet Length Mean"][i] = np.random.uniform(40, 120)
            data["Packet Length Std"][i] = np.random.uniform(0, 30)
            data["Packet Length Variance"][i] = data["Packet Length Std"][i] ** 2

        elif label == "Bot":
            data["Flow Duration"][i] = np.random.uniform(10000, 1000000)
            data["Total Fwd Packets"][i] = np.random.randint(5, 100)
            data["Total Backward Packets"][i] = np.random.randint(5, 80)
            data["Total Length of Fwd Packets"][i] = np.random.uniform(200, 10000)
            data["Total Length of Bwd Packets"][i] = np.random.uniform(200, 15000)
            data["Fwd Packet Length Max"][i] = np.random.uniform(100, 1500)
            data["Fwd Packet Length Mean"][i] = np.random.uniform(100, 600)
            data["Bwd Packet Length Mean"][i] = np.random.uniform(100, 800)
            data["Flow Bytes/s"][i] = np.random.uniform(500, 20000)
            data["Flow Packets/s"][i] = np.random.uniform(5, 200)
            data["Flow IAT Mean"][i] = np.random.uniform(10000, 500000)
            data["Flow IAT Std"][i] = np.random.uniform(1000, 50000)
            data["Fwd IAT Mean"][i] = np.random.uniform(10000, 600000)
            data["Bwd IAT Mean"][i] = np.random.uniform(10000, 600000)
            data["SYN Flag Count"][i] = np.random.choice([0, 1])
            data["FIN Flag Count"][i] = np.random.choice([0, 1])
            data["RST Flag Count"][i] = np.random.choice([0, 1])
            data["PSH Flag Count"][i] = np.random.choice([0, 1], p=[0.3, 0.7])
            data["ACK Flag Count"][i] = np.random.choice([0, 1], p=[0.2, 0.8])
            data["Packet Length Mean"][i] = np.random.uniform(100, 600)
            data["Packet Length Std"][i] = np.random.uniform(50, 300)
            data["Packet Length Variance"][i] = data["Packet Length Std"][i] ** 2

        elif label == "Infiltration":
            data["Flow Duration"][i] = np.random.uniform(50000, 2000000)
            data["Total Fwd Packets"][i] = np.random.randint(10, 200)
            data["Total Backward Packets"][i] = np.random.randint(5, 150)
            data["Total Length of Fwd Packets"][i] = np.random.uniform(500, 50000)
            data["Total Length of Bwd Packets"][i] = np.random.uniform(500, 80000)
            data["Fwd Packet Length Max"][i] = np.random.uniform(200, 1500)
            data["Fwd Packet Length Mean"][i] = np.random.uniform(100, 500)
            data["Bwd Packet Length Mean"][i] = np.random.uniform(100, 600)
            data["Flow Bytes/s"][i] = np.random.uniform(1000, 100000)
            data["Flow Packets/s"][i] = np.random.uniform(10, 1000)
            data["Flow IAT Mean"][i] = np.random.uniform(5000, 100000)
            data["Flow IAT Std"][i] = np.random.uniform(1000, 50000)
            data["Fwd IAT Mean"][i] = np.random.uniform(5000, 200000)
            data["Bwd IAT Mean"][i] = np.random.uniform(5000, 200000)
            data["SYN Flag Count"][i] = np.random.choice([0, 1, 2])
            data["FIN Flag Count"][i] = np.random.choice([0, 1])
            data["RST Flag Count"][i] = np.random.choice([0, 1])
            data["PSH Flag Count"][i] = np.random.choice([0, 1, 2])
            data["ACK Flag Count"][i] = np.random.choice([0, 1, 2])
            data["Packet Length Mean"][i] = np.random.uniform(100, 500)
            data["Packet Length Std"][i] = np.random.uniform(50, 250)
            data["Packet Length Variance"][i] = data["Packet Length Std"][i] ** 2

        # Common derived features
        total_packets = data["Total Fwd Packets"][i] + data["Total Backward Packets"][i]
        data["Down/Up Ratio"][i] = (
            data["Total Backward Packets"][i] / max(data["Total Fwd Packets"][i], 1)
        )
        data["Avg Fwd Segment Size"][i] = data["Fwd Packet Length Mean"][i]
        data["Avg Bwd Segment Size"][i] = data["Bwd Packet Length Mean"][i]
        data["Subflow Fwd Bytes"][i] = data["Total Length of Fwd Packets"][i]
        data["Subflow Bwd Bytes"][i] = data["Total Length of Bwd Packets"][i]
        data["Init_Win_bytes_forward"][i] = np.random.randint(0, 65535)
        data["Init_Win_bytes_backward"][i] = np.random.randint(0, 65535)
        data["act_data_pkt_fwd"][i] = max(0, int(data["Total Fwd Packets"][i]) - 1)
        data["min_seg_size_forward"][i] = np.random.choice([20, 32, 40])
        data["Fwd PSH Flags"][i] = data["PSH Flag Count"][i]

    data["Label"] = label_list
    df = pd.DataFrame(data)
    df.to_csv(output_path, index=False)
    print(f"[+] Generated sample CICIDS dataset: {output_path} ({len(df)} rows)")
    return df


def generate_sample_unsw(n_samples=500, output_path=None):
    """Generate synthetic dataset mimicking UNSW-NB15 schema."""
    if output_path is None:
        output_path = os.path.join(SCRIPT_DIR, "sample_unsw.csv")

    np.random.seed(43)

    attack_cats = ["Normal", "Fuzzers", "Reconnaissance", "Shellcode", "Backdoors",
                   "DoS", "Exploits", "Generic", "Worms"]
    weights = [0.40, 0.10, 0.10, 0.05, 0.05, 0.10, 0.08, 0.07, 0.05]

    protos = ["tcp", "udp", "icmp"]
    services = ["-", "http", "ftp", "smtp", "ssh", "dns", "ftp-data", "pop3", "ssl"]
    states = ["FIN", "CON", "INT", "REQ", "RST", "CLO"]

    attack_cat_list = np.random.choice(attack_cats, size=n_samples, p=weights)

    data = {
        "dur": np.zeros(n_samples),
        "proto": ["tcp"] * n_samples,
        "service": ["-"] * n_samples,
        "state": ["FIN"] * n_samples,
        "spkts": np.zeros(n_samples, dtype=int),
        "dpkts": np.zeros(n_samples, dtype=int),
        "sbytes": np.zeros(n_samples, dtype=int),
        "dbytes": np.zeros(n_samples, dtype=int),
        "rate": np.zeros(n_samples),
        "sttl": np.zeros(n_samples, dtype=int),
        "dttl": np.zeros(n_samples, dtype=int),
        "sload": np.zeros(n_samples),
        "dload": np.zeros(n_samples),
        "sloss": np.zeros(n_samples, dtype=int),
        "dloss": np.zeros(n_samples, dtype=int),
        "sinpkt": np.zeros(n_samples),
        "dinpkt": np.zeros(n_samples),
        "sjit": np.zeros(n_samples),
        "djit": np.zeros(n_samples),
        "swin": np.zeros(n_samples, dtype=int),
        "stcpb": np.zeros(n_samples, dtype=np.int64),
        "dtcpb": np.zeros(n_samples, dtype=np.int64),
        "dwin": np.zeros(n_samples, dtype=int),
        "tcprtt": np.zeros(n_samples),
        "synack": np.zeros(n_samples),
        "ackdat": np.zeros(n_samples),
        "smean": np.zeros(n_samples, dtype=int),
        "dmean": np.zeros(n_samples, dtype=int),
        "trans_depth": np.zeros(n_samples, dtype=int),
        "response_body_len": np.zeros(n_samples, dtype=int),
        "ct_srv_src": np.zeros(n_samples, dtype=int),
        "ct_state_ttl": np.zeros(n_samples, dtype=int),
        "ct_dst_ltm": np.zeros(n_samples, dtype=int),
        "ct_src_dport_ltm": np.zeros(n_samples, dtype=int),
        "ct_dst_sport_ltm": np.zeros(n_samples, dtype=int),
        "ct_dst_src_ltm": np.zeros(n_samples, dtype=int),
        "is_ftp_login": np.zeros(n_samples, dtype=int),
        "ct_ftp_cmd": np.zeros(n_samples, dtype=int),
        "ct_flw_http_mthd": np.zeros(n_samples, dtype=int),
        "ct_src_ltm": np.zeros(n_samples, dtype=int),
        "ct_srv_dst": np.zeros(n_samples, dtype=int),
        "is_sm_ips_ports": np.zeros(n_samples, dtype=int),
    }

    for i in range(n_samples):
        cat = attack_cat_list[i]
        data["proto"][i] = np.random.choice(protos, p=[0.6, 0.3, 0.1])
        data["service"][i] = np.random.choice(services)
        data["state"][i] = np.random.choice(states)

        if cat == "Normal":
            data["dur"][i] = np.random.uniform(0.001, 10.0)
            data["spkts"][i] = np.random.randint(1, 30)
            data["dpkts"][i] = np.random.randint(1, 25)
            data["sbytes"][i] = np.random.randint(40, 5000)
            data["dbytes"][i] = np.random.randint(40, 8000)
            data["rate"][i] = np.random.uniform(1, 500)
            data["sttl"][i] = np.random.choice([62, 63, 64, 128, 254, 255])
            data["dttl"][i] = np.random.choice([62, 63, 64, 128, 254, 255])
            data["sload"][i] = np.random.uniform(100, 500000)
            data["dload"][i] = np.random.uniform(100, 800000)
        else:
            data["dur"][i] = np.random.uniform(0.0, 5.0)
            data["spkts"][i] = np.random.randint(1, 500)
            data["dpkts"][i] = np.random.randint(0, 100)
            data["sbytes"][i] = np.random.randint(40, 100000)
            data["dbytes"][i] = np.random.randint(0, 50000)
            data["rate"][i] = np.random.uniform(10, 100000)
            data["sttl"][i] = np.random.randint(1, 255)
            data["dttl"][i] = np.random.randint(1, 255)
            data["sload"][i] = np.random.uniform(0, 2000000)
            data["dload"][i] = np.random.uniform(0, 1000000)

        data["sloss"][i] = np.random.randint(0, 20)
        data["dloss"][i] = np.random.randint(0, 15)
        data["sinpkt"][i] = np.random.uniform(0, 1000)
        data["dinpkt"][i] = np.random.uniform(0, 1000)
        data["sjit"][i] = np.random.uniform(0, 500)
        data["djit"][i] = np.random.uniform(0, 500)
        data["swin"][i] = np.random.choice([0, 255])
        data["dwin"][i] = np.random.choice([0, 255])
        data["stcpb"][i] = int(np.random.uniform(0, 4294967295))
        data["dtcpb"][i] = int(np.random.uniform(0, 4294967295))
        data["tcprtt"][i] = np.random.uniform(0, 1.0)
        data["synack"][i] = np.random.uniform(0, 0.5)
        data["ackdat"][i] = np.random.uniform(0, 0.5)
        data["smean"][i] = max(1, data["sbytes"][i] // max(data["spkts"][i], 1))
        data["dmean"][i] = max(0, data["dbytes"][i] // max(data["dpkts"][i], 1))
        data["trans_depth"][i] = np.random.randint(0, 5)
        data["response_body_len"][i] = np.random.randint(0, 50000)
        data["ct_srv_src"][i] = np.random.randint(1, 30)
        data["ct_state_ttl"][i] = np.random.randint(0, 6)
        data["ct_dst_ltm"][i] = np.random.randint(1, 30)
        data["ct_src_dport_ltm"][i] = np.random.randint(1, 20)
        data["ct_dst_sport_ltm"][i] = np.random.randint(1, 20)
        data["ct_dst_src_ltm"][i] = np.random.randint(1, 30)
        data["is_ftp_login"][i] = 1 if data["service"][i] == "ftp" and np.random.random() > 0.5 else 0
        data["ct_ftp_cmd"][i] = np.random.randint(0, 5) if data["service"][i] == "ftp" else 0
        data["ct_flw_http_mthd"][i] = np.random.randint(0, 5) if data["service"][i] == "http" else 0
        data["ct_src_ltm"][i] = np.random.randint(1, 30)
        data["ct_srv_dst"][i] = np.random.randint(1, 30)
        data["is_sm_ips_ports"][i] = np.random.choice([0, 1], p=[0.9, 0.1])

    data["attack_cat"] = attack_cat_list
    data["label"] = [0 if cat == "Normal" else 1 for cat in attack_cat_list]

    df = pd.DataFrame(data)
    df.to_csv(output_path, index=False)
    print(f"[+] Generated sample UNSW-NB15 dataset: {output_path} ({len(df)} rows)")
    return df


def generate_sample_vpc_logs(n_entries=200, output_path=None):
    """Generate sample AWS VPC Flow Logs."""
    if output_path is None:
        output_path = os.path.join(SCRIPT_DIR, "sample_vpc_flow_logs.json")

    np.random.seed(44)

    normal_ips = [f"10.0.{np.random.randint(0, 5)}.{np.random.randint(1, 254)}" for _ in range(20)]
    suspicious_ips = ["198.51.100.42", "203.0.113.99", "192.0.2.77"]
    all_src_ips = normal_ips + suspicious_ips

    entries = []
    base_timestamp = 1700000000

    for i in range(n_entries):
        is_anomalous = np.random.random() < 0.15

        if is_anomalous:
            src_ip = np.random.choice(suspicious_ips)
            dst_ip = np.random.choice(normal_ips)
            bytes_transferred = int(np.random.uniform(50000, 5000000))
            packets = int(np.random.uniform(100, 10000))
            dst_port = np.random.choice([22, 3389, 445, 1433, 3306, 8080])
            action = np.random.choice(["ACCEPT", "REJECT"], p=[0.3, 0.7])
        else:
            src_ip = np.random.choice(normal_ips)
            dst_ip = np.random.choice(normal_ips)
            bytes_transferred = int(np.random.uniform(100, 50000))
            packets = int(np.random.uniform(1, 100))
            dst_port = np.random.choice([80, 443, 53, 8080, 3000, 5432])
            action = np.random.choice(["ACCEPT", "REJECT"], p=[0.9, 0.1])

        entry = {
            "version": 2,
            "account_id": "123456789012",
            "interface_id": f"eni-{int(np.random.randint(10000000, 99999999)):08x}",
            "srcaddr": src_ip,
            "dstaddr": dst_ip,
            "srcport": int(np.random.randint(1024, 65535)),
            "dstport": int(dst_port),
            "protocol": int(np.random.choice([6, 17, 1], p=[0.7, 0.25, 0.05])),
            "packets": int(packets),
            "bytes": int(bytes_transferred),
            "start": int(base_timestamp + i * 60),
            "end": int(base_timestamp + i * 60 + np.random.randint(1, 300)),
            "action": action,
            "log_status": "OK"
        }
        entries.append(entry)

    with open(output_path, "w") as f:
        json.dump(entries, f, indent=2)
    print(f"[+] Generated sample VPC Flow Logs: {output_path} ({len(entries)} entries)")
    return entries


if __name__ == "__main__":
    print("=" * 60)
    print("NIDS/IPS Platform - Data Preparation")
    print("=" * 60)
    print()
    print("[*] Generating synthetic sample datasets...")
    generate_sample_cicids()
    generate_sample_unsw()
    generate_sample_vpc_logs()
    print()
    print("[+] All sample datasets generated successfully!")
    print()
    print("=" * 60)
    print("To use real datasets:")
    print("  1. Download CICIDS2017 from:")
    print("     https://www.unb.ca/cic/datasets/ids-2017.html")
    print("     (Get MachineLearningCSV.zip)")
    print()
    print("  2. Download UNSW-NB15 from:")
    print("     https://research.unsw.edu.au/projects/unsw-nb15-dataset")
    print()
    print("  3. Place CSV files in the data/ directory")
    print("  4. Run models/train_model.py to retrain")
    print("=" * 60)
