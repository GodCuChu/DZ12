import sys
import csv
import json
from collections import defaultdict
from datetime import datetime

try:
    import pyshark
except Exception as e:
    print("pyshark import error:", e)
    print("Убедитесь, что tshark установлен и pyshark установлен в окружении.")
    sys.exit(1)

def ts_to_iso(ts):
    # pyshark возвращает timestamp как строку с секундами (float)
    try:
        return datetime.utcfromtimestamp(float(ts)).isoformat() + "Z"
    except:
        return ts

def parse_pcap(pcap_path):
    cap = pyshark.FileCapture(pcap_path, keep_packets=False)
    dns_rows = []
    ips = set()
    flows = defaultdict(int)  # (src, sport, dst, dport, proto) -> count

    print("Parsing:", pcap_path)
    for pkt in cap:
        # timestamp
        ts = getattr(pkt, 'sniff_timestamp', None) or getattr(pkt, 'captured_time', None) or ''
        ts_iso = ts_to_iso(ts)

        # IP addresses (IPv4/IPv6)
        if hasattr(pkt, 'ip'):
            src = pkt.ip.src
            dst = pkt.ip.dst
            ips.add(src); ips.add(dst)
        elif hasattr(pkt, 'ipv6'):
            src = pkt.ipv6.src
            dst = pkt.ipv6.dst
            ips.add(src); ips.add(dst)
        else:
            src = dst = None

        # Transport layer ports & proto
        sport = None; dport = None; proto = None
        if hasattr(pkt, 'tcp'):
            proto = 'TCP'
            sport = getattr(pkt.tcp, 'srcport', None)
            dport = getattr(pkt.tcp, 'dstport', None)
        elif hasattr(pkt, 'udp'):
            proto = 'UDP'
            sport = getattr(pkt.udp, 'srcport', None)
            dport = getattr(pkt.udp, 'dstport', None)
        elif hasattr(pkt, 'icmp'):
            proto = 'ICMP'

        # flows
        if src and dst and proto:
            key = (src, sport or '', dst, dport or '', proto)
            flows[key] += 1

        # DNS
        if hasattr(pkt, 'dns'):
            try:
                # Для запросов: dns.qry.name ; ответы: dns.resp.name
                qry = getattr(pkt.dns, 'qry_name', None)
                qtype = getattr(pkt.dns, 'qry_type', None)
                resp = getattr(pkt.dns, 'a', None)  # адрес в ответе
                dns_rows.append({
                    'timestamp': ts_iso,
                    'src': src or '',
                    'dst': dst or '',
                    'query_name': qry or '',
                    'query_type': qtype or '',
                    'response': resp or ''
                })
            except Exception as e:
                pass

    cap.close()
    # Save outputs
    import os
    os.makedirs('outputs', exist_ok=True)

    with open('outputs/dns_queries.csv', 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=['timestamp','src','dst','query_name','query_type','response'])
        writer.writeheader()
        for r in dns_rows:
            writer.writerow(r)

    with open('outputs/ips.csv', 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(['ip'])
        for ip in sorted(ips):
            writer.writerow([ip])

    with open('outputs/connections.csv', 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(['src','sport','dst','dport','proto','count'])
        for (src,sport,dst,dport,proto),cnt in sorted(flows.items(), key=lambda x: -x[1]):
            writer.writerow([src,sport,dst,dport,proto,cnt])

    # Save dns json
    with open('outputs/dns_queries.json','w',encoding='utf-8') as f:
        json.dump(dns_rows, f, ensure_ascii=False, indent=2)

    print("Saved outputs to outputs/*.csv and outputs/dns_queries.json")
    print("DNS queries found:", len(dns_rows))
    print("Unique IPs:", len(ips))
    print("Unique flows:", len(flows))

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: python parse_pcap.py <file.pcapng>")
        sys.exit(1)
    parse_pcap(sys.argv[1])