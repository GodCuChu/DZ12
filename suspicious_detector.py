import sys
import os
from collections import defaultdict, Counter
from datetime import datetime
import math
import csv

try:
    import pyshark
except Exception as e:
    print("pyshark import error:", e)
    print("Установите tshark + pip install pyshark и попробуйте снова.")
    sys.exit(1)

# --------- Параметры детекции (можно менять) ---------
SCAN_PORT_THRESHOLD = 20        # если один src обращается к >= портух разным dst-портам за WINDOW сек => подозрение на сканирование
SCAN_WINDOW_SECONDS = 60
BEACON_MIN_CALLS = 5           # минимальное число соединений для проверки beaconing
BEACON_MAX_STD_SECONDS = 2.0   # низкое stddev интервалов (в секундах) — признак beaconing
TOP_TALKERS_N = 10
SYN_FLOOD_THRESHOLD = 50       # число SYN без ACK от src -> подозрение
# ----------------------------------------------------

def ts_float(pkt):
    # pyshark sniff_time иногда в pkt.sniff_timestamp или frame_info.time_epoch
    ts = getattr(pkt, 'sniff_timestamp', None)
    if ts:
        try:
            return float(ts)
        except:
            pass
    # fallback
    try:
        return float(pkt.frame_info.time_epoch)
    except:
        return None

def safeget(layer, attr):
    return getattr(layer, attr, None)

def is_http_download(pkt):
    # простая эвристика: http и uri/resp содержит .exe или content-type = application/octet-stream
    try:
        if hasattr(pkt, 'http'):
            http = pkt.http
            # response content-type
            ct = safeget(http, 'content_type')
            if ct and 'application/octet-stream' in ct.lower():
                return True, 'http content-type octet-stream'
            # uri or file extension
            uri = safeget(http, 'request_uri') or safeget(http, 'file_data')
            if uri and ('.exe' in uri.lower() or '.zip' in uri.lower()):
                return True, f'http uri contains exe/zip: {uri}'
            # response filename header?
            cd = safeget(http, 'content_disposition')
            if cd and ('.exe' in cd.lower() or '.zip' in cd.lower()):
                return True, 'content-disposition exe/zip'
            # suspicious user-agent
            ua = safeget(http, 'user_agent')
            if ua and ('curl' in ua.lower() or 'wget' in ua.lower() or 'nikto' in ua.lower()):
                return True, f'suspicious user-agent: {ua}'
    except Exception:
        pass
    return False, ''

def check_tls_sni(pkt):
    try:
        if hasattr(pkt, 'tls'):
            sni = safeget(pkt.tls, 'handshake_extensions_server_name')
            if sni:
                return sni
    except Exception:
        pass
    return None

def analyze_pcap(path):
    cap = pyshark.FileCapture(path, keep_packets=False)
    os.makedirs('outputs', exist_ok=True)
    os.makedirs('plots', exist_ok=True)

    # stats
    ip_counts = Counter()
    flow_counts = Counter()
    src_to_dstports = defaultdict(list)   # src -> list of (dstport, ts)
    src_syn_only = Counter()
    http_alerts = []
    tls_snis = defaultdict(list)
    dns_counts = Counter()
    dns_nxdomain = []
    arp_pairs = defaultdict(list)
    dhcp_msgs = defaultdict(int)

    per_pair_times = defaultdict(list)  # (src,dst,proto) -> list of timestamps

    alerts = []

    print("Parsing:", path)
    for pkt in cap:
        ts = ts_float(pkt)
        if ts is None:
            continue
        ts_dt = datetime.utcfromtimestamp(ts)

        # IP
        src = dst = None
        if hasattr(pkt, 'ip'):
            src = pkt.ip.src
            dst = pkt.ip.dst
        elif hasattr(pkt, 'ipv6'):
            src = pkt.ipv6.src
            dst = pkt.ipv6.dst

        # update top talkers
        if src:
            ip_counts[src] += 1
        if dst:
            ip_counts[dst] += 0  # keep dst present

        # transport
        sport = dport = None
        proto = 'OTHER'
        if hasattr(pkt, 'tcp'):
            proto = 'TCP'
            sport = safeget(pkt.tcp, 'srcport')
            dport = safeget(pkt.tcp, 'dstport')
            flags = safeget(pkt.tcp, 'flags')
            # SYN detection simplistic: flags contains '0x0002' or contains 'S'
            if flags and ('SYN' in flags or 'S' in flags):
                # check if no ACK flag
                if not ('ACK' in flags or 'A' in flags):
                    # count SYN-only
                    if src:
                        src_syn_only[src] += 1
        elif hasattr(pkt, 'udp'):
            proto = 'UDP'
            sport = safeget(pkt.udp, 'srcport')
            dport = safeget(pkt.udp, 'dstport')
        elif hasattr(pkt, 'arp'):
            proto = 'ARP'
            # ARP pairs: who-has / is-at
            try:
                sha = pkt.arp.src_hw_mac
                spa = pkt.arp.src_proto_ipv4
                arp_pairs[spa].append((ts, sha))
            except Exception:
                pass

        # flows
        if src and dst and proto:
            key = (src, sport or '', dst, dport or '', proto)
            flow_counts[key] += 1
            per_pair_times[(src,dst,proto)].append(ts)

        # src -> dst ports for scanning detection
        if src and dport:
            try:
                dp_int = int(dport)
            except:
                dp_int = None
            src_to_dstports[src].append((dport, ts))

        # HTTP checks
        try:
            if hasattr(pkt, 'http'):
                is_dl, reason = is_http_download(pkt)
                if is_dl:
                    note = f"HTTP download from {src} to {dst} at {ts_dt.isoformat()} reason:{reason}"
                    http_alerts.append((ts_dt.isoformat(), src, dst, reason))
                    alerts.append(("HTTP_DOWNLOAD", ts_dt.isoformat(), src, dst, reason))
        except Exception:
            pass

        # TLS / SNI
        sni = check_tls_sni(pkt)
        if sni:
            tls_snis[sni].append((ts, src, dst))
            # if sni looks odd (contains IPs or ascii junk), flag
            if any(ch.isdigit() for ch in sni) and ('.' in sni and not sni.replace('.','').replace('-','').isalnum()):
                alerts.append(("SNI_ODD", ts_dt.isoformat(), src, dst, sni))

        # DNS checks
        try:
            if hasattr(pkt, 'dns'):
                # dns.qry.name may be list-like in pyshark; handle
                q = safeget(pkt.dns, 'qry_name') or safeget(pkt.dns, 'a') or ''
                if q:
                    dns_counts[q] += 1
                # NXDOMAIN detection: rcode == 3 often
                rcode = safeget(pkt.dns, 'rcode')
                if rcode and ('3' in str(rcode) or 'NX' in str(rcode).upper()):
                    dns_nxdomain.append((ts_dt.isoformat(), src, q))
                    alerts.append(("DNS_NXDOMAIN", ts_dt.isoformat(), src, dst, q))
        except Exception:
            pass

        # DHCP checks
        try:
            if hasattr(pkt, 'bootp') or hasattr(pkt, 'dhcp'):
                # count message types if possible
                if hasattr(pkt, 'dhcp'):
                    mtype = safeget(pkt.dhcp, 'message_type')
                    if mtype:
                        dhcp_msgs[mtype] += 1
        except Exception:
            pass

    cap.close()

    # --- analyze scan behaviour (per source) ---
    scan_reports = []
    for src, ports_ts in src_to_dstports.items():
        # group by time window to find bursts
        ports = [p for p,t in ports_ts]
        unique_ports = set(ports)
        if len(unique_ports) >= SCAN_PORT_THRESHOLD:
            # compute window min and max time
            times = [t for p,t in ports_ts]
            if times:
                duration = max(times) - min(times)
            else:
                duration = 0
            # if many ports in small window -> scan
            if duration <= SCAN_WINDOW_SECONDS:
                report = (src, len(unique_ports), duration)
                scan_reports.append(report)
                alerts.append(("PORT_SCAN", datetime.utcfromtimestamp(min(times)).isoformat(), src, f"unique_ports={len(unique_ports)},duration_s={duration}"))
    # --- detect beaconing: low stddev of intervals for a flow ---
    beacon_reports = []
    import statistics
    for pair, times in per_pair_times.items():
        if len(times) >= BEACON_MIN_CALLS:
            # sort times
            times_sorted = sorted(times)
            intervals = [t2 - t1 for t1,t2 in zip(times_sorted, times_sorted[1:])]
            if len(intervals) >= BEACON_MIN_CALLS-1:
                mean = statistics.mean(intervals)
                std = statistics.pstdev(intervals) if len(intervals)>0 else 0
                if std <= BEACON_MAX_STD_SECONDS and mean>0:
                    # beacon-like behaviour
                    src,dst,proto = pair
                    beacon_reports.append((src,dst,proto,len(times_sorted), mean, std))
                    alerts.append(("BEACON", datetime.utcfromtimestamp(times_sorted[0]).isoformat(), src, dst, proto, f"count={len(times_sorted)},mean={mean:.2f},std={std:.2f}"))

    # --- SYN flood detection ---
    syn_reports = []
    for src, count in src_syn_only.items():
        if count >= SYN_FLOOD_THRESHOLD:
            syn_reports.append((src, count))
            alerts.append(("SYN_FLOOD", datetime.utcfromtimestamp(0).isoformat(), src, f"syn_only_count={count}"))

    # --- write outputs ---
    # suspicious_activity.csv columns: type, timestamp, src, dst, proto/extra, note
    out_csv = 'outputs/suspicious_activity.csv'
    with open(out_csv, 'w', newline='', encoding='utf-8') as f:
        w = csv.writer(f)
        w.writerow(['type','timestamp','src','dst','proto_or_field','note'])
        for a in alerts:
            # normalize varying alert tuple lengths
            t = a[0]
            rest = a[1:]
            # pad to 5 fields
            while len(rest) < 4:
                rest = rest + ('',)
            w.writerow((t,)+rest[:4])

    # write top talkers
    top_talkers = ip_counts.most_common(TOP_TALKERS_N)
    with open('outputs/top_talkers.csv','w',newline='',encoding='utf-8') as f:
        w = csv.writer(f)
        w.writerow(['ip','count'])
        for ip,c in top_talkers:
            w.writerow([ip,c])

    # write scan summary
    with open('outputs/scan_summary.csv','w',newline='',encoding='utf-8') as f:
        w = csv.writer(f)
        w.writerow(['src','unique_ports','duration_s'])
        for r in scan_reports:
            w.writerow(r)

    # write human-readable alerts log
    with open('outputs/alerts.log','w',encoding='utf-8') as f:
        for a in alerts:
            f.write(str(a) + "\n")

    print("Saved suspicious_activity:", out_csv)
    print("Saved alerts.log and auxiliary CSVs (top_talkers, scan_summary).")
    return

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: python suspicious_detector.py <file.pcapng>")
        sys.exit(1)
    analyze_pcap(sys.argv[1])