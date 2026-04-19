import time, collections, threading, logging, argparse, sys, os
from datetime import datetime
try:
    from scapy.all import sniff, TCP, IP, conf
    conf.verb = 0
except ImportError:
    print("[ERROR] Run: pip3 install scapy")
    sys.exit(1)
logging.basicConfig(level=logging.INFO, format="%(asctime)s  %(levelname)-8s  %(message)s")
log = logging.getLogger("Detector")
syn_counts = collections.defaultdict(list)
alerted_ips = set()
lock = threading.Lock()
def process_packet(packet):
    if not (packet.haslayer(IP) and packet.haslayer(TCP)):
        return
    tcp = packet[TCP]
    ip = packet[IP]
    if not (tcp.flags & 0x02 and not tcp.flags & 0x10):
        return
    if tcp.dport != MONITOR_PORT:
        return
    src_ip = ip.src
    now = time.time()
    with lock:
        syn_counts[src_ip].append(now)
        cutoff = now - 5
        syn_counts[src_ip] = [t for t in syn_counts[src_ip] if t > cutoff]
        count = len(syn_counts[src_ip])
    if count >= THRESHOLD and src_ip not in alerted_ips:
        log.warning(f"SYN FLOOD DETECTED! Source: {src_ip} | {count} SYNs in 5s")
        with lock:
            alerted_ips.add(src_ip)
        apply_mitigation(src_ip)
def apply_mitigation(ip):
    log.info(f"Blocking {ip} with iptables...")
    os.system("sysctl -w net.ipv4.tcp_syncookies=1")
    os.system(f"iptables -I INPUT 1 -s {ip} -p tcp --dport {MONITOR_PORT} -j DROP")
    os.system(f"iptables -I INPUT 2 -p tcp --dport {MONITOR_PORT} --syn -m limit --limit 10/s --limit-burst 20 -j ACCEPT")
    os.system(f"iptables -I INPUT 3 -p tcp --dport {MONITOR_PORT} --syn -j DROP")
    log.info("Mitigation applied!")
def print_stats():
    while True:
        time.sleep(10)
        now = time.time()
        with lock:
            active = {ip: [t for t in ts if t > now-5] for ip, ts in syn_counts.items()}
            active = {ip: ts for ip, ts in active.items() if ts}
        if active:
            log.info(f"Active sources: {len(active)}")
            for ip in sorted(active, key=lambda x: len(active[x]), reverse=True)[:5]:
                log.info(f"  {ip} -> {len(active[ip])} SYNs in 5s")
        else:
            log.info("No attack traffic detected")
parser = argparse.ArgumentParser()
parser.add_argument("--port", type=int, default=8080)
parser.add_argument("--threshold", type=int, default=20)
args = parser.parse_args()
MONITOR_PORT = args.port
THRESHOLD = args.threshold
log.info(f"Detector started | Port: {MONITOR_PORT} | Threshold: {THRESHOLD} SYNs/5s")
log.info("Waiting for attack traffic...")
threading.Thread(target=print_stats, daemon=True).start()
try:
    sniff(filter="tcp dst port "+str(MONITOR_PORT), prn=process_packet, store=False, iface="lo")
except PermissionError:
    log.error("Run with sudo!")
except KeyboardInterrupt:
    log.info("Detector stopped.")