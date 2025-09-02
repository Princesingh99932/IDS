import os
import time
import smtplib
import psutil
import threading
from collections import defaultdict, deque
from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, wrpcap, get_if_list
from datetime import datetime
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import logging
from logging.handlers import RotatingFileHandler

# =========================
# Email Settings (update!)
# =========================
ALERT_EMAIL = "ps0299048@gmail.com"       # Sender Gmail (login)
TO_EMAIL = "ps0299048@gmail.com"          # Receiver email
EMAIL_PASSWORD = "kzpd ujia lxln vftr"    # Gmail App Password (16 char)
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587

# =========================
# Logging & PCAP settings
# =========================
LOG_FILE = "alerts.log"
LOG_MAX_BYTES = 10 * 1024 * 1024  # 10 MB (log rotation)
LOG_BACKUP_COUNT = 5              # keep last 5 rotated logs

PCAP_BASE = "alerts_capture"
PCAP_MAX_SIZE = 50 * 1024 * 1024  # 50 MB per PCAP before rotation
pcap_index = 1
pcap_filename = f"{PCAP_BASE}_{pcap_index}.pcap"
pcap_lock = threading.Lock()

# =========================
# Email rate limiting
# =========================
last_email_sent = {}
EMAIL_COOLDOWN = 30   # seconds
email_lock = threading.Lock()

# =========================
# Detection windows/buffers
# =========================
syn_tracker = defaultdict(lambda: deque())
dns_tracker = defaultdict(lambda: deque())
icmp_tracker = defaultdict(lambda: deque())
arp_table = {}

SYN_WINDOW = 10   # seconds window
DNS_WINDOW = 10
ICMP_WINDOW = 10

# Thread-safety for trackers
trackers_lock = threading.Lock()

# =========================
# GUI references
# =========================
root = None
gui_text = None
cpu_label = None
mem_label = None
start_button = None
iface_var = None

# =========================
# Built-in Rules
# =========================
rules = [
    {"name": "SYN Flood", "protocol": "TCP", "flags": "S", "rate_limit": 50, "action": "email_log"},
    {"name": "DNS Flood", "protocol": "UDP", "dst_port": 53, "rate_limit": 30, "action": "email_log"},
    {"name": "ICMP Flood", "protocol": "ICMP", "rate_limit": 20, "action": "email_log"},
    {"name": "Large TCP Payload", "protocol": "TCP", "payload_size": 1500, "action": "email_log"},
    {"name": "Large UDP Payload", "protocol": "UDP", "payload_size": 1500, "action": "email_log"},
    {"name": "Large ICMP Payload", "protocol": "ICMP", "payload_size": 1500, "action": "email_log"},
    {"name": "Suspicious TCP Port 3389", "protocol": "TCP", "dst_port": 3389, "action": "email_log"},
    {"name": "Suspicious UDP Port 1900", "protocol": "UDP", "dst_port": 1900, "action": "email_log"},
    {"name": "ARP Spoofing", "protocol": "ARP", "action": "email_log"}
]

# =========================
# Logging setup (Rotating)
# =========================
logger = logging.getLogger("NIDS")
logger.setLevel(logging.INFO)
if not logger.handlers:
    rotating_handler = RotatingFileHandler(
        LOG_FILE, maxBytes=LOG_MAX_BYTES, backupCount=LOG_BACKUP_COUNT, encoding="utf-8"
    )
    formatter = logging.Formatter("%(asctime)s - %(message)s")
    rotating_handler.setFormatter(formatter)
    logger.addHandler(rotating_handler)

# =========================
# Utility: thread-safe GUI log + file log
# =========================
def safe_gui_log(message: str):
    """
    Show message in GUI & console, and write to rotating file logger.
    Note: logger adds its own timestamp; we add timestamp for GUI/console readability.
    """
    # File log (no extra timestamp here to avoid duplication)
    logger.info(message)

    # Console + GUI with timestamp
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    full_msg = f"[{timestamp}] {message}"
    print(full_msg)

    if root is None or gui_text is None:
        return

    def _append():
        try:
            gui_text.insert(tk.END, full_msg + "\n")
            gui_text.see(tk.END)
        except Exception as e:
            print(f"[GUI LOG ERROR] {e}")

    root.after(0, _append)

# =========================
# Email sending (with rate-limit)
# =========================
def send_email_alert(name, src, dst):
    now = time.time()

    with email_lock:
        # rate-limit by attack name
        last = last_email_sent.get(name, 0)
        if (now - last) < EMAIL_COOLDOWN:
            safe_gui_log(f"[EMAIL SKIPPED] {name} (rate-limit {EMAIL_COOLDOWN}s)")
            return
        last_email_sent[name] = now  # update last sent time

    def _send():
        try:
            msg = MIMEMultipart()
            msg['From'] = ALERT_EMAIL
            msg['To'] = TO_EMAIL
            msg['Subject'] = f"NIDS Alert: {name}"
            body = f"Attack: {name}\nSource: {src}\nDestination: {dst}\nTime: {datetime.now()}"
            msg.attach(MIMEText(body, 'plain'))

            server = smtplib.SMTP(SMTP_SERVER, SMTP_PORT, timeout=15)
            server.ehlo()
            server.starttls()
            server.ehlo()
            server.login(ALERT_EMAIL, EMAIL_PASSWORD)
            server.sendmail(ALERT_EMAIL, TO_EMAIL, msg.as_string())
            server.quit()
            safe_gui_log(f"[EMAIL SENT] {name} from {src} to {dst}")
        except smtplib.SMTPAuthenticationError as e:
            safe_gui_log(f"[ERROR] Gmail auth failed: {e}")
        except Exception as e:
            safe_gui_log(f"[ERROR] Email failed: {e}")

    threading.Thread(target=_send, daemon=True).start()

# =========================
# PCAP rotation + append
# =========================
def rotate_pcap_if_needed():
    """Rotate PCAP if current file exceeds PCAP_MAX_SIZE."""
    global pcap_index, pcap_filename
    try:
        if os.path.exists(pcap_filename):
            size = os.path.getsize(pcap_filename)
            if size >= PCAP_MAX_SIZE:
                pcap_index += 1
                pcap_filename = f"{PCAP_BASE}_{pcap_index}.pcap"
                safe_gui_log(f"[PCAP] Rotated to {pcap_filename} (size limit reached)")
    except Exception as e:
        safe_gui_log(f"[ERROR] PCAP rotate check failed: {e}")

def capture_packet(pkt):
    """Append a packet to current PCAP (with rotation)."""
    try:
        rotate_pcap_if_needed()
        with pcap_lock:
            wrpcap(pcap_filename, pkt, append=True)  # append, don't overwrite
    except Exception as e:
        safe_gui_log(f"[ERROR] PCAP save failed: {e}")

# =========================
# Alert handler
# =========================
def alert_triggered(name, src, dst, pkt):
    safe_gui_log(f"ALERT: {name} from {src} to {dst}")
    capture_packet(pkt)
    send_email_alert(name, src, dst)

# =========================
# Detection functions (thread-safe trackers)
# =========================
def detect_arp_spoofing(packet):
    try:
        if ARP in packet and packet[ARP].op == 2:
            src_ip = packet[ARP].psrc
            src_mac = packet[ARP].hwsrc
            with trackers_lock:
                old_mac = arp_table.get(src_ip)
                if old_mac and old_mac != src_mac:
                    alert_triggered("ARP Spoofing", src_ip, packet[ARP].pdst, packet)
                arp_table[src_ip] = src_mac
    except Exception as e:
        safe_gui_log(f"[ERROR] ARP detect: {e}")

def detect_syn_flood(packet, rule):
    try:
        if not packet.haslayer(IP) or not packet.haslayer(TCP):
            return
        # SYN flag set?
        if not (packet[TCP].flags & 0x02):
            return
        src_ip = packet[IP].src
        now = time.time()
        with trackers_lock:
            syn_tracker[src_ip].append(now)
            # purge old timestamps
            while syn_tracker[src_ip] and now - syn_tracker[src_ip][0] > SYN_WINDOW:
                syn_tracker[src_ip].popleft()
            count = len(syn_tracker[src_ip])
        if count > rule.get("rate_limit", 50):
            alert_triggered(rule['name'], src_ip, packet[IP].dst, packet)
            with trackers_lock:
                syn_tracker[src_ip].clear()
    except Exception as e:
        safe_gui_log(f"[ERROR] SYN detect: {e}")

def detect_dns_flood(packet, rule):
    try:
        if not packet.haslayer(IP) or not packet.haslayer(UDP):
            return
        if packet[UDP].dport != rule.get("dst_port", 53):
            return
        src_ip = packet[IP].src
        now = time.time()
        with trackers_lock:
            dns_tracker[src_ip].append(now)
            while dns_tracker[src_ip] and now - dns_tracker[src_ip][0] > DNS_WINDOW:
                dns_tracker[src_ip].popleft()
            count = len(dns_tracker[src_ip])
        if count > rule.get("rate_limit", 30):
            alert_triggered(rule['name'], src_ip, packet[IP].dst, packet)
            with trackers_lock:
                dns_tracker[src_ip].clear()
    except Exception as e:
        safe_gui_log(f"[ERROR] DNS detect: {e}")

def detect_icmp_flood(packet, rule):
    try:
        if not packet.haslayer(IP) or not packet.haslayer(ICMP):
            return
        src_ip = packet[IP].src
        now = time.time()
        with trackers_lock:
            icmp_tracker[src_ip].append(now)
            while icmp_tracker[src_ip] and now - icmp_tracker[src_ip][0] > ICMP_WINDOW:
                icmp_tracker[src_ip].popleft()
            count = len(icmp_tracker[src_ip])
        if count > rule.get("rate_limit", 20):
            alert_triggered(rule['name'], src_ip, packet[IP].dst, packet)
            with trackers_lock:
                icmp_tracker[src_ip].clear()
    except Exception as e:
        safe_gui_log(f"[ERROR] ICMP detect: {e}")

def detect_large_payload(packet, rule):
    try:
        if not packet.haslayer(IP):
            return
        pkt_len = len(packet)
        required = rule.get("payload_size")
        if required and pkt_len >= required:
            alert_triggered(rule['name'], packet[IP].src, packet[IP].dst, packet)
    except Exception as e:
        safe_gui_log(f"[ERROR] Payload detect: {e}")

def detect_port_rule(packet, rule):
    try:
        if not packet.haslayer(IP):
            return
        if rule.get("protocol", "").upper() == "TCP" and packet.haslayer(TCP):
            if packet[TCP].dport == rule.get("dst_port"):
                alert_triggered(rule['name'], packet[IP].src, packet[IP].dst, packet)
        if rule.get("protocol", "").upper() == "UDP" and packet.haslayer(UDP):
            if packet[UDP].dport == rule.get("dst_port"):
                alert_triggered(rule['name'], packet[IP].src, packet[IP].dst, packet)
    except Exception as e:
        safe_gui_log(f"[ERROR] Port detect: {e}")

# =========================
# Packet processing (rule engine)
# =========================
def match_and_detect(packet):
    try:
        for rule in rules:
            proto = rule.get("protocol", "").upper()
            if proto == "ARP" and packet.haslayer(ARP):
                detect_arp_spoofing(packet)
            elif proto == "TCP" and packet.haslayer(TCP):
                if rule.get("flags") == "S":
                    detect_syn_flood(packet, rule)
                if rule.get("payload_size"):
                    detect_large_payload(packet, rule)
                if rule.get("dst_port"):
                    detect_port_rule(packet, rule)
            elif proto == "UDP" and packet.haslayer(UDP):
                if rule.get("dst_port") == 53:
                    detect_dns_flood(packet, rule)
                if rule.get("payload_size"):
                    detect_large_payload(packet, rule)
                if rule.get("dst_port"):
                    detect_port_rule(packet, rule)
            elif proto == "ICMP" and packet.haslayer(ICMP):
                if rule.get("payload_size"):
                    detect_large_payload(packet, rule)
                if rule.get("rate_limit"):
                    detect_icmp_flood(packet, rule)
    except Exception as e:
        safe_gui_log(f"[ERROR] match_and_detect: {e}")

# =========================
# Scapy callback
# =========================
def packet_callback(pkt):
    try:
        threading.Thread(target=match_and_detect, args=(pkt,), daemon=True).start()
    except Exception as e:
        safe_gui_log(f"[ERROR] packet_callback: {e}")

# =========================
# Sniffing
# =========================
def start_sniffing(interface=None):
    try:
        if interface and interface != "All Interfaces":
            safe_gui_log(f"NIDS starting on {interface} ...")
            sniff(iface=interface, prn=packet_callback, store=False)
        else:
            safe_gui_log("NIDS starting (all interfaces)...")
            sniff(prn=packet_callback, store=False)
    except PermissionError:
        safe_gui_log("[ERROR] Permission denied. Run as Administrator/root or select a specific interface.")
    except Exception as e:
        safe_gui_log(f"[ERROR] sniff: {e}")

def start_sniff_thread(interface=None):
    t = threading.Thread(target=start_sniffing, args=(interface,), daemon=True)
    t.start()

# =========================
# GUI: stats updater
# =========================
def update_sys_stats():
    try:
        cpu = psutil.cpu_percent(interval=None)
        mem = psutil.virtual_memory()
        cpu_label.config(text=f"CPU: {cpu}%")
        mem_label.config(text=f"RAM: {mem.percent}% ({round(mem.used/1024**2)}MB / {round(mem.total/1024**2)}MB)")
    except Exception as e:
        safe_gui_log(f"[ERROR] sys stats: {e}")
    if root:
        root.after(1000, update_sys_stats)

# =========================
# GUI: Start button handler
# =========================
def on_start_clicked():
    sel_iface = iface_var.get().strip()
    if not sel_iface:
        messagebox.showerror("Interface", "Please select a network interface.")
        return
    start_button.config(state=tk.DISABLED)
    start_sniff_thread(sel_iface)
    safe_gui_log(f"Sniffing thread started on '{sel_iface}'.")

# =========================
# Build GUI
# =========================
def build_gui():
    global root, gui_text, cpu_label, mem_label, start_button, iface_var
    root = tk.Tk()
    root.title("Network IDS (NIDS)")
    root.geometry("1000x640")

    # Top bar
    top = ttk.Frame(root, padding=8)
    top.pack(fill=tk.X)

    ttk.Label(top, text="Interface:").pack(side=tk.LEFT)
    iface_var = tk.StringVar()

    # Populate interface list
    try:
        ifaces = ["All Interfaces"] + get_if_list()
    except Exception:
        ifaces = ["All Interfaces"]
    iface_box = ttk.Combobox(top, textvariable=iface_var, values=ifaces, state="readonly", width=40)
    iface_box.current(0)
    iface_box.pack(side=tk.LEFT, padx=8)

    start_button = ttk.Button(top, text="Start IDS", command=on_start_clicked)
    start_button.pack(side=tk.RIGHT)

    cpu_label = ttk.Label(top, text="CPU: --")
    cpu_label.pack(side=tk.LEFT, padx=(16,8))
    mem_label = ttk.Label(top, text="RAM: --")
    mem_label.pack(side=tk.LEFT)

    # Log area
    mid = ttk.Frame(root, padding=8)
    mid.pack(fill=tk.BOTH, expand=True)
    gui_text = scrolledtext.ScrolledText(mid, wrap=tk.WORD)
    gui_text.pack(fill=tk.BOTH, expand=True)

    # Initial status + stats
    safe_gui_log("GUI ready. Select an interface and click 'Start IDS'.")
    root.after(500, update_sys_stats)
    return root

# =========================
# MAIN
# =========================
if __name__ == "__main__":
    # Touch/create log file early (optional)
    try:
        if not os.path.exists(LOG_FILE):
            open(LOG_FILE, "w", encoding="utf-8").close()
    except Exception as e:
        print(f"[LOG INIT ERROR] {e}")

    app = build_gui()
    app.mainloop()

    """
    Testing Commands for Each Rule

SYN Flood (TCP Flags S)

hping3 -S -p 80 --flood <target_ip>


DNS Flood (UDP Port 53)

hping3 -2 -p 53 --flood <target_ip>


ICMP Flood

ping <target_ip> -f -s 1000   # Linux
ping <target_ip> -t -l 1000   # Windows


Large TCP Payload (≥1500 bytes)

hping3 -S -p 80 -d 2000 <target_ip>


Large UDP Payload (≥1500 bytes)

hping3 -2 -p 123 -d 2000 <target_ip>


Large ICMP Payload (≥1500 bytes)

ping <target_ip> -s 2000      # Linux
ping <target_ip> -l 2000      # Windows


Suspicious TCP Port 3389 (RDP)

nmap -p 3389 <target_ip>


Suspicious UDP Port 1900 (SSDP)

nmap -sU -p 1900 <target_ip>


ARP Spoofing

arpspoof -i eth0 -t <target_ip> <gateway_ip>
    """