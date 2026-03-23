from scapy.all import sniff, IP, TCP, UDP
from datetime import datetime

def process_packet(packet):
    """
    Extracts basic features from captured packets.
    """
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol = packet[IP].proto
        payload_size = len(packet[IP].payload)
        
        # Determine protocol name and extract specific features
        proto_name = "Other"
        src_port = 0
        dst_port = 0
        flags = ""
        
        if TCP in packet:
            proto_name = "TCP"
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            flags = str(packet[TCP].flags)
        elif UDP in packet:
            proto_name = "UDP"
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        
        # In a real IDS, these features are aggregated into a 'Flow' using a moving window
        # For our initial Phase 1, we will just parse and print them to verify extraction works.
        print(f"[{timestamp}] {proto_name} | {src_ip}:{src_port} -> {dst_ip}:{dst_port} | Size: {payload_size} bytes | Flags: {flags}")

def start_sniffer(interface=None, packet_count=0):
    """
    Starts the Scapy sniffer. 
    packet_count=0 means sniff indefinitely.
    """
    if interface:
        print(f"[*] Starting AI IDS Packet Sniffer on interface: {interface} ...")
    else:
        print("[*] Starting AI IDS Packet Sniffer on default interface ...")
        
    print("[*] Press Ctrl+C to stop.")
    
    # prn calls process_packet for every intercepted packet
    sniff(iface=interface, prn=process_packet, store=False, count=packet_count)

if __name__ == "__main__":
    # Test the sniffer by capturing indefinitely (or limit by changing packet_count)
    try:
        start_sniffer()
    except KeyboardInterrupt:
        print("\n[*] Sniffer stopped by user.")
    except Exception as e:
        print(f"\n[!] Error: {e}")
        print("[!] Note: On Windows, Scapy requires Npcap (https://npcap.com/) to be installed.")
