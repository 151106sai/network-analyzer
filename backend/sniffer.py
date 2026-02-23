from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime
from analyzer import analyze_packet, print_packet

# Store captured packets in a list
captured_packets = []

def process_packet(packet):
    """This function runs on every packet captured"""
    
    if IP in packet:  # Only process packets that have an IP layer
        packet_info = {
            "time": datetime.now().strftime("%H:%M:%S"),
            "src_ip": packet[IP].src,
            "dst_ip": packet[IP].dst,
            "protocol": get_protocol(packet),
            "size": len(packet),
            "flag": detect_threat(packet)
        }
        # These lines must be INSIDE the if block (same indentation as packet_info)
        packet_info = analyze_packet(packet_info)
        captured_packets.append(packet_info)
        print_packet(packet_info)

def get_protocol(packet):
    """Identify the protocol of the packet"""
    if TCP in packet:
        return "TCP"
    elif UDP in packet:
        return "UDP"
    elif ICMP in packet:
        return "ICMP"
    else:
        return "OTHER"

def detect_threat(packet):
    """Basic threat detection — we'll expand this later"""
    if TCP in packet:
        if packet[TCP].flags == 0x02:
            return "⚠️ SYN Scan Detected"
    return "✅ Clean"

def start_sniffing(packet_count=50):
    """Start capturing packets"""
    print("🔍 Starting packet capture... Press CTRL+C to stop\n")
    sniff(filter="ip", prn=process_packet, count=packet_count, store=False)
    print("\n✅ Capture complete!")

if __name__ == "__main__":
    start_sniffing()