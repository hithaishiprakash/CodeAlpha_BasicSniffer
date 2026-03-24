from scapy.all import sniff, IP, TCP, UDP

# Function to process packets
def process_packet(packet):
    if packet.haslayer(IP):
        ip_layer = packet[IP]

        print("\n--- Packet Captured ---")
        print("Source IP:", ip_layer.src)
        print("Destination IP:", ip_layer.dst)

        # Detect protocol
        if packet.haslayer(TCP):
            print("Protocol: TCP")
            payload = bytes(packet[TCP].payload)
        elif packet.haslayer(UDP):
            print("Protocol: UDP")
            payload = bytes(packet[UDP].payload)
        else:
            print("Protocol: Other")
            payload = b""

        # Print payload safely
        if payload:
            print("Payload:", payload[:50])  # limit output
        else:
            print("Payload: None")

# Start sniffing
print("Starting packet capture... (Capturing 10 packets)")
sniff(prn=process_packet, count=10)