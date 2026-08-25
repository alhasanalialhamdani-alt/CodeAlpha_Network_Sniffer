import scapy.all as scapy
def process_packet(packet):
    if packet.haslayer(scapy.IP):
        ip_src = packet[scapy.IP].src
        ip_dst = packet[scapy.IP].dst

    protocol = "Unknown"
    if packet.haslayer(scapy.TCP):
     protocol ="TCP"

    elif packet.haslayer(scapy.UDP):
        protocol ="UDP"

    elif packet.haslayer(scapy.ICMP):
        protocol ="ICMP"

        print(f"\n[+] Packet Captured:{ip_src}->{ip_dst}-> | Protocol:{protocol}")

        if packet.haslayer(scapy.Raw):
            try:
                payload = packet[scapy.Raw].load.decode(errors='ignore')
                print(f"[Payload]:{payload}")
            except Exception as e:
                print (f"[Raw payload]:{packet[scapy.Raw].load}")
            else:
                print ("[Payload]:No Raw Data (Empty)")

def start_sniffer(interface):
 print(f"[*]Staring Network Sniffer on interface {interface}...")
 print ("[*]Press Ctrl+C to stop.")
 print ("-"*50)
 scapy.sniff(iface=interface, store=False, prn=process_packet)
if __name__=="__main__":
     target_interface="eth0"
     try:
         start_sniffer(target_interface)
     except KeyboardInterrupt:
         print("\n[-] Sniffer stopped by user.")
     except PermissionError:
         print("\n[!] Error: Please run this script with root privileges.")
