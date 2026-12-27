
import argparse
from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, ARP


def analyze_packet(packet):
    if IP in packet:
        source = packet[IP].src
        destination = packet[IP].dst
    elif IPv6 in packet:
        source = packet[IPv6].src
        destination = packet[IPv6].dst
    elif ARP in packet:
        source = packet[ARP].psrc
        destination = packet[ARP].pdst
    else:
        source = "Unknown"
        destination = "Unknown"

    if TCP in packet:
        protocol = "TCP"
    elif UDP in packet:
        protocol = "UDP"
    elif ICMP in packet:
        protocol = "ICMP"
    elif ARP in packet:
        protocol = "ARP"
    else:
        protocol = "Other"

    print("-" * 65)
    print("Source IP      :", source)
    print("Destination IP :", destination)
    print("Protocol       :", protocol)
    print("Packet Length  :", len(packet), "bytes")


def main():
    parser = argparse.ArgumentParser(
        description="Python Network Packet Sniffer"
    )
    parser.add_argument(
        "--count", type=int, default=0,
        help="Number of packets to capture; 0 means unlimited"
    )
    parser.add_argument(
        "--filter", default=None,
        help='Optional capture filter, e.g. "tcp"'
    )
    args = parser.parse_args()

    if args.count < 0:
        parser.error("--count cannot be negative")

    print("PACKET SNIFFER STARTED")
    print("Press CTRL+C to stop capturing packets.")

    try:
        sniff(
            prn=analyze_packet,
            count=args.count,
            filter=args.filter,
            store=False
        )
    except PermissionError:
        print("Please run the terminal as Administrator or root.")
    except OSError as error:
        print("Capture error:", error)
        print("Check your network capture permissions and Npcap installation.")
    except KeyboardInterrupt:
        print("\nPacket capture stopped.")


if __name__ == "__main__":
    main()
