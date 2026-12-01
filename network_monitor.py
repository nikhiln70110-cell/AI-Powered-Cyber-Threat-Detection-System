
import psutil
import time

print("=" * 55)
print("       AI CYBER THREAT DETECTION SYSTEM")
print("             LIVE NETWORK MONITOR")
print("=" * 55)

# Get initial network statistics
previous = psutil.net_io_counters()

try:
    while True:

        time.sleep(2)

        # Get latest network statistics
        current = psutil.net_io_counters()

        # Calculate changes over 2 seconds
        sent_bytes = current.bytes_sent - previous.bytes_sent
        received_bytes = current.bytes_recv - previous.bytes_recv

        sent_packets = current.packets_sent - previous.packets_sent
        received_packets = current.packets_recv - previous.packets_recv

        # Calculate per-second rates
        sent_kbps = sent_bytes / 1024 / 2
        received_kbps = received_bytes / 1024 / 2

        sent_pps = sent_packets / 2
        received_pps = received_packets / 2

        # Display live information
        print("\n-------------------------------------------")
        print("LIVE NETWORK STATISTICS")
        print("-------------------------------------------")

        print(f"Upload Speed:   {sent_kbps:.2f} KB/s")
        print(f"Download Speed: {received_kbps:.2f} KB/s")

        print(f"Packets Sent:     {sent_pps:.2f} packets/sec")
        print(f"Packets Received: {received_pps:.2f} packets/sec")

        # Update previous values
        previous = current

except KeyboardInterrupt:
    print("\nNetwork monitoring stopped.")
