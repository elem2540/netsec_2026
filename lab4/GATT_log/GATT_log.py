from scapy.all import rdpcap
import re

packets = rdpcap("capture-3.pcap")

ACCESS_ADDRESS = 0x5030582c
HANDLE = 0x0032

fragments = {}

for pkt in packets:

    data = bytes(pkt)

    if len(data) < 25:
        continue

    # Extract the access address
    access_address = int.from_bytes(data[10:14], "little")

    if access_address != ACCESS_ADDRESS:
        continue

    # Check the LLID and L2CAP channel
    if data[14] & 0x03 != 0x02:
        continue

    if int.from_bytes(data[18:20], "little") != 0x0004:
        continue

    # Extract the ATT message
    length = int.from_bytes(data[16:18], "little")
    att = data[20:20 + length]

    if len(att) < 5:
        continue

    # Handle Value Notification
    if att[0] != 0x1b:
        continue

    handle = int.from_bytes(att[1:3], "little")

    if handle != HANDLE:
        continue

    # Extract sequence number and text
    seq = int.from_bytes(att[3:5], "little")
    text = att[5:]

    # Store fragments and remove duplicates
    fragments[seq] = text

# Sort and concatenate the fragments
log = b"".join(
    fragments[seq] for seq in sorted(fragments)
).decode("utf-8")

print(log)

# Extract the flag
flag = re.search(r"netsec\{[^}]+\}", log)

if flag:
    print("\nFlag:", flag.group())
