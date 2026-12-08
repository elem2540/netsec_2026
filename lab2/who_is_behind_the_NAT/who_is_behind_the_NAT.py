import re
from pathlib import Path
from scapy.all import rdpcap, IP, TCP


def calculate_sign(pack):
    ip = pack[IP]
    tcp = pack[TCP]

    options = dict(tcp.options)

    mss = options.get("MSS")
    window_scale = options.get("WScale")
    options_order = tuple(name for name, val in tcp.options)

    return (
        ip.ttl,
        tcp.window,
        mss,
        window_scale,
        options_order,
    )


if __name__ == "__main__":
    path = Path(__file__).resolve().parent / "capture-3.pcap"
    packets = rdpcap(str(path))

    print(f"Loaded packets: {len(packets)}")
    admin_sign = None

    for packet in packets:
        if IP not in packet or TCP not in packet:
            continue

        ip = packet[IP]
        tcp = packet[TCP]
        initial_syn = (int(tcp.flags) & 0x12) == 0x02

        if (
            ip.src == "198.51.100.7"
            and tcp.sport == 30523
            and tcp.dport == 80
            and initial_syn
        ):
            print("\nSYN candidate for login connection")
            print("Destination:", ip.dst)
            print("TTL observed:", ip.ttl)
            print("Window size:", tcp.window)
            print("TCP options:", tcp.options)

            admin_sign = calculate_sign(packet)
            print("Administrator's signature:", admin_sign)

    if admin_sign is None:
        raise SystemExit("Administrator's SYN not found.")

    admin_connections = set()

    for packet in packets:
        if IP not in packet or TCP not in packet:
            continue

        ip = packet[IP]
        tcp = packet[TCP]
        initial_syn = (int(tcp.flags) & 0x12) == 0x02

        if ip.src != "198.51.100.7" or not initial_syn:
            continue

        if calculate_sign(packet) == admin_sign:
            connection = (
                ip.src,
                tcp.sport,
                ip.dst,
                tcp.dport,
            )

            admin_connections.add(connection)

    print(f"\nConnections with the same signature: {len(admin_connections)}")

    for connection in sorted(admin_connections):
        print(connection)

    fragments = {}

    for packet in packets:
        if IP not in packet or TCP not in packet:
            continue

        ip = packet[IP]
        tcp = packet[TCP]

        connection = (
            ip.src,
            tcp.sport,
            ip.dst,
            tcp.dport,
        )

        if connection not in admin_connections:
            continue

        payload = bytes(tcp.payload)

        matches = re.findall(
            rb"(?:^|\r\n)X-Trace:[ \t]*([1-8])-([0-9a-fA-F]{6})[ \t]*\r\n",
            payload,
            flags=re.IGNORECASE,
        )

        for number, fragment in matches:
            number = int(number)
            fragment = fragment.decode("ascii")
            fragments[number] = fragment
    print("\nX-Trace fragments:")

    for number in sorted(fragments):
        print(f"{number}: {fragments[number]}")
    missing = set(range(1, 9)) - set(fragments)

    if missing:
        print("\nMissing fragments:", sorted(missing))
    else:
        token = "".join(fragments[number] for number in range(1, 9))
        print("\nFlag:", "netsec{" + token + "}")
