import re
import shutil
import subprocess
from pathlib import Path

PCAP_FILENAME = "capture-3.pcap"
C2_DOMAIN = "syncbridge.example"
EXPECTED_CONNECTIONS = 8

TSHARK = shutil.which("tshark") or r"C:\Program Files\Wireshark\tshark.exe"

if __name__ == "__main__":
    path = Path(__file__).resolve().parent / PCAP_FILENAME

    if not path.is_file():
        raise SystemExit(f"Capture file not found: {path}")

    command = [
        TSHARK,
        "-r", str(path),
        "-Y", "tls.handshake.type == 1",
        "-T", "fields",
        "-e", "frame.number",
        "-e", "tcp.stream",
        "-e", "tls.handshake.extensions_server_name",
        "-e", "tls.handshake.ja4",
        "-E", "occurrence=f",
    ]

    try:
        output = subprocess.check_output(
            command,
            text=True,
            encoding="utf-8",
            stderr=subprocess.PIPE,
        )
    except FileNotFoundError:
        raise SystemExit(
            "TShark was not found. Check the TSHARK path."
        )
    except subprocess.CalledProcessError as error:
        raise SystemExit(f"TShark failed:\n{error.stderr}")

    connections = []
    seen_streams = set()

    for line in output.splitlines():
        fields = line.split("\t")

        if len(fields) != 4:
            raise SystemExit(f"Unexpected TShark output: {line!r}")

        packet_number, stream, sni, ja4 = fields

        if not stream:
            continue

        if stream in seen_streams:
            continue

        seen_streams.add(stream)

        if not ja4:
            raise SystemExit(
                f"Missing JA4 in packet {packet_number}, "
                f"TCP stream {stream}."
            )

        connections.append({
            "packet_number": packet_number,
            "stream": stream,
            "sni": sni.lower().rstrip("."),
            "ja4": ja4,
        })

    print(f"Connections with ClientHello: {len(connections)}")

    c2_connections = [
        connection
        for connection in connections
        if connection["sni"] == C2_DOMAIN
        or connection["sni"].endswith("." + C2_DOMAIN)
    ]

    if len(c2_connections) != 1:
        raise SystemExit(
            "Expected one C2 connection, "
            f"found {len(c2_connections)}."
        )

    reference_ja4 = c2_connections[0]["ja4"]

    print(f"C2 SNI: {c2_connections[0]['sni']}")
    print(f"Reference JA4: {reference_ja4}")

    matching_connections = [
        connection
        for connection in connections
        if connection["ja4"] == reference_ja4
    ]

    print(f"\nMatching connections: {len(matching_connections)}")

    for connection in matching_connections:
        print(
            f"Packet {connection['packet_number']} | "
            f"TCP stream {connection['stream']} | "
            f"SNI: {connection['sni']}"
        )

    if len(matching_connections) != EXPECTED_CONNECTIONS:
        raise SystemExit(
            f"Expected {EXPECTED_CONNECTIONS} matches. "
            "Flag generation stopped."
        )

    labels = []

    for connection in matching_connections:
        first_label = connection["sni"].split(".")[0]

        if not re.fullmatch(r"[0-9a-f]{6}", first_label):
            raise SystemExit(
                f"Invalid flag label in SNI: {connection['sni']}"
            )

        labels.append(first_label)

    token = "".join(labels)
    print(f"\nFlag: netsec{{{token}}}")
