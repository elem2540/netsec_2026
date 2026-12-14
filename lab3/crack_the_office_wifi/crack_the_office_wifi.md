# Crack the Office Wi-Fi

## Convert PCAP to Hashcat format
Convert the original packet capture into Hashcat mode 22000 format using `hcxpcapngtool`:
```text
hcxpcapngtool -o capture-3.hc22000 capture-3.pcap
```

## Crack the WPA2 passphrase
Run Hashcat using WPA2 mode (`-m 22000`) and a mask attack (`-a 3`):
```text
hashcat -m 22000 -a 3 capture-3.hc22000 Acme?d?d?d?d?d?d
```

The mask `Acme?d?d?d?d?d?d` generates passwords starting with `Acme` followed by exactly six digits.

Display the recovered passwords:
```text
hashcat -m 22000 capture-3.hc22000 --show
```
![Recover passwords](images/show.png)

**Recovered passwords:**
- `Acme112284`:  incomplete handshake.
- `Acme668783`: complete handshakes and successful traffic decryption.

## Analyze WPA2 handshakes in Wireshark
Display EAPOL authentication packets:
```text
eapol
```
![Eapol filter](images/filtro1.png)

The client associated with `Acme668783` completed all four messages of the WPA2 4-way handshake, while the client associated with `Acme112284` exchanged only messages 1 and 2.

## Decrypt the Wi-Fi traffic
In Wireshark, navigate to:
```text
Edit → Preferences → Protocols → IEEE 802.11 → Decryption keys
```

Enable decryption and add:
```text
Key type: wpa-pwd
Key: Acme668783:Acme-WiFi
```
![Enable decryption](images/decryption.png)

## Find the flag
Display HTTP requests:
```text
http.request
```
![HTTP request filter](images/filtro2.png)

Filter POST requests:
```text
http.request.method == "POST"
```
![HTTP request POST filter](images/filtro3.png)

The relevant request is in packet `1573`:
```text
POST /api/notes HTTP/1.1
Host: intranet.acme.test
Content-Type: text/plain
```

Right-click the packet and select `Follow → TCP Stream` to inspect the HTTP request body.

![TCP flow](images/flag.png)

The final flag is:
```text
netsec{81f2e8756d64f07c48b1eb6fb4716190}
```