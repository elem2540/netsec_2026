# Wireshark analysis

## Find TLS ClientHello packets
I used this filter to find TLS ClientHello packets:
```text
tls.handshake.type == 1
```
![TLS ClientHello packets](images/filtro1.png)

## Find the known C2 connection
I used this filter to find packets whose Server Name Indication (SNI) contained `syncbridge`:
```text
tls.handshake.extensions_server_name contains "syncbridge"
```
![Known C2 connection](images/filtro2.png)

## Identify the JA4 fingerprint
I inspected the ClientHello of the known C2 connection and found the following JA4 fingerprint:
```text
t13d1516h2_8daaf6152771_9829734ff3cf
```
![JA4 fingerprint](images/ja4.png)

## Find connections with the same JA4 fingerprint
I used this filter to find ClientHello packets with the same JA4 fingerprint:
```text
tls.handshake.ja4 == "t13d1516h2_8daaf6152771_9829734ff3cf"
```
![Matching ClientHello packets](images/ja4matches.png)
I compared the complete JA4 fingerprint because different applications can share some of its parts. The source IP address alone was not enough, since the same PC could run both the malware and a browser.

## Extract the SNI fragments
For each of the eight matching connections, I took the first label of its SNI, consisting of six hexadecimal characters. I kept the connections in capture order and obtained the following fragments:

| Capture order | Fragment |
|---|---|
| 1 | 3a2152 |
| 2 | 2a5daf |
| 3 | 1c627d |
| 4 | dfe655 |
| 5 | 857cfe |
| 6 | a69bbf |
| 7 | dedcc7 |
| 8 | 231018 |

## Build the flag
I joined the fragments in capture order. The final flag is:
```text
netsec{3a21522a5daf1c627ddfe655857cfea69bbfdedcc7231018}
```