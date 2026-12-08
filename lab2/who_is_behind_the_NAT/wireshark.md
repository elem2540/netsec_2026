# Wireshark analysis

## Find the administrator login

I used this filter to find the administrator login request:
```text
http.request.method == "POST" && http.request.uri == "/admin/login"
```
![Administrator login request](images/filtro1.png)
![TCP stream index](images/stream_id.png)

## Select the login connection
The login belongs to TCP stream 67:
```text
tcp.stream == 67
```
![Login connection](images/filtro2.png)

## Find the client's initial SYN
I selected the initial SYN packet with the ACK flag unset:
```text
tcp.stream == 67 && tcp.flags.syn == 1 && tcp.flags.ack == 0
```

![Initial SYN packet](images/filtro3.png)
## Find SYN packets with matching values
I used the observed TTL, window size, MSS and window scale shift of the login SYN to filter the other SYN packets:
```text
ip.src == 198.51.100.7 && tcp.flags.syn == 1 && tcp.flags.ack == 0 && ip.ttl == 63 && tcp.window_size_value == 64240 && tcp.options.mss_val == 1380 && tcp.options.wscale.shift == 2
```
![SYN signature filter](images/filtro4.png)
![SYN packet details](images/pacchetto.png)

## Compare the TCP option order
For each matching SYN, I also checked that the TCP options appeared in the same order as in the login SYN:
```text
MSS → SACK permitted → Timestamps → NOP → Window scale
```
![Matching SYN packets](images/filtro5.png)

Packet 91 had the same signature and belonged to TCP stream 9:
![Packet 91, TCP stream 9](images/stream9.png)

## Extract the X-Trace fragments
I selected stream 9 to inspect its HTTP request:
```text
tcp.stream == 9
```

The request contained `X-Trace: 5-b19d11`, which provided the fifth fragment.
![X-Trace in stream 9](images/streampack9.png)

I repeated the same steps for the other connections with matching SYN signatures and found the following fragments:

| Index | Fragment |
|---|---|
| 1 | c9c6de |
| 2 | af53b3 |
| 3 | c18bd0 |
| 4 | 2028fc |
| 5 | b19d11 |
| 6 | 98d99c |
| 7 | 654edc |
| 8 | 253160 |

## Build the flag
I sorted the fragments from 1 to 8 and joined them without spaces or separators. The final flag is:
```text
netsec{c9c6deaf53b3c18bd02028fcb19d1198d99c654edc253160}
```