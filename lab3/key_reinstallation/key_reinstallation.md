# Key Reinstallation

## Capture the handshake
I applied the eapol filter to inspect the frames involved in the WPA2 4-way handshake:
```text
eapol
```
![Eapol filter](images/filtro1.png)
![Apple device](images/destination_address.png)

## Filter the frames sent by the device with MAC address 3c:22:fb:d1:fe:f5
The initial handshake between the access point and the client occurs in frames 52–55. Later, frames 353–354 contain another exchange of messages 3 and 4. 
By examining the source and destination addresses of the EAPOL frames, I identified the client with MAC address 3c:22:fb:d1:fe:f5 and I used this filter to isolate the frames sent by this device:
```text
wlan.ta == 3c:22:fb:d1:fe:f5 && wlan.fc.protected == 1
```
![Frames sent by 3c:22:fb:d1:fe:f5](images/filtro2.png)

## Analyze the frames sent by the device with MAC address 3c:22:fb:d1:fe:f5
I noticed that several frames transmitted by the same client have repeated PNs. This is important because reusing the same encryption key and CCMP nonce can result in the reuse of the same keystream.
I selected frames 192 and 425:

![Packet 192](images/pack192.png)
![Packet 425](images/pack425.png)
As we can see the packets 192 and 425 share the same PN, but the size is different:

| Packets     | 192                 | 425                 | 
|-------------|---------------------|---------------------|
| Transmitter | `3c:22:fb:d1:fe:f5` | `3c:22:fb:d1:fe:f5` |
| PN          | 0x000000000008      | 0x000000000008      |
| Size        | 1423 bytes          | 238 bytes           |

I chose these two frames because packet 192 matches the size of expense-form.txt. This means that I can use the document as plaintext to recover the encryption keystream and decrypt the payload of packet 425.

## Find the flag
To do this I wrote a Python script to recover the keystream through XOR and obtain the flag:
```text
netsec{c404583e6823216e80adc3885aa0c35c}
```