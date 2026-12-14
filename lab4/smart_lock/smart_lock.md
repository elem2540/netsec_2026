# Smart lock

## ATT traffic analysis
I applied the following filter to inspect the ATT packets exchanged between the application and the smart lock:
```text
btatt
```
![Btatt filter](images/filtro1.png)

By analyzing the packets, I noticed that the same sequence of ATT operations occurs across different BLE connections, including Read Requests, Write Requests and Handle Value Notifications.

## Identifying the packet fields
I selected packet 15 and inspected the following fields:
- `btle.access_address`: identifies the BLE connection;
- `btatt.handle`: identifies the GATT attribute involved in the operation;
- `btatt.opcode`: identifies the type of ATT operation;
- `btatt.value`: contains the data exchanged between the application and the smart lock.
![Packet fields](images/pack15.png)

| ATT opcode | Command handle | Access address |
|---|---|---|
| `0x12` | `0x0015` | `0x6200fba4` |

The selected packet is a Write Request containing an 11-byte value, which is consistent with the frame length specified in the challenge.

## Read Request and Response
I applied the following filter to isolate the packets involved in reading GATT attributes:
```text
btatt.opcode == 0x0a || btatt.opcode == 0x0b
```
![Read Request and Response](images/filtro2.png)

According to the challenge, the application reads the command counter at the beginning of each connection. The Read Request identifies the attribute involved, while the corresponding Read Response contains the value returned by the smart lock.

## Analyzing a single BLE connection
I used the Access Address identified in packet 15 to isolate the packets belonging to the same BLE connection:
```text
btle.access_address == 0x6200fba4
```
![Access Address filter](images/filtro4.png)

This allows me to analyze the sequence of ATT operations within a single connection, distinguishing attribute reads, command writes and notifications.

## Handle Value Notifications
I applied the following filter to analyze the notifications sent by the smart lock:
```text
btatt.opcode == 0x1b
```
![Handle Value Notifications](images/filtro3.png)
![Handle Value](images/filtro5.png)

| Packet number | ATT opcode | Handle | Challenge  |
|-----|------|--------|------------|
| 14  | 0x1b | 0x0012 | `d3e7f62b` |
| 36  | 0x1b | 0x0012 | `00c1bf52` |
| 62  | 0x1b | 0x0012 | `7b5b7b25` |
| 83  | 0x1b | 0x0012 | `3aa7372e` |
| 104 | 0x1b | 0x0012 | `55084561` |

I identified five 4-byte notifications associated with handle `0x0012`. By comparing their Value fields, I noticed that a different challenge is transmitted in each BLE connection.
