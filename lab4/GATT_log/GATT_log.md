# GATT log

## Identify the sensor
I applied the following filter to find the advertising packets containing the device name `ENV-MeetingRoom`:
```text 
btcommon.eir_ad.entry.device_name == "ENV-MeetingRoom"
```
![ENV-MeetingRoom](images/filtro1.png)

By inspecting the ADV_IND packets in frames 7, 8 and 9, I identified the Advertising Address (AdvA) of the sensor: `a4:c1:38:b5:e8:37`.

![Advertising Address](images/advA.png)

## Identify the BLE connection
I used the Advertising Address to find the connection request sent by the phone to the sensor:
```text
btle.advertising_address == a4:c1:38:b5:e8:37
```
![BLE connection](images/filtro2.png)

By inspecting the CONNECT_IND packet in frame 10, I found the Access Address assigned to the connection: `0x5030582c`. This address allows me to distinguish the traffic of the target sensor from that of the other sensors.

![Access Address](images/access_address.png)

## Identify the Log Data characteristic
I filtered the Read By Type Response packets, considering only the connection previously identified:
```text
btle.access_address == 0x5030582c && btatt.opcode == 0x09
```
![Log Data](images/filtro3.png)
![UUID](images/uuid.png)

## Filter the notifications
I applied the following filter to isolate the Handle Value Notification packets (opcode 0x1b) associated with the Log Data characteristic of `ENV-MeetingRoom`:
```text
btle.access_address == 0x5030582c && btatt.opcode == 0x1b && btatt.handle == 0x0032
```
![Handle Value Notification](images/filtro4.png)

## Find the flag
I wrote a Python script to extract the sequence numbers, stores the corresponding text fragment in a dictionary and concatenates them to obtain the flag:
```text
netsec{d08b7ba2aef747f76d841279100d49b1}
```
