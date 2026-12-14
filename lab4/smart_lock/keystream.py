import zlib

SESSIONS = [
    {
        "challenge": "d3e7f62b",
        "read_counter": "ca02",
        "cmd": "1256511802062f1f3d69d2",
        "resp": "1356511802062fab361e74",
    },
    {
        "challenge": "00c1bf52",
        "read_counter": "cb02",
        "cmd": "115151cb244f56cb06c7fe",
        "resp": "135151cb244f56e2175869",
    },
    {
        "challenge": "7b5b7b25",
        "read_counter": "cc02",
        "cmd": "125051b0be8b219d233e29",
        "resp": "135051b0be8b212928498f",
    },
    {
        "challenge": "3aa7372e",
        "read_counter": "cd02",
        "cmd": "115351f142c72ac3272aca",
        "resp": "135351f142c72aea36b55d",
    },
    {
        "challenge": "55084561",
        "read_counter": "ce02",
        "cmd": "1252519eedb5658654957a",
        "resp": "1352519eedb565325fe2dc",
    },
]


def challenge_bytes(sessions):
    found = {}
    for i, s in enumerate(sessions):
        cmd = bytes.fromhex(s["cmd"])
        challenge = bytes.fromhex(s["challenge"])
        ks_part = bytes(c ^ p for c, p in zip(cmd[3:7], challenge))
        print(f"Session {i}: keystream[3:7] = {ks_part.hex()}")
        found.setdefault(ks_part.hex(), []).append(i)
    if len(found) != 1:
        print("Inconsistent values across sessions, check the input data")
    return bytes.fromhex(next(iter(found)))


def counter_bytes(sessions):
    found = {}
    for i, s in enumerate(sessions):
        cmd = bytes.fromhex(s["cmd"])
        read_counter = int.from_bytes(bytes.fromhex(s["read_counter"]), "little")
        used_counter = (read_counter + 1).to_bytes(2, "little")
        ks_part = bytes(c ^ p for c, p in zip(cmd[1:3], used_counter))
        print(f"Session {i}: used_counter={read_counter+1} -> keystream[1:3] = {ks_part.hex()}")
        found.setdefault(ks_part.hex(), []).append(i)
    if len(found) != 1:
        print("Inconsistent values, the 'counter+1' assumption may be incorrect")
    return bytes.fromhex(next(iter(found)))


def opcode_byte(sessions, ks_known):
    found = {}
    for i, s in enumerate(sessions):
        resp = bytes.fromhex(s["resp"])
        ks0 = resp[0] ^ 0x00
        print(f"Session {i}: resp byte0={resp[0]:#04x} -> keystream[0] = {ks0:#04x}")
        found.setdefault(ks0, []).append(i)
    if len(found) != 1:
        print("Inconsistent values, some responses may not indicate success")
    return bytes([next(iter(found))])


def crc_bytes(sessions, ks_so_far):
    found = {}
    for i, s in enumerate(sessions):
        cmd = bytes.fromhex(s["cmd"])
        plain7 = bytes(c ^ k for c, k in zip(cmd[:7], ks_so_far[:7]))
        crc = zlib.crc32(plain7) & 0xFFFFFFFF
        crc_bytes = crc.to_bytes(4, "little")
        ks_part = bytes(c ^ p for c, p in zip(cmd[7:11], crc_bytes))
        print(f"Session {i}: plain7={plain7.hex()} crc={crc:#010x} -> keystream[7:11] = {ks_part.hex()}")
        found.setdefault(ks_part.hex(), []).append(i)
    if len(found) != 1:
        print("Inconsistent values")
    return bytes.fromhex(next(iter(found)))


if __name__ == "__main__":
    print("Challenge bytes (keystream[3:7]")
    ks3_7 = challenge_bytes(SESSIONS)

    print("\nCounter bytes (keystream[1:3])")
    ks1_3 = counter_bytes(SESSIONS)

    print("\nOpcode byte (keystream[0])")
    ks0 = opcode_byte(SESSIONS, None)

    partial = bytearray(11)
    partial[0:1] = ks0
    partial[1:3] = ks1_3
    partial[3:7] = ks3_7

    print("\nCRC bytes (keystream[7:11])")
    ks7_11 = crc_bytes(SESSIONS, bytes(partial))
    partial[7:11] = ks7_11

    keystream = bytes(partial)
    print(f"\nRecovered KEYSTREAM: {keystream.hex()}")
