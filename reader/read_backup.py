"""A second reader of the format by the same author, from FORMAT.md, SLIP-21 and RFC 8439 alone.

It needs nothing but Python. It serves to check the other one, not to protect real groups:
it does not run in constant time and does not erase secrets.

  read_backup.py FILE SEED_HEX     opens a backup and prints the policy
  read_backup.py --check VECTORS   makes and opens again everything in the vector file
"""
import hashlib
import hmac
import json
import struct
import sys

MAX_COSIGNERS = 20


def blake2b(personalization, *parts):
    return hashlib.blake2b(b"".join(parts), digest_size=32, person=personalization).digest()


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def slip21_key(seed, label):
    master = hmac.digest(b"Symmetric key seed", seed, "sha512")
    return hmac.digest(master[:32], b"\0" + label, "sha512")[32:]


# --- ChaCha20-Poly1305, RFC 8439 ---------------------------------------------------------


def chacha20_block(key, counter, nonce):
    start = list(struct.unpack("<16I", b"expand 32-byte k" + key + struct.pack("<I", counter) + nonce))
    s = start[:]

    def quarter(a, b, c, d):
        for x, y, z, turn in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
            s[x] = (s[x] + s[y]) & 0xFFFFFFFF
            mixed = s[z] ^ s[x]
            s[z] = (mixed << turn | mixed >> (32 - turn)) & 0xFFFFFFFF

    for _ in range(10):
        for column in range(4):
            quarter(column, column + 4, column + 8, column + 12)
        for diagonal in range(4):
            quarter(diagonal, 4 + (diagonal + 1) % 4, 8 + (diagonal + 2) % 4, 12 + (diagonal + 3) % 4)
    return struct.pack("<16I", *((a + b) & 0xFFFFFFFF for a, b in zip(s, start)))


def chacha20(key, nonce, data):
    blocks = range(0, len(data), 64)
    return b"".join(xor(data[at:at + 64], chacha20_block(key, 1 + at // 64, nonce)) for at in blocks)


def tag(key, nonce, associated, sealed):
    def padded(data):
        return data + bytes(-len(data) % 16)

    one_time = chacha20_block(key, 0, nonce)
    r = int.from_bytes(one_time[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(one_time[16:32], "little")
    message = padded(associated) + padded(sealed) + struct.pack("<QQ", len(associated), len(sealed))
    total = 0
    for at in range(0, len(message), 16):
        total = (total + int.from_bytes(message[at:at + 16] + b"\1", "little")) * r % ((1 << 130) - 5)
    return ((total + s) % (1 << 128)).to_bytes(16, "little")


def encrypt(key, nonce, associated, data):
    sealed = chacha20(key, nonce, data)
    return sealed + tag(key, nonce, associated, sealed)


def decrypt(key, nonce, associated, sealed):
    sealed, end = sealed[:-16], sealed[-16:]
    if not hmac.compare_digest(tag(key, nonce, associated, sealed), end):
        return None
    return chacha20(key, nonce, sealed)


# --- The format --------------------------------------------------------------------------


class Refused(Exception):
    pass


def finished(record):
    return record + blake2b(b"ZcashZIP48BkChk1", record)[:4]


def intact(record, name):
    if record[:4] != name:
        raise Refused("Unknown")
    if record[4:8] != b"\1\0\0\0":
        raise Refused("Version")
    if len(record) < 12 or finished(record[:-4]) != record:
        raise Refused("Damaged")
    return record[:-4]


def digest_of(policy):
    return blake2b(b"ZcashZIP48BkDig1", policy)


def approval_value(key, digest, position):
    return blake2b(b"ZcashZIP48BkApp1", key, digest, bytes([position]))


def approval_record(key, policy, position):
    digest = digest_of(policy)
    value = approval_value(key, digest, position)
    return finished(b"Z48A\1\0\0\0" + digest + bytes([position]) + value)


def read_approval(record):
    """The digest, the position and the value of an approval."""
    body = intact(record, b"Z48A")
    if len(body) != 73 or body[40] >= MAX_COSIGNERS:
        raise Refused("Malformed")
    return body[8:40], body[40], body[41:]


def gathered(policy, records):
    """The approval value of each cosigner, by position."""
    values = {}
    for digest, position, value in map(read_approval, records):
        if digest != digest_of(policy):
            raise Refused("OtherPolicy")
        if values.setdefault(position, value) != value:
            raise Refused("Conflict")
    return values


def seal(policy, values):
    """`values`: the approval value of each opener, by position."""
    order = sorted(values)
    head = b"Z48S\1\0\0\0" + digest_of(policy) + bytes([len(order)]) + bytes(order)
    key = blake2b(b"ZcashZIP48BkKey1", head, *(values[i] for i in order))
    locks = b"".join(xor(key, blake2b(b"ZcashZIP48BkLck1", head, values[i])) for i in order)
    return finished(head + locks + encrypt(key, bytes(12), head + locks, policy))


def open_backup(key, file):
    """The policy, the place of this wallet and those that the file lists."""
    body = intact(file, b"Z48S")
    count = body[40] if len(body) > 40 else 0
    end_of_head = 41 + count
    end_of_locks = end_of_head + 32 * count
    head, openers = body[:end_of_head], list(body[41:end_of_head])
    if (count == 0 or len(body) < end_of_locks + 16
            or openers != sorted(set(openers)) or openers[-1] >= MAX_COSIGNERS):
        raise Refused("Malformed")
    digest = body[8:40]
    for n, position in enumerate(openers):
        lock = body[end_of_head + 32 * n:end_of_head + 32 * n + 32]
        value = approval_value(key, digest, position)
        file_key = xor(lock, blake2b(b"ZcashZIP48BkLck1", head, value))
        policy = decrypt(file_key, bytes(12), body[:end_of_locks], body[end_of_locks:])
        if policy is not None:
            if digest_of(policy) != digest:
                raise Refused("NotApproved")
            return policy, position, openers
    raise Refused("NotOurs")


def wallet(seed):
    return slip21_key(seed, b"ZIP-0048 policy backup")


def reason_of(refusal, *arguments):
    try:
        refusal(*arguments)
    except Refused as reason:
        return str(reason)
    return "accepted"


def check(vectors):
    rfc = bytes(range(0x80, 0xA0)), bytes.fromhex("070000004041424344454647"), bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    text = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the "
            b"future, sunscreen would be it.")
    assert encrypt(*rfc, text)[-16:].hex() == "1ae10b594f09e26a7e902ecbd0600691", "RFC 8439, 2.8.2"

    keys = [wallet(bytes([i + 1]) * 64) for i in range(MAX_COSIGNERS)]
    assert [key.hex() for key in keys[:3]] == vectors["approval_keys"]
    files = 0
    for group in vectors["groups"]:
        policy = bytes.fromhex(vectors["policies"][group["policy"]])
        digest = digest_of(policy)
        assert digest.hex() == group["digest"]
        for position, record in enumerate(group["approvals"]):
            assert approval_record(keys[position], policy, position).hex() == record
        for backup in group["backups"]:
            openers = backup["openers"]
            records = [bytes.fromhex(group["approvals"][i]) for i in openers]
            file = seal(policy, gathered(policy, records + records[::-1]))
            assert file.hex() == backup["file"]
            for position in openers:
                assert open_backup(keys[position], file) == (policy, position, openers)
            files += 1

    def as_given(case):
        return keys[case["seed_byte"] - 1], bytes.fromhex(case["file"])

    for case in vectors["unusual"]:
        policy, position, _ = open_backup(*as_given(case))
        assert policy.hex() == vectors["policies"][case["policy"]], case["what"]
        assert position == case["position"], case["what"]
    for case in vectors["for_the_wallet"]:
        assert open_backup(*as_given(case))[1] == case["position"], case["why"]
    for case in vectors["refused"]:
        assert reason_of(open_backup, *as_given(case)) == case["error"], case["why"]

    group = vectors["groups"][0]
    policy = bytes.fromhex(vectors["policies"][group["policy"]])
    for case in vectors["refused_approvals"]:
        records = [group["approvals"][i] for i in case["given"]] + [case["record"]]
        given = [bytes.fromhex(record) for record in records]
        assert reason_of(gathered, policy, given) == case["error"], case["why"]
    print(f"{files} backups made and opened, {len(vectors['unusual'])} unusual ones opened, "
          f"{len(vectors['refused'])} files and {len(vectors['refused_approvals'])} approvals "
          "refused as expected")


def main():
    if sys.argv[1] == "--check":
        with open(sys.argv[2], encoding="utf-8") as source:
            check(json.load(source))
        return
    with open(sys.argv[1], "rb") as source:
        file = source.read()
    try:
        policy, position, openers = open_backup(wallet(bytes.fromhex(sys.argv[2])), file)
    except Refused as reason:
        sys.exit(f"refused: {reason}")
    print(f"cosigner {position + 1} approved this policy; the file lists {[i + 1 for i in openers]}")
    print(policy.hex())


if __name__ == "__main__":
    main()
