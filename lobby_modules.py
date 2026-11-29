import hashlib
import weapon_modules
from saved_worlds import load_saved_worlds
import zlib
import zipfile
import rudnya_match_source as rudnya
from matchmaker_047 import Matchmaker, ObserverCompatibilityError
#!/usr/bin/env python3
"""Survarium lobby probe server.

Standalone (needs only `cryptography`): no tools/ package, no hash checks, no Frida.
It reproduces the proven 0.69 lobby entry chain and logs every byte, so you can see
where a different client build (e.g. 0.44) stops following it:

  1. TCP  :65000  frame #0 -> 0x0D request_secure_data (RSA-1024 public key)
                  frame #1 -> 0x0B sign_in_success (lobby UDP address)
  2. UDP  :65001  client seq >= 2 -> 0x80 connection_successful
  3. stage 1 only: the 21-message lobby init sequence with an EMPTY inventory

Stages:
  --stage 0   login + sign-in + acks only (find out whether the client gets this far)
  --stage 1   also send the init sequence (default)

Client launch args (same as the main project):
  survarium.exe -server=127.0.0.1:65000 -account_name=test -account_password=test -silent_login_client

Everything is written to probe_log.txt (full hex of every frame / datagram).
"""
import argparse
import asyncio
import datetime
import lzma
import socket
import json
import random  # [SOLO EDIT 7/7] random solo map
import struct
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

LOG_PATH = Path('probe_log.txt')
KEY_PATH = Path('probe_key.pem')
_log_file = None


# --------------------------------------------------------------------------- logging
def log(msg):
    line = '[%s] %s' % (datetime.datetime.now().strftime('%H:%M:%S.%f')[:-3], msg)
    _log_file.write(line + '\n')
    _log_file.flush()
    print(line, flush=True)


def hexdump(data, maxlen=1024):
    shown = data[:maxlen]
    rows = []
    for i in range(0, len(shown), 16):
        chunk = shown[i:i + 16]
        hx = ' '.join('%02x' % b for b in chunk)
        asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        rows.append('    %04x  %-47s  %s' % (i, hx, asc))
    if len(data) > maxlen:
        rows.append('    ... (%d more bytes)' % (len(data) - maxlen))
    return '\n'.join(rows)


# --------------------------------------------------------------------------- identity
def load_or_create_key():
    if KEY_PATH.exists():
        key = serialization.load_pem_private_key(KEY_PATH.read_bytes(), password=None)
    else:
        key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        KEY_PATH.write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        log('generated new RSA-1024 key -> %s' % KEY_PATH)
    return key


def public_key_der(key):
    return key.public_key().public_bytes(serialization.Encoding.DER,
                                         serialization.PublicFormat.PKCS1)


def try_decrypt(key, body):
    """Best effort: the client probably sends credentials encrypted with our key.
    The exact framing around the ciphertext is unknown, so try every 128-byte window."""
    hits = []
    for off in range(0, min(len(body) - 127, 64)):
        try:
            hits.append((off, key.decrypt(body[off:off + 128], padding.PKCS1v15())))
        except Exception:
            pass
    return hits


def read_lpstr(data, pos):
    n = data[pos]
    pos += 1
    if n == 0xff:
        n = struct.unpack_from('<H', data, pos)[0]
        pos += 2
    return data[pos:pos + n].decode('utf-8', 'replace'), pos + n


def describe_hello(body):
    """Frame #0 as sent by the 0.46e7 client: 01 01 | login | client version | tag | u32 | u32."""
    try:
        if body[0] != 1:
            return None
        login, pos = read_lpstr(body, 2)
        version, pos = read_lpstr(body, pos)
        tag, pos = read_lpstr(body, pos)
        return 'login=%r client_version=%r tag=%r trailing=%s' % (login, version, tag, body[pos:].hex(' '))
    except Exception:
        return None


def describe_credentials(key, body):
    """Frame #1: 02 | u32 length | RSA block. Plaintext = 20-byte value + 01 01 | login | 00000000."""
    try:
        if body[0] != 2 or len(body) != 5 + struct.unpack_from('<I', body, 1)[0]:
            return None
        plain = key.decrypt(body[5:], padding.PKCS1v15())
        login, _ = read_lpstr(plain, 22)
        return 'decrypted OK (%d bytes): 20-byte value=%s login=%r' % (len(plain), plain[:20].hex(), login)
    except Exception:
        return None


# --------------------------------------------------------------------------- TCP framing
async def read_exact(reader, n):
    buf = b''
    while len(buf) < n:
        chunk = await reader.read(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


async def read_frame(reader):
    first = await read_exact(reader, 1)
    if first is None:
        return None
    if first[0] == 0:
        raw = await read_exact(reader, 4)
        if raw is None:
            return None
        size = struct.unpack('<I', raw)[0]
    else:
        size = first[0]
    body = await read_exact(reader, size) if size else b''
    if size and body is None:
        return None
    return size, body


def build_frame(body):
    if len(body) < 256:
        return bytes([len(body)]) + body
    return b'\x00' + struct.pack('<I', len(body)) + body


def msg_request_secure_data(pubkey, pw_type=0):
    return (bytes([0x0D, pw_type & 0xff, 0x00]) + struct.pack('<I', len(pubkey))
            + pubkey + struct.pack('<I', 0))


def msg_sign_in_success(ip, port, account_id=1):
    return (bytes([0x0B, 0x00]) + struct.pack('<I', account_id)
            + socket.inet_aton(ip)[::-1] + struct.pack('<H', port))


# --------------------------------------------------------------------------- UDP packet header
def packet_envelope(data):
    """Header is 3 bytes; if bit 7 of the terminal byte is set the real terminal
    byte sits at the packet tail (chain of up to 37 bytes)."""
    if len(data) < 3:
        return None
    terminal, end, count = data[2], len(data), 1
    while terminal & 0x80:
        if end <= 3 or count >= 37:
            return None
        end -= 1
        terminal = data[end]
        count += 1
    return end, terminal


def normalize_pkt(data):
    env = packet_envelope(data)
    if env is None:
        return None
    end, terminal = env
    return data[:2] + bytes([terminal]) + data[3:end]


def parse_header(data):
    """-> (client_seq9, client_ack9, bundled, terminal)"""
    env = packet_envelope(data)
    if env is None:
        return None
    _, terminal = env
    seq = data[0] | ((terminal & 2) << 7)
    ack = data[1] | ((terminal & 4) << 6)
    return seq, ack, bool(terminal & 1), terminal


def build_header(server_seq9, ack9, ackbits=0):
    term = ((server_seq9 >> 8) & 1) << 1
    term |= ((ack9 >> 8) & 1) << 2
    term |= (ackbits & 0x0f) << 3
    return bytes([server_seq9 & 0xff, ack9 & 0xff, term])


# --------------------------------------------------------------------------- ordered fragmentation
CHUNK_BYTES = 900
MAX_PARTS = 255
FRAGMENTED = (0x83, 0x87, 0x89, 0x8a, 0x97)  # same rule in lobby_transport84, catalog_parts, result_parts


def ordered_parts(message):
    """Messages over 902 bytes are split: [0xff, opcode, uid, index, (count on part 0)] + 900 bytes."""
    message = bytes(message)
    if message[0] not in FRAGMENTED or len(message) <= CHUNK_BYTES + 2:
        return (message,)
    payload = message[2:]
    count = (len(payload) + CHUNK_BYTES - 1) // CHUNK_BYTES
    if count > MAX_PARTS:
        raise ValueError('needs %d fragments, maximum is %d' % (count, MAX_PARTS))
    return tuple(bytes((0xff, message[0], message[1], i)) + (bytes((count,)) if i == 0 else b'')
                 + payload[i * CHUNK_BYTES:(i + 1) * CHUNK_BYTES] for i in range(count))


# --------------------------------------------------------------------------- lobby messages
def parse_range(text):
    """'1-700' -> (1, 700); a single number '700' means 1-700."""
    text = text.strip().replace(' ', '')
    if '-' in text:
        lo, hi = (int(x) for x in text.split('-', 1))
    else:
        lo, hi = 1, int(text)
    if not (1 <= lo <= hi <= 2047):
        raise SystemExit('bad range %r: use A-B with 1 <= A <= B <= 2047, e.g. 1-700' % text)
    return lo, hi


def lpstr(s):
    b = s.encode('utf-8') if isinstance(s, str) else s
    if len(b) < 0xff:
        return bytes([len(b)]) + b
    return b'\xff' + struct.pack('<H', len(b)) + b


def msg_connection_successful(account_id=1, svmask=-1, uid=0):
    return (bytes([0x80, uid & 0xff, 0, 1]) + struct.pack('<Q', account_id)
            + struct.pack('<i', 1) + bytes([0]) + b'\x00\x00\x00\x00'
            + struct.pack('<i', svmask))


NAME = 'Player'
PLAYER_NAMES = {}
PLAYER_MATCH_MAPS = {}
MAP_CATALOG_PATH = Path(__file__).with_name('magic_list.json')


def load_match_maps():
    """Load match map identifiers and collision checksums from magic_list.json."""
    data = json.loads(MAP_CATALOG_PATH.read_text(encoding='utf-8'))
    maps = []
    for name, checksum in data.items():
        if not name.startswith('level_'):
            continue
        try:
            checksum = int(checksum, 16) if isinstance(checksum, str) else int(checksum)
        except (TypeError, ValueError):
            log('[MAPS] ignored invalid checksum for %s: %r' % (name, checksum))
            continue
        if 0 <= checksum <= 0xffffffff:
            maps.append((name, checksum))
    if not maps:
        raise RuntimeError('magic_list.json contains no usable level_* maps')
    return tuple(sorted(maps))


MATCH_MAPS = load_match_maps()
def training_maps(catalog):
    # IDs used by the client's singleplayer_match_maps.options dropdowns.
    modes = {'br': 0, 'tdm': 1, 'ctp': 2, 'ah': 4, 'slr_vn': 6}
    weathers = {'day': 1, 'rain': 2, 'evn': 3}
    result = {}
    for name, _ in catalog:
        parts = name.split('_', 3)
        if len(parts) == 4 and parts[1].isdigit() and parts[2] in weathers and parts[3] in modes:
            result[int(parts[1]), modes[parts[3]], weathers[parts[2]]] = name
    return result


BOT_TRAINING_MAPS = training_maps(MATCH_MAPS)
PROGRESS = struct.pack('<BBIII', 100, 0, 0, 0, 0)  # level 100, unlocked, xp, prev, next


STARTER = False
STACK_IDS = []
EQUIP_REPLY = '87'   # what is sent after an equipment request: 87 (full profile, confirmed to work), 88 (profile update) or both
SCAN_VALID = None   # stage 4: (lo, hi) range of dictionary ids sent in the 0x8a table, to find which ids exist
SCAN = False   # stage 3: warehouse filled with consecutive template ids, to read their names in the game
# starter loadout (ids exist in the 0.46 dictionary: scavenger_torso_1, scavenger_legs_1, ppsh, ammo_7.62x25)
# Warehouse content for client 0.47: (instance id, dictionary id, quantity, stackable)
# "stackable" must match the client's dictionary (item_categories -> is_stackable): ammo etc. = True,
# weapons / armour = False. It decides whether the record has 8 extra bytes (see rec47).
STARTER_ITEMS = [(1, 31, 1, False), (2, 45, 1, False), (3, 106, 1, False), (4, 50, 60, True)]
ITEMS = []                      # filled in __main__ according to --stage / --items / --scan
EQUIP = {2: (31, 1), 4: (45, 1), 7: (106, 1), 8: (50, 60)}   # slot -> (dictionary id, count); slot numbers are from 0.69, unverified
PROFILE_EQUIP = {1: EQUIP, 2: {}, 3: {}}
ACTIVE_PROFILE = 1

def set_active_profile(profile):
    global ACTIVE_PROFILE, EQUIP
    if profile not in PROFILE_EQUIP:
        return False
    ACTIVE_PROFILE = profile
    EQUIP = PROFILE_EQUIP[profile]
    return True
EQUIP_ON = False                # --equip: also put the starter items on the character (profile)
MATCH_PROFILE_MODE = 'source'
MATCH_WORLD_MODE = 'local'


def match_profile_for(client_ip):
    """Optionally overlay selected lobby slots on the source-verified kit."""
    name = PLAYER_NAMES.get(client_ip, NAME)
    # The lobby records wearable equipment in slots 0..6. The old overlay
    # copied only torso, legs and boots (2, 4, 6), which dropped gloves and
    # other equipped armor pieces. Carry every currently equipped wearable
    # slot into the frozen match profile; weapon and ammo slots remain mode-specific.
    armor_slots = tuple(range(7))
    slots_for_mode = {
        # Lobby layout: primary 7/ammo 8, sidearm 10/ammo 9.
        'primary': armor_slots + (7, 8),
        'sidearm': armor_slots + (10, 9),
        'ammo': (8, 9),
        'weapons': armor_slots + (7, 10, 8, 9),
        'all': tuple(i[4] for i in rudnya.DUMMY_ITEMS if i[4] in EQUIP) + tuple(sorted(set(EQUIP) - {i[4] for i in rudnya.DUMMY_ITEMS})),
    }
    selected_slots = slots_for_mode.get(MATCH_PROFILE_MODE, ())
    if not selected_slots or not EQUIP_ON:
        log('[MATCH PROFILE] player=%s; source starter kit (mode=%s)' %
            (name, MATCH_PROFILE_MODE))
        return name, None
    by_id = {item[1]: item for item in ITEMS}
    items = [] if MATCH_PROFILE_MODE == 'all' else list(rudnya.DUMMY_ITEMS)
    index_by_slot = {item[4]: i for i, item in enumerate(items)}
    selected = []
    for slot in selected_slots:
        if slot not in EQUIP:
            continue
        dictionary_id, amount = EQUIP[slot]
        lobby_item = by_id.get(dictionary_id)
        if not lobby_item:
            continue
        _instance, item_id, _old_amount, stackable = lobby_item
        # Keep the lobby instance ID so the match serializer can attach the
        # modules stored for this exact weapon in modules_state.json.
        replacement = (_instance, item_id, amount, stackable, slot)
        if slot in index_by_slot:
            items[index_by_slot[slot]] = replacement
        else:
            # Additional equipped armor slots (including gloves) are valid
            # profile records too; add them rather than silently omitting them.
            index_by_slot[slot] = len(items)
            items.append(replacement)
        selected.append((slot, item_id, amount, _instance))
    log('[MATCH PROFILE] player=%s mode=%s overlay=%s' % (name, MATCH_PROFILE_MODE, selected))
    return name, items if selected else None


def match_profile_signature(profile):
    """Fingerprint the exact item records used by both snapshot capture and play."""
    _name, items = profile
    effective = rudnya.DUMMY_ITEMS if items is None else items
    normalized = [list(item) for item in sorted(effective, key=lambda item: item[4])]
    payload = json.dumps({
        'mode': MATCH_PROFILE_MODE,
        'equip_enabled': bool(EQUIP_ON),
        'items': normalized,
    }, sort_keys=True, separators=(',', ':')).encode('utf-8')
    return hashlib.sha256(payload).hexdigest()


def match_map_for(client_ip):
    selected = PLAYER_MATCH_MAPS.get(client_ip)
    if selected == 'shooting_range':
        return 'shooting_range', 0x507f73ae
    if isinstance(selected, tuple) and len(selected) == 2:
        return selected
    return 'level_01_day_tdm', 0xc572c924


def get_play_maps():
    """Return every usable level; the matchmaker rotates through this list."""
    return MATCH_MAPS


def resolve_observer_game_dir(requested, executable):
    """Find the game binaries folder when server files were unpacked nearby."""
    script_dir = Path(__file__).resolve().parent
    candidates = [Path(requested), script_dir, Path.cwd()]
    for base in (script_dir, *list(script_dir.parents[:4]), Path.cwd(), *list(Path.cwd().parents[:4])):
        candidates.extend((base / 'game' / 'binaries' / 'x86',
                           base / 'binaries' / 'x86'))
    seen = set()
    for candidate in candidates:
        resolved = candidate.expanduser().resolve()
        key = str(resolved).lower()
        if key in seen:
            continue
        seen.add(key)
        if (resolved / executable).is_file():
            return resolved
    return Path(requested).expanduser().resolve()


def match_item_record(inst, dictionary_id, amount, stackable, slot):
    """Serialize match gear using the same item wire layout as lobby 0x89/0x87."""
    item_id = dictionary_id if slot in rudnya.TYPE_SLOTS else rudnya.ITEM_BASE + inst
    record = struct.pack('<IHI', item_id, dictionary_id,
                         amount if stackable else 1_000_000)
    if not stackable:
        record += bytes(8)
    record += b'\0\0' + struct.pack('<I', 0) + weapon_modules.wire(inst, dictionary_id)
    return record


def item_record(inst, tid, qty):
    return struct.pack('<IIHHI4B', inst, qty, 0, tid, tid, 0, 0, 0, 0)


def profile_payload(with_tail=True):
    """Profile list as the 0.47 client reads it (survarium.exe 0x5b5e90 and the tail in 0x600e80).
    EQUIP maps a slot number (0..22) of profile 1 to (dictionary id, count); every id must also be in ITEMS."""
    by_id = {it[1]: it for it in ITEMS}
    profile_equips = {}
    for profile in (1, 2, 3):
        eq = {}
        if EQUIP_ON:
            for slot, (tid, count) in PROFILE_EQUIP[profile].items():
                if tid in by_id:
                    eq[slot] = (by_id[tid], count)
                else:
                    log('equip: dictionary id %d (slot %d) is not in the warehouse list, skipped' % (tid, slot))
        profile_equips[profile] = eq
    used = []
    for eq in profile_equips.values():
        for slot in sorted(eq):
            if eq[slot][0] not in used:
                used.append(eq[slot][0])
    refs = {it[0]: i for i, it in enumerate(used)}
    body = bytearray((3, len(used)))                      # number of profiles, number of item records
    for p in (1, 2, 3):
        slots = profile_equips[p]
        body += struct.pack('<BBI', 0, 1, p)
        body += lpstr('Profile %d' % p) + struct.pack('<I', sum(1 << slot for slot in slots))
        for slot in sorted(slots):
            it, count = slots[slot]
            body += struct.pack('<HH', refs[it[0]], count)
        body += rudnya.pocket_slots() + bytes(16)
    for it in used:
        # The equipped profile uses dictionary IDs for consumable stacks.
        # 600FD0 resolves only non-consumable instances against the warehouse.
        # Sending warehouse instance 54 for bandage type 66 makes a later
        # pocket move refer to artefact type 54 and crashes items_cook.
        inst, tid, qty, stackable = it
        body += rec47(tid if stackable else inst, tid, qty, stackable)
    # tail: one u32 per profile, selected profile id, u8 level, three u32 (xp, previous, next level xp)
    # Model cache compares profile ID and this per-profile revision (6cc650).
    # Content-derived revision also survives server restarts and duplicate requests.
    revision = zlib.crc32(body) & 0xffffffff
    tail = struct.pack('<3I', revision, revision, revision) + struct.pack('<I', ACTIVE_PROFILE) + struct.pack('<BIII', 100, 0, 0, 0)
    return bytes(body) + (tail if with_tail else b'')


def profile_header():
    return (b'\x00' + lpstr(NAME) + lpstr('') + struct.pack('<Q', 1) + struct.pack('<I', 0)
            + struct.pack('<I', 0) + struct.pack('<I', 0xFFFFFFFF) + b'\x00' + b'\x00' + b'\x00')


def m_87(uid):  # profile push (everything the client needs about the profiles)
    return bytes((0x87, uid & 255)) + profile_header() + profile_payload()


def m_88(uid):
    """OTHER lobby character update (not the local model; do not use for equip).
    Historical analysis: (survarium.exe handler at 0x6079ee): the same profile set as in 0x87 (header, profiles,
    item records) followed by one u32, but without the tail of 0x87. The client passes it to 0x6351f0, which
    updates a secondary lobby character."""
    return bytes((0x88, uid & 255)) + profile_header() + profile_payload(False) + struct.pack('<I', 0)


def m_85(uid): return bytes((0x85, uid & 255, 0))
def _lzma_chunk(raw):
    return min((lzma.compress(raw, format=lzma.FORMAT_RAW,
                              filters=[{'id': lzma.FILTER_LZMA2, 'dict_size': 4096, 'preset': 9,
                                        'lc': lc, 'lp': lp, 'pb': 2}])
                for lc, lp in ((0, 2), (1, 0))), key=len)


def rec47(inst, tid, qty, stackable):
    """One warehouse record as the 0.47 client reads it (survarium.exe: 0x601090 and 0x5b6a50):
         u32 instance id, u16 dictionary id (0 would be an empty slot -> the UI crashes on id[0]),
         u32 quantity,
         [only if the item is NOT stackable: u32, u32 (unknown, zeros)],
         u8 n1 + n1*(u32,u32), u8 n2 + n2*(u32,u32,u64,u8), u32, u8 n3 + n3*(u32,u8,u8)"""
    r = struct.pack('<IHI', inst, tid, qty)
    if not stackable:
        r += struct.pack('<II', 0, 0)
    return r + b'\x00' + b'\x00' + struct.pack('<I', 0) + weapon_modules.wire(inst, tid)


def m_workshop_item(uid, inst, action=0x0b):
    """Native item-change notification, including workshop model rebuild.

    6077E0 dispatches 83 to 60803B; request type 45 reaches 6085F0.
    Its subtype 0B reaches 608CF0. 83 has a UID (descriptor 5FD863).
    5B6900 reads rec47, then 6DB550 reloads this instance from inventory
    and calls 6CAB80 to rebuild the workshop's own item/model copy.
    """
    if action not in (0x0a, 0x0b):
        raise ValueError('invalid workshop action')
    item = next(it for it in ITEMS if it[0] == inst)
    return bytes((0x83, uid & 255, 0x45, action)) + rec47(*item)



# ---- stage 5: which items are stackable? -------------------------------------------------------------------
# The client reads a warehouse record with 8 more bytes when the item is NOT stackable. Here every tested id gets
# a 59-byte unit that the client parses to exactly the same end whatever the answer is, but which makes it log
# different "no dictionary item with id[N]" lines:
#   not stackable: record(25) + filler(17, id B1) + filler(17, id B2)       -> log: B1, B2
#   stackable    : record(17) + marker(17, id A)  + known armour id 31 (25) -> log: A
# A comes from STACK_A, B1/B2 from STACK_B (ids that are known not to exist). parse_stack_log.py reads the log.
STACK_A = list(range(373, 477))
STACK_B = list(range(477, 682))
STACK_KNOWN_NON_STACKABLE = 31


def stack_probe_units(ids):
    out = bytearray()
    for k, v in enumerate(ids):
        u = bytearray(59)
        struct.pack_into('<IH', u, 0, k + 1, v)                      # header of the tested record
        struct.pack_into('<I', u, 6, 1)                              # quantity
        struct.pack_into('<H', u, 21, STACK_A[k % len(STACK_A)])     # marker (client reads it if v is stackable)
        struct.pack_into('<H', u, 29, STACK_B[(2 * k) % len(STACK_B)])      # filler 1 (if v is not stackable)
        struct.pack_into('<H', u, 38, STACK_KNOWN_NON_STACKABLE)     # known valid armour id (if v is stackable)
        struct.pack_into('<H', u, 46, STACK_B[(2 * k + 1) % len(STACK_B)])  # filler 2 (if v is not stackable)
        out += u
    return bytes(out)


def m_89_stackprobe(uid):
    ids = STACK_IDS
    chunk = _lzma_chunk(stack_probe_units(ids))
    return bytes((0x89, uid & 255)) + struct.pack('<II', 3 * len(ids), len(chunk)) + chunk


def m_89(uid):  # warehouse: u32 number of records, u32 compressed size, LZMA2 stream with the records
    head = bytes((0x89, uid & 255))
    if not ITEMS:
        return head + bytes(12)           # empty warehouse (confirmed: the client accepts it)
    chunk = _lzma_chunk(b''.join(rec47(*it) for it in ITEMS))
    return head + struct.pack('<II', len(ITEMS), len(chunk)) + chunk


def m_8b(uid): return bytes((0x8b, uid & 255)) + struct.pack('<7I', 1000000, 1000000, 0, 1000000, 0, 0, 0)
def m_8f(uid): return bytes((0x8f, uid & 255, 0)) + lpstr(NAME)
FACTION_FILE = Path(__file__).with_name('faction_state.json')

def load_faction():
    try:
        value = json.loads(FACTION_FILE.read_text(encoding='utf-8'))['active_faction']
        if type(value) is int and value in (1, 2, 3, 4):
            return value
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return 1

ACTIVE_FACTION = load_faction()

def select_faction(payload):
    global ACTIVE_FACTION
    if len(payload) != 4 or payload[0] != 0x4a or payload[2] != 0:
        return False
    value = payload[3]
    if value not in (1, 2, 3, 4):
        return False
    temporary = FACTION_FILE.with_suffix('.tmp')
    temporary.write_text(json.dumps({'active_faction': value}), encoding='utf-8')
    temporary.replace(FACTION_FILE)
    ACTIVE_FACTION = value
    return True

def m_9d(uid): return bytes((0x9d, uid & 255)) + struct.pack('<BIIBH', 1, 0x420, 0, ACTIVE_FACTION, 0)
def m_b0(uid): return bytes((0xb0, uid & 255, 6, 0, 0))
def m_92(uid):
    """Opcode 0x92 (survarium.exe parser 0x6047a0): u8 n1 + n1*12 bytes, u8, u32 n2 + n2*24 bytes,
    u32 n3 + n3*8 bytes, u32, u8. The client sets readiness bit 0x04 for it; without this message the lobby
    never leaves the "loading data" screen (it needs bits 0x80,0x20,0x10,0x08,0x04,0x02,0x01)."""
    return bytes((0x92, uid & 255)) + bytes(15)
def m_ac(uid): return bytes((0xac,)) + struct.pack('<i', 3600) + struct.pack('<i', 0) + b'\x00'
def m_ae(uid): return bytes((0xae, uid & 255)) + struct.pack('<I', 0)
def m_91(uid): return bytes((0x91, uid & 255)) + struct.pack('<I', 0)
def m_96(uid): return bytes((0x96, uid & 255, 0x0f))
def m_94(uid): return bytes((0x94, uid & 255)) + struct.pack('<I', 0) + bytes(10)


def m_8a(uid):
    """Shop price table, 0.47 layout (survarium.exe 0x6039d0): u8 flag, u8 index, then an LZMA2 stream with
    8-byte packed records (price 19 bits, price 19 bits, dictionary id 11 bits at bit 38, flags...).
    The 0.69 layout had no 'flag' byte, so the client took the first byte of the LZMA data (0xE0) as the index
    and crashed in 0x6a4830. An empty table (no records) is enough to enter the lobby.
    Stage 4: one record per dictionary id lo..hi. For an id that is not in the dictionary the client only writes
    "no dictionary item with id[N]" to its log and goes on, so the log tells which ids exist."""
    if SCAN_VALID:
        lo, hi = SCAN_VALID
        raw = b''.join(struct.pack('<Q', (1 << 63) | (i << 38)) for i in range(lo, hi + 1))
    else:
        # Test prices: first field 100 for gear, 1 for stackable items.
        # Purchase handling is intentionally pending protocol capture.
        raw = b''.join(struct.pack('<Q', (1 << 63) | (tid << 38) | (1 if stack else 100))
                       for inst, tid, qty, stack in ITEMS)
    return bytes((0x8a, uid & 255, 0, 0)) + _lzma_chunk(raw)


def m_89_crash(uid):
    """Stage 4 only, sent last: one record with dictionary id 0. The client then crashes on id[0] and writes
    an error report with its complete log (the report is what we want to read). 250 records with id 0 is the
    variant that was observed to crash the client."""
    return bytes((0x89, uid & 255)) + struct.pack('<II', 250, 0) + bytes(4)   # the variant that is known to crash


def m_8d(uid):
    return bytes((0x8d, uid & 255)) + struct.pack('<6I4fIB', 1000, 1000, 1000, 0, 1000,
                                                  1000, 1.0, 1.0, 1.0, 1.0, 1, 0)


def m_8e(uid):
    # 0.47 uses the faction id as an array index; row zero is the neutral slot.
    rows = bytes(12) + b''.join(struct.pack('<III', f, 0, 360000) for f in (1, 2, 3, 4))
    return bytes((0x8e, uid & 255, len(rows) // 12)) + rows + bytes((ACTIVE_FACTION, 0))


SKILL_FILE = Path(__file__).with_name('solo_skills.json')


def skill_rows(entries):
    if not isinstance(entries, list) or len(entries) > 255:
        raise ValueError('invalid skill list')
    data = bytearray([len(entries)])
    for skill_id, rank in entries:
        data.extend(struct.pack('<HB', skill_id, rank))
    return bytes(data)


def m_8c(uid):
    try:
        rows = skill_rows(json.loads(SKILL_FILE.read_text(encoding='utf-8')))
    except FileNotFoundError:
        rows = bytes(1)
    except (OSError, ValueError, TypeError, struct.error) as exc:
        log('[SKILLS] cannot load saved skills: %r' % (exc,))
        rows = bytes(1)
    # Client 0x601240 reads level, three u32s, count, then u16/u8 pairs.
    return bytes((0x8c, uid & 255)) + struct.pack('<BIII', PROGRESS[0], 0, 0, 0) + rows


# Same order as the proven 0.69 server (fake_server.INIT_BUILDERS).
INIT = [(0x87, m_87), (0x85, m_85), (0x89, m_89), (0x8b, m_8b), (0x8f, m_8f),
        (0x9d, m_9d), (0x92, m_92), (0xb0, m_b0), (0xb0, m_b0), (0xb0, m_b0), (0xac, m_ac),
        (0x8a, m_8a), (0x8d, m_8d), (0x96, m_96), (0x8e, m_8e), (0x8c, m_8c),
        (0x91, m_91), (0x94, m_94), (0x89, m_89), (0x87, m_87), (0x94, m_94),
        (0xae, m_ae)]
NO_UID = (0xac, 0xae)  # these two do not consume a uid


# --------------------------------------------------------------------------- servers

# ---- client requests (opcode 0x45) -------------------------------------------------------------------------
# Decoded from the client code (survarium.exe, builder at 0x6014b7) and from real packets:
#   45 <msg no> 00 <u32 profile> <u8 n> n * { u32 instance, u16 dictionary id, u8 from slot, u8 to slot,
#                                              u32 quantity, u32 ? }  <u32> <u32 request counter>
#   slot 100 (0x64) means "not equipped" (the warehouse). "Move" entries come in the order the player did them.
#   45 <msg no> 0b <u32> <lpstr name> <u32>   = install a modification (not answered yet, only logged)
STATE_FILE = Path('profile_state.json')
EXTRA_PROFILE_STATE_FILE = Path('profiles_2_3_state.json')

def save_equip_state():
    try:
        STATE_FILE.write_text(json.dumps({str(k): list(v) for k, v in PROFILE_EQUIP[1].items()}), encoding='utf-8')
        extra = {'active_profile': ACTIVE_PROFILE, 'profiles': {str(profile): {str(slot): list(item) for slot, item in PROFILE_EQUIP[profile].items()} for profile in (2, 3)}}
        EXTRA_PROFILE_STATE_FILE.write_text(json.dumps(extra), encoding='utf-8')
    except OSError as exc:
        log('could not save equipment state: %r' % exc)

def load_equip_state():
    try:
        data = json.loads(STATE_FILE.read_text(encoding='utf-8'))
        return {int(k): (int(v[0]), int(v[1])) for k, v in data.items()}
    except (OSError, ValueError, KeyError, IndexError):
        return None

def load_extra_profile_state():
    try:
        data = json.loads(EXTRA_PROFILE_STATE_FILE.read_text(encoding='utf-8'))
        profiles = data.get('profiles', {})
        result = {profile: {int(slot): (int(item[0]), int(item[1])) for slot, item in profiles.get(str(profile), {}).items()} for profile in (2, 3)}
        active = int(data.get('active_profile', 1))
        return result, (active if active in PROFILE_EQUIP else 1)
    except (OSError, ValueError, TypeError, KeyError, IndexError):
        return {2: {}, 3: {}}, 1
def parse_equip_request(body):
    """body = bytes after '45 <msg no>' ; returns (profile id, [(inst, tid, from, to, qty, extra), ...])."""
    if body[0] != 0x00:
        raise ValueError('not an equipment request')
    profile, = struct.unpack_from('<I', body, 1)
    n = body[5]
    entries = [struct.unpack_from('<IHBBII', body, 6 + 16 * i) for i in range(n)]
    return profile, entries


WEAPON_AMMO = {int(tid): value for tid, value in json.loads(
    Path(__file__).with_name('weapon_ammo.json').read_text(encoding='ascii')).items()}


def ensure_sidearm_ammo(equip):
    weapon = equip.get(10)
    if not weapon or weapon[0] not in WEAPON_AMMO:
        return
    compatible, reserve = WEAPON_AMMO[weapon[0]]
    primary = WEAPON_AMMO.get(equip.get(7, (None, 0))[0], ((), 0))[0]
    # The client can send the two ammo stacks in either order.
    primary_slot = 8
    for slot in (8, 9):
        tid, qty = equip.get(slot, (None, 0))
        if tid in primary and qty > 0:
            primary_slot = slot
            break
    sidearm_slot = 9 if primary_slot == 8 else 8
    tid, qty = equip.get(sidearm_slot, (None, 0))
    if tid in compatible and qty > 0:
        return
    other_tid, other_count = equip.get(primary_slot, (None, 0))
    if not primary and other_tid in compatible and other_count > 0:
        return
    stock = {tid: qty for _, tid, qty, stack in ITEMS if stack}
    for tid in compatible:
        remaining = stock.get(tid, 0)
        if tid == other_tid:
            remaining -= other_count
        if remaining > 0:
            equip[sidearm_slot] = (tid, min(reserve, remaining))
            return


def limit_pocket_counts(equip):
    # The six character pockets advertised by rudnya.pocket_slots() have depth 2.
    for slot in range(13, 19):
        if slot in equip:
            tid, count = equip[slot]
            if count <= 0:
                del equip[slot]
            elif count > 2:
                equip[slot] = (tid, 2)


def apply_equip_entries(profile, entries):
    equip = PROFILE_EQUIP[profile]
    by_id = {it[1]: it for it in ITEMS}
    for inst, tid, frm, to, qty, extra in entries:
        if frm != 100 and frm in equip and equip[frm][0] == tid and frm != to:
            del equip[frm]
        if to != 100:
            if tid in by_id:
                equip[to] = (tid, qty)
            else:
                log('  equip request: dictionary id %d is not in the warehouse list, ignored' % tid)
    limit_pocket_counts(equip)
    if any(frm in (7, 10) or to in (7, 10) for _, _, frm, to, _, _ in entries):
        ensure_sidearm_ammo(equip)
# Diagnostic redirect only; NOT a game server or map-loading implementation.
RANGE_PORT = 65002
RANGE_MATCH_ID = 1
# Collision world checksum from this 0.47b2 shooting_range client log.
RANGE_MAP_CHECKSUM = 0x507f73ae
RANGE_FLAG = 0
RANGE_TOKEN = 1


def range_static_info():
    """0.47 static match: local player uses the lobby profile/item wire format.
    No lobby-only revision/XP tail: DD reads exactly 5b5d40 per slot.
    """
    slots = [profile_header() + profile_payload(False)]
    for i in range(1, 20):
        slots.append(bytes((3,)) + lpstr('') + lpstr('')
                     + struct.pack('<QIII', 0, 0, 0, 0xffffffff)
                     + bytes(5))
    # u16 simulation rate (probe value), u8 player count, u32 match id,
    # three flags, reserved byte, u16 level id, config name, 20+20+40 bytes.
    return (b''.join(slots) + struct.pack('<HBI4BH', 30, 1, RANGE_MATCH_ID, 0, 0, 0, 0, 0)
            + lpstr('shooting_range') + bytes(80))


def range_static_message():
    raw = range_static_info()
    chunk = _lzma_chunk(raw)
    # DD descriptor 662626 has flags 0x20: one reliable message UID.
    # Application reader 6282f0: local slot u8, collision checksum u32, then raw LZMA2.
    body = b'\xdd\x00\x00' + struct.pack('<I', RANGE_MAP_CHECKSUM) + chunk
    if len(body) > 900:
        raise ValueError('static message exceeds unfragmented probe limit')
    return body


def range_redirect(uid, host, port, match_id, flag, token):
    encoded = host.encode('ascii')
    if not encoded or len(encoded) > 63:
        raise ValueError('redirect host must have 1..63 ASCII bytes')
    return (bytes((0x82, uid & 255, len(encoded))) + encoded
            + struct.pack('<HIBI', port, match_id, flag, token))


# ===== [SOLO EDIT 1/6] client-run local match (lobby 0x83 sub 0x5B), with or without bots =====
# Read from survarium.exe 0.47b2 (static reading):
#   lobby 6077E0 case 0x83 -> 60803B: u8 sub-type, table 608568/60853C; sub 0x5B -> 6080EA -> 60CB70:
#   u8 kind -> network_client vtable+0x6C = 629990: u32 compressed size, raw LZMA2 options
#   (same decompressor as 0xDD), block 0 marked, kind stored (vtable+0x74), level loaded.
#   Level loader 626B40: kind != 0 -> 629AC0 (first state, joins options players 0..count-1,
#   bot setup 714DF0). kind 0 = the 0xDD path, where the single-player flag alone crashes in
#   the bot tick 715050. 0x83 is an ordered message: it carries the message id byte.
#   (Tries: a bare type 0xCA was dropped, "invalid message type: 202"; sub 0x55 is the achievements
#   reply 60BD90 and crashed in achievement_notification_status_entry push_back.)
SOLO_KIND = 1             # any non-zero kind takes the local path; 2 is treated differently in 629AC0
SOLO_MATCH_ID = 0xFFFFFFFF
SOLO_BOTS = 0             # --bots N: bot players in blocks 1..N
SOLO_BOT_TEAM = 1         # odd bots join team 1; even bots join the player's team 0
SOLO_BOT_ITEMS_STRIDE = 100000   # keep each bot's copied gear instances separate from the player's inventory
SOLO_BOT_FIRST_NAMES = ('Димка', 'Толян', 'Толик', 'Андрюха', 'Сеня', 'Лёлик', 'Трофим', 'Миша',
                        'Серега', 'Петя', 'Киря', 'Алик', 'Аристарх', 'Стас', 'Эдик', 'Капитан',
                        'Прапор', 'Доктор')
SOLO_BOT_SECOND_NAMES = ('Батон', 'Сизый', 'Маслина', 'Меткий', 'Заяц', 'Череп', 'Малой', 'Косой',
                         'Рашпиль', 'Дуб', 'Сталкер', 'Пупкин', 'Змей', 'Космос', 'Север', 'Шпала',
                         'Мухомор', 'Пистон')
# Bot AI block, reader 5B61F0 + tail in 5B5D40 (read only when the block's AI index != -1):
#   8 x 32-bit, 22 x 32-bit, u32 fire-queue count, 9 x u32, count x (u32, u32, u32, u32, 32-bit),
#   then u8, u8, 32-bit, u8, u8. Field names and order: GUESS from the option names below.
# Values: gameplay/players/ai_players.options of the 0.47b2 client, players.0.difficulty_0.
SOLO_BOT_VISION = (35.0, 1.6, 0.05, 35.0, 4.0, 4.0, 0.25, 1.0)  # EXE 7558B0: fov, aspect, near, far, increase, decrease, inertia, velocity
SOLO_BOT_HEARING = (30.0, 5.0, 1.0, 5.0)   # shot, walk, crouch, sprint radius
SOLO_BOT_PID = (0.005, 0.2, 0.0, 0.03, 0.1)  # mass, proportional, integral, derivational, max output (heading and pitch)
SOLO_BOT_NOISE = ((0.5, 0.02), (0.5, 0.04))  # (deviation, max) heading, pitch
SOLO_BOT_AIM = (16.0, 0.65, 0.65, 0.05)    # aim distance squared (GUESS: squared), stand / crouch capsule, heading too large
SOLO_BOT_TIMES = (1000, 2000, 200, 200, 200, 500, 100, 6000, 500)  # tick, shoot after aim, hit / vision / sound reaction, kill series, enemy change, cull down, death reaction (ms)
SOLO_BOT_FIRE_QUEUE = ((15, 15, 10, 10, 10.0), (10, 10, 3, 3, 30.0))  # interval min/max, length min/max, distance
SOLO_BOT_TAIL = (0, 0, 0, 40, 0)  # two u8 fields, u32 difficulty index (755760: difficulty_%d), hit chance, forgive headshots


def solo_ai_block(level=1, first_name_index=0, nickname_index=0):
    """The AI parameter block a bot's profile block ends with."""
    if not 1 <= level <= 5:
        raise ValueError('bot level must be 1..5')
    # Native ai_players.options: players[0,4,8,12,16].difficulty_0.
    # The difficulty suffix remains 0: levels are separate AI player entries.
    pid_values = SOLO_BOT_PID if level == 1 else (0.005, 0.8, 0.0, 0.05, 0.5)
    aim = SOLO_BOT_AIM if level == 1 else ((7.0, 7.5, 8.0, 8.0)[level - 2] ** 2, 0.43, 0.43, 0.05)
    times = SOLO_BOT_TIMES if level == 1 else (1000, 200, 40, 40, 40, 200, 40, 6000, 500)
    tail = (first_name_index, nickname_index, 0, (40, 90, 95, 100, 100)[level - 1], 0)
    pid = struct.pack('<5f', *pid_values)
    noise = b''.join(struct.pack('<2f', *pair) for pair in SOLO_BOT_NOISE)
    data = struct.pack('<8f', *SOLO_BOT_VISION) + struct.pack('<4f', *SOLO_BOT_HEARING)
    data += pid + pid + noise + struct.pack('<4f', *aim)
    data += struct.pack('<I', len(SOLO_BOT_FIRE_QUEUE)) + struct.pack('<9I', *times)
    for queue in SOLO_BOT_FIRE_QUEUE:
        data += struct.pack('<4If', *queue)
    return data + struct.pack('<BBIBB', *tail)


def solo_bot_names(count):
    """Build distinct first-name/nickname pairs from the client's native Russian bot-name lists."""
    pairs = [(first, second) for first in SOLO_BOT_FIRST_NAMES for second in SOLO_BOT_SECOND_NAMES]
    random.shuffle(pairs)
    return ['%s %s' % pair for pair in pairs[:count]]


# Extracted from the 0.47 game.options and ai_players.options.
SOLO_ITEM_LEVELS = {3: 3,
 9: 1,
 12: 1,
 13: 3,
 14: 2,
 15: 1,
 16: 2,
 17: 1,
 18: 1,
 19: 2,
 24: 1,
 25: 1,
 27: 1,
 28: 1,
 29: 1,
 31: 1,
 32: 1,
 33: 2,
 34: 1,
 35: 1,
 36: 2,
 37: 1,
 38: 1,
 39: 2,
 40: 2,
 41: 1,
 42: 1,
 43: 1,
 44: 1,
 45: 1,
 46: 1,
 47: 2,
 48: 2,
 49: 1,
 55: 1,
 56: 3,
 58: 2,
 59: 2,
 60: 1,
 61: 1,
 62: 2,
 63: 3,
 64: 1,
 77: 3,
 79: 4,
 80: 2,
 83: 1,
 84: 1,
 85: 1,
 86: 1,
 87: 2,
 88: 1,
 89: 1,
 90: 1,
 102: 1,
 106: 1,
 107: 1,
 108: 1,
 109: 1,
 110: 1,
 111: 3,
 112: 3,
 113: 3,
 114: 3,
 115: 4,
 116: 1,
 117: 2,
 118: 2,
 119: 2,
 120: 1,
 121: 2,
 122: 1,
 123: 2,
 124: 2,
 125: 2,
 126: 3,
 127: 1,
 128: 2,
 129: 2,
 130: 2,
 131: 1,
 132: 2,
 133: 4,
 134: 4,
 135: 4,
 136: 4,
 137: 4,
 138: 4,
 139: 4,
 141: 3,
 142: 3,
 143: 2,
 144: 3,
 145: 3,
 146: 3,
 149: 3,
 196: 4,
 197: 4,
 198: 4,
 199: 4,
 200: 4,
 201: 4,
 202: 4,
 203: 4,
 204: 4,
 205: 4,
 206: 4,
 207: 4,
 208: 4,
 209: 4,
 210: 4,
 211: 4,
 212: 4,
 216: 3,
 220: 4,
 222: 4,
 303: 4,
 305: 4,
 306: 3,
 307: 4,
 308: 4,
 309: 4,
 310: 5,
 311: 5,
 312: 5,
 313: 5,
 314: 5,
 315: 5,
 316: 5,
 317: 5,
 318: 5,
 319: 5,
 320: 5,
 321: 2,
 324: 2,
 325: 1,
 326: 1,
 327: 3,
 328: 3,
 329: 3,
 330: 3,
 332: 1,
 333: 1,
 334: 2,
 335: 4,
 336: 4,
 337: 1,
 338: 3,
 345: 1,
 346: 1,
 347: 2,
 348: 2,
 349: 2,
 350: 1,
 351: 1,
 352: 1,
 353: 1,
 354: 1,
 355: 1,
 363: 5,
 364: 5,
 365: 5,
 366: 3,
 367: 2,
 735: 4,
 738: 4,
 739: 1,
 740: 5,
 742: 2,
 743: 2,
 744: 2,
 745: 1,
 746: 1,
 747: 1,
 748: 1,
 749: 1,
 750: 1,
 751: 1,
 752: 1,
 753: 1,
 754: 1,
 755: 1,
 756: 1,
 763: 4,
 764: 4,
 765: 4,
 766: 2,
 767: 3,
 768: 3,
 769: 4,
 770: 5,
 816: 1,
 817: 1,
 818: 1,
 820: 3,
 822: 3,
 823: 3,
 824: 2,
 825: 3,
 826: 3,
 827: 2,
 828: 3,
 829: 2,
 830: 3,
 831: 3,
 832: 3,
 833: 4,
 834: 4,
 835: 3,
 836: 1,
 837: 1,
 838: 2,
 839: 1,
 843: 2,
 851: 3,
 881: 4,
 882: 4,
 883: 4,
 884: 4,
 885: 4,
 886: 4,
 887: 4,
 888: 4,
 889: 3,
 890: 3,
 891: 3,
 892: 1,
 893: 3,
 894: 3,
 905: 2,
 906: 2,
 907: 2,
 908: 2,
 909: 4,
 910: 4,
 911: 1,
 912: 1,
 913: 2,
 914: 2,
 915: 4,
 916: 4,
 917: 1,
 918: 1,
 919: 4,
 920: 4,
 921: 2,
 922: 2,
 923: 4,
 924: 4,
 926: 4,
 927: 4,
 928: 4,
 929: 4,
 930: 4,
 931: 4,
 932: 4,
 933: 4,
 934: 4,
 935: 4,
 936: 4,
 937: 4,
 938: 4,
 939: 4,
 940: 4,
 941: 4,
 942: 4,
 943: 4,
 944: 3,
 945: 4,
 946: 4,
 947: 4,
 948: 4,
 952: 2,
 953: 5,
 954: 5,
 955: 5,
 956: 5,
 957: 5,
 965: 1,
 966: 5,
 977: 4,
 978: 4,
 982: 5,
 983: 5,
 984: 4,
 985: 5,
 988: 1,
 989: 1,
 990: 1,
 991: 1,
 992: 3,
 993: 3,
 994: 3,
 995: 3,
 996: 3,
 997: 3,
 998: 3,
 999: 3,
 1000: 3,
 1001: 3,
 1002: 3,
 1003: 3,
 1004: 3,
 1006: 5,
 1007: 5,
 1008: 5,
 1009: 5,
 1010: 5,
 1011: 5,
 1012: 5,
 1013: 5,
 1016: 2,
 1017: 5,
 1018: 4,
 1020: 5,
 1056: 4,
 1068: 5,
 1069: 2,
 1070: 3,
 1092: 2,
 1093: 2,
 1094: 3,
 1095: 2,
 1097: 3,
 1098: 3,
 1099: 3,
 1100: 3,
 1102: 3,
 1103: 2,
 1104: 2,
 1105: 2,
 1108: 3,
 1109: 4,
 1111: 4,
 1112: 4,
 1113: 4,
 1114: 4,
 1117: 5,
 1118: 3,
 1124: 5,
 1125: 4,
 1128: 5,
 1129: 5,
 1130: 4,
 1131: 4,
 1134: 3,
 1135: 3,
 1136: 3,
 1137: 3,
 1140: 2,
 1141: 5,
 1142: 3,
 1143: 1,
 1154: 5,
 1155: 4,
 1156: 4,
 1161: 3,
 1162: 3,
 1163: 2,
 1166: 4,
 1167: 5,
 1168: 1,
 1190: 5,
 1198: 5,
 1199: 2,
 1200: 2,
 1201: 1,
 1202: 1,
 1203: 1,
 1204: 2,
 1205: 2,
 1206: 5,
 1207: 4,
 1208: 2,
 1209: 5,
 1210: 2,
 1211: 3,
 1212: 2,
 1213: 2,
 1214: 2,
 1215: 4,
 1216: 5,
 1217: 5,
 1218: 3,
 1219: 2,
 1220: 5,
 1221: 2,
 1222: 3,
 1223: 3,
 1224: 5,
 1225: 5,
 1226: 4,
 1227: 4,
 1228: 4,
 1229: 4,
 1230: 2,
 1231: 5,
 1232: 5,
 1234: 4,
 1235: 5,
 1236: 3,
 1237: 2,
 1238: 4,
 1239: 3,
 1240: 5,
 1241: 5,
 1245: 1,
 1249: 5,
 1252: 1}
SOLO_NATIVE_KITS = {1: {'blackmarket': [(2, 29, 1, False), (4, 28, 1, False), (6, 24, 1, False), (7, 17, 1, False),
                     (8, 22, 100, True), (9, 1178, 50, True), (10, 18, 1, False), (13, 66, 1, True)],
     'edge': [(2, 745, 1, False), (4, 746, 1, False), (6, 747, 1, False), (7, 107, 1, False), (8, 104, 40, True),
              (9, 1178, 50, True), (10, 18, 1, False), (13, 66, 1, True)],
     'renesanse': [(2, 750, 1, False), (4, 751, 1, False), (6, 752, 1, False), (7, 106, 1, False),
                   (8, 50, 200, True), (9, 1178, 50, True), (10, 18, 1, False), (13, 66, 1, True)],
     'scavenger': [(2, 31, 1, False), (4, 45, 1, False), (6, 37, 1, False), (7, 18, 1, False),
                   (8, 1178, 200, True), (13, 66, 1, True)]},
 2: {'blackmarket': [(3, 355, 1, False), (1, 350, 1, False), (2, 33, 1, False), (0, 27, 1, False),
                     (4, 1092, 1, False), (5, 40, 1, False), (6, 36, 1, False), (7, 952, 1, False),
                     (8, 81, 200, True), (9, 1172, 50, True), (10, 1210, 1, False), (13, 66, 1, True)],
     'edge': [(3, 87, 1, False), (1, 121, 1, False), (2, 742, 1, False), (0, 744, 1, False), (4, 743, 1, False),
              (5, 1103, 1, False), (6, 143, 1, False), (7, 367, 1, False), (8, 53, 200, True), (9, 1172, 50, True),
              (10, 1208, 1, False), (13, 66, 1, True)],
     'renesanse': [(3, 127, 1, False), (1, 131, 1, False), (2, 132, 1, False), (0, 129, 1, False),
                   (4, 130, 1, False), (5, 1104, 1, False), (6, 128, 1, False), (7, 16, 1, False),
                   (8, 22, 100, True), (9, 1172, 100, True), (10, 1210, 1, False), (13, 66, 1, True)],
     'scavenger': [(3, 49, 1, False), (1, 43, 1, False), (2, 824, 1, False), (0, 1093, 1, False),
                   (4, 827, 1, False), (5, 829, 1, False), (6, 1095, 1, False), (7, 1219, 1, False),
                   (8, 70, 200, True), (9, 1172, 50, True), (10, 1208, 1, False), (13, 66, 1, True)]},
 3: {'blackmarket': [(3, 832, 1, False), (1, 350, 1, False), (2, 823, 1, False), (0, 1100, 1, False),
                     (4, 826, 1, False), (5, 830, 1, False), (6, 1099, 1, False), (7, 820, 1, False),
                     (8, 841, 200, True), (9, 1174, 50, True), (10, 1135, 1, False), (13, 66, 1, True)],
     'edge': [(3, 997, 1, False), (1, 998, 1, False), (2, 995, 1, False), (0, 996, 1, False), (4, 994, 1, False),
              (5, 993, 1, False), (6, 992, 1, False), (7, 366, 1, False), (8, 51, 150, True), (9, 1174, 50, True),
              (10, 1135, 1, False), (13, 66, 1, True)],
     'renesanse': [(2, 1002, 1, False), (0, 1003, 1, False), (4, 1001, 1, False), (5, 1000, 1, False),
                   (6, 999, 1, False), (7, 3, 1, False), (8, 7, 200, True), (9, 1192, 50, True),
                   (10, 1161, 1, False), (13, 66, 1, True)],
     'scavenger': [(3, 893, 1, False), (1, 43, 1, False), (2, 889, 1, False), (0, 891, 1, False),
                   (4, 890, 1, False), (5, 894, 1, False), (6, 1102, 1, False), (7, 1118, 1, False),
                   (8, 53, 200, True), (9, 1192, 50, True), (10, 1161, 1, False), (13, 66, 1, True)]},
 4: {'blackmarket': [(3, 944, 1, False), (1, 948, 1, False), (2, 942, 1, False), (0, 947, 1, False),
                     (4, 943, 1, False), (5, 946, 1, False), (6, 945, 1, False), (7, 833, 1, False),
                     (8, 842, 200, True), (9, 1174, 50, True), (10, 1207, 1, False), (13, 66, 1, True)],
     'edge': [(3, 199, 1, False), (1, 200, 1, False), (2, 977, 1, False), (0, 202, 1, False), (4, 197, 1, False),
              (5, 201, 1, False), (6, 198, 1, False), (7, 1226, 1, False), (8, 323, 200, True),
              (9, 1174, 50, True), (10, 1207, 1, False), (13, 66, 1, True)],
     'renesanse': [(3, 133, 1, False), (1, 139, 1, False), (2, 137, 1, False), (0, 135, 1, False),
                   (4, 136, 1, False), (5, 138, 1, False), (6, 134, 1, False), (7, 303, 1, False),
                   (8, 300, 200, True), (9, 1174, 50, True), (10, 1207, 1, False), (13, 66, 1, True)],
     'scavenger': [(3, 931, 1, False), (1, 941, 1, False), (2, 929, 1, False), (0, 937, 1, False),
                   (4, 940, 1, False), (5, 935, 1, False), (6, 933, 1, False), (7, 926, 1, False),
                   (8, 841, 200, True), (9, 1174, 50, True), (10, 1207, 1, False), (13, 66, 1, True)]},
 5: {'blackmarket': [(3, 1006, 1, False), (1, 1010, 1, False), (2, 1011, 1, False), (0, 1009, 1, False),
                     (4, 1012, 1, False), (5, 1008, 1, False), (6, 1007, 1, False), (7, 1220, 1, False),
                     (8, 967, 200, True), (9, 1177, 50, True), (10, 1209, 1, False), (13, 66, 1, True)],
     'edge': [(3, 311, 1, False), (1, 1017, 1, False), (2, 310, 1, False), (0, 314, 1, False), (4, 312, 1, False),
              (5, 313, 1, False), (6, 315, 1, False), (7, 364, 1, False), (8, 370, 200, True), (9, 1172, 50, True),
              (10, 1206, 1, False), (13, 66, 1, True)],
     'renesanse': [(3, 115, 1, False), (1, 1020, 1, False), (2, 316, 1, False), (0, 317, 1, False),
                   (4, 318, 1, False), (5, 320, 1, False), (6, 319, 1, False), (7, 983, 1, False),
                   (8, 1053, 200, True), (9, 1172, 50, True), (10, 1206, 1, False), (13, 66, 1, True)],
     'scavenger': [(3, 930, 1, False), (1, 941, 1, False), (2, 956, 1, False), (0, 957, 1, False),
                   (4, 955, 1, False), (5, 954, 1, False), (6, 953, 1, False), (7, 982, 1, False),
                   (8, 841, 200, True), (9, 1177, 50, True), (10, 1209, 1, False), (13, 66, 1, True)]}}


def solo_bot_block(number, name):
    level = random.randint(1, 5)
    if EQUIP_ON:
        equipped = (dictionary_id for slot, (dictionary_id, count) in PROFILE_EQUIP[ACTIVE_PROFILE].items()
                    if slot in (0, 1, 2, 3, 4, 5, 6, 7, 10) and count > 0)
    else:
        equipped = (item[1] for item in rudnya.DUMMY_ITEMS if item[4] in (0, 1, 2, 3, 4, 5, 6, 7, 10))
    tier = min(5, max((SOLO_ITEM_LEVELS.get(item, 1) for item in equipped), default=1))
    tier = max(1, tier)
    faction = random.choice(tuple(SOLO_NATIVE_KITS[tier]))
    items = [(number * SOLO_BOT_ITEMS_STRIDE + slot + 1, dictionary_id, amount, stackable, slot)
             for slot, dictionary_id, amount, stackable in SOLO_NATIVE_KITS[tier][faction]]
    log('[SOLO BOT] slot=%d name=%s kit=%s_%d' % (number, name, faction, tier))
    block = bytearray(rudnya.profile_block(name, items)[0])
    account_at = 1 + len(rudnya.short_string(name)) + len(rudnya.short_string(''))
    block[0] = number % 2  # human + 7 allies versus 8 enemies at 15 bots
    struct.pack_into('<Q', block, account_at, 1000 + number)   # its own account id
    # Native AI index selects a difficulty profile from ai_players.options; keep the verified 0,4,8,12,16 mapping.
    struct.pack_into('<I', block, account_at + 16, (level - 1) * 4)
    # The client resolves the displayed bot name from these two AI-tail bytes first.
    first, nickname = name.split()
    return bytes(block) + solo_ai_block(level, SOLO_BOT_FIRST_NAMES.index(first),
                                        SOLO_BOT_SECOND_NAMES.index(nickname))


def solo_player_profile_block(name, tutorial=False):
    """Serialize the three saved lobby profiles as enabled loadouts in the local match player block."""
    item_by_type = {item[1]: item for item in ITEMS}
    profile_slots = {}
    order = (ACTIVE_PROFILE,) + tuple(profile for profile in (1, 2, 3) if profile != ACTIVE_PROFILE)
    if tutorial:
        # ai.profiles, loopback_0 through loopback_3, in tutorial.lua index order.
        clothing = {2: (31, 1), 4: (45, 1), 6: (37, 1)}
        sidearm = {9: (1178, 200), 10: (18, 1), 13: (66, 2)}
        equipment = {
            1: {**clothing, **sidearm, 7: (17, 1), 8: (22, 100)},
            2: {**clothing, **sidearm, 7: (106, 1), 8: (50, 200)},
            3: {**clothing, **sidearm, 7: (107, 1), 8: (104, 50), 14: (5, 2), 15: (82, 2)},
            4: {**clothing, 7: (18, 1), 8: (1178, 200), 13: (66, 1)},
        }
        order = tuple(equipment)
        item_by_type = {
            tid: (0x10000 + tid, tid, count, slot in rudnya.TYPE_SLOTS)
            for slots in equipment.values() for slot, (tid, count) in slots.items()
        }
        for slots in equipment.values():
            for tid, count in slots.values():
                inst, _, amount, stackable = item_by_type[tid]
                item_by_type[tid] = (inst, tid, max(count, amount), stackable)
    else:
        equipment = PROFILE_EQUIP
    used = []
    used_by_instance = {}
    for profile in order:
        slots = {}
        if tutorial or EQUIP_ON:
            for slot, (dictionary_id, count) in equipment[profile].items():
                item = item_by_type.get(dictionary_id)
                if item is None:
                    log('[SOLO] profile %d slot %d item %d missing from inventory; omitted' %
                        (profile, slot, dictionary_id))
                    continue
                slots[slot] = (item, count)
                instance = item[0]
                if instance not in used_by_instance:
                    used_by_instance[instance] = len(used)
                    used.append((item, slot))
        else:
            # Until the player has moved any gear, mirror the known working starter kit to each enabled profile.
            for instance, dictionary_id, count, stackable, slot in rudnya.DUMMY_ITEMS:
                item = (instance, dictionary_id, count, stackable)
                slots[slot] = (item, count)
                if instance not in used_by_instance:
                    used_by_instance[instance] = len(used)
                    used.append((item, slot))
        profile_slots[profile] = slots

    # The local world spawns from the first loadout. Keep incomplete presets in
    # the lobby, but only offer armed presets for spawning when one is available.
    armed = [profile for profile in order if any(
        profile_slots[profile].get(slot, (None, 0))[1] > 0 for slot in (7, 10))]
    if armed:
        order = (*armed, *(profile for profile in order if profile not in armed))

    block = bytearray(b'\0' + rudnya.short_string(name) + rudnya.short_string(''))
    block += struct.pack('<QIIIBBBBB', rudnya.DUMMY_ACCOUNT, 0, 0, 0xFFFFFFFF,
                         0, 0, 0, len(order), len(used))
    for profile in order:
        slots = profile_slots[profile]
        loadout_id = (rudnya.DUMMY_ACCOUNT << 4) | profile
        enabled = not armed or profile in armed
        block += (struct.pack('<BBI', 0, enabled, loadout_id)
                  + rudnya.short_string('Profile %d' % profile)
                  + struct.pack('<I', sum(1 << slot for slot in slots)))
        for slot in sorted(slots):
            item, count = slots[slot]
            block += struct.pack('<HH', used_by_instance[item[0]], count)
        block += rudnya.pocket_slots() + bytes(16)
    for item, slot in used:
        instance, dictionary_id, amount, stackable = item
        block += match_item_record(instance, dictionary_id, amount, stackable, slot)
    return bytes(block)


# Names from tutorial.options; equipment from the matching entries in ai.profiles.
TUTORIAL_ACTORS = (
    ('tutorial_bot1_battery', 29, 28, 24, False),
    ('tutorial_bot2_battery', 32, 44, 35, False),
    ('tutorial_bot1_ah', 32, 44, 35, False),
    ('tutorial_bot2_ah', 29, 28, 24, False),
    ('tutorial_bot3_ah', 29, 44, 24, False),
    ('tutorial_bot4_ah', 32, 28, 24, True),
    ('tutorial_bot5_ah', 29, 28, 24, True),
    ('tutorial_bot1_ctp', 32, 28, 35, False),
    ('tutorial_bot2_ctp', 32, 28, 35, True),
)


def tutorial_actor_block(number, actor):
    name, torso, legs, boots, helmet = actor
    kit = {2: (torso, 1), 4: (legs, 1), 6: (boots, 1), 7: (18, 1),
           8: (1178, 200), 13: (66, 1)}
    if helmet:
        kit[0] = (27, 1)
    if name == 'tutorial_bot3_ah':
        kit.update({7: (1201, 1), 8: (81, 200), 9: (1178, 200), 10: (18, 1)})
    items = [(number * SOLO_BOT_ITEMS_STRIDE + slot + 1, tid, count, slot in rudnya.TYPE_SLOTS, slot)
             for slot, (tid, count) in sorted(kit.items())]
    block = bytearray(rudnya.profile_block(name, items)[0])
    account_at = 1 + len(rudnya.short_string(name)) + len(rudnya.short_string(''))
    block[0] = 1
    struct.pack_into('<Q', block, account_at, 1000 + number)
    struct.pack_into('<I', block, account_at + 16, 0)
    return bytes(block) + solo_ai_block()


def solo_match_options(map_name, name, items, bots):
    """20 player blocks; the local player's three enabled loadouts are followed by bot blocks and match fields."""
    empty = (b'\0' + rudnya.short_string('') + rudnya.short_string('')
             + struct.pack('<QIIIBBBBB', 0, 0, 0, 0xFFFFFFFF, 0, 0, 0, 0, 0))
    if map_name == 'tutorial':
        blocks = [solo_player_profile_block('loopback_0', tutorial=True)]
        blocks.extend(tutorial_actor_block(n, actor) for n, actor in enumerate(TUTORIAL_ACTORS, 1))
    else:
        bot_names = solo_bot_names(bots)
        blocks = [solo_player_profile_block(name)] + [solo_bot_block(n, bot_names[n - 1]) for n in range(1, bots + 1)]
    player_count = len(blocks)
    blocks += [empty] * (20 - len(blocks))
    return (b''.join(blocks)
            + struct.pack('<HBIBBBBH', 5000, player_count, SOLO_MATCH_ID, 0, 1, 0, 0, 1)
            + rudnya.short_string(map_name) + bytes(80))


def solo_local_match_message(uid, kind, options):
    """Lobby 0x83, id byte, sub 0x5B: u8 kind, u32 compressed size, raw LZMA2 options (unpacked at most 0xD5040 bytes)."""
    if len(options) > 0xD5040:
        raise ValueError('match options are %d bytes, the client takes at most 0xD5040' % len(options))
    packed = lzma.compress(options, format=lzma.FORMAT_RAW,
                           filters=[{'id': lzma.FILTER_LZMA2, 'dict_size': 4096}])
    message = bytes((0x83, uid & 255, 0x5B, kind)) + struct.pack('<I', len(packed)) + packed
    return message


def solo_filter_maps(maps, text):
    """[SOLO EDIT 7/7] All maps for an empty filter; an exact map name alone; else every map whose name holds a
    '_'-separated part sequence like 'tdm', 'ah', 'level_03' or 'day_ctp' (so 'ah' does not match 'slr')."""
    text = (text or '').strip().lower()
    if not text:
        return list(maps)
    exact = [entry for entry in maps if entry[0] == text]
    if exact:
        return exact
    wanted = text.split('_')
    matches = []
    for entry in maps:
        parts = entry[0].split('_')
        if any(parts[start:start + len(wanted)] == wanted for start in range(len(parts))):
            matches.append(entry)
    return matches
# ===== [SOLO EDIT 1/6 end] =====


class RangeCapture(asyncio.DatagramProtocol):
    """0.47b2 C9 -> DC -> CA -> DD static-session probe; no spawn simulation.

    EXE: 66316b -> 6282a0 reads DC as two little-endian u16s and
    sends CA. 661cd0 gives C9/CA/DC lengths 10/4/4; 662510 and
    662600 give flags 0x9f (no message UID) for these messages.
    8d9930 sends CA with a u32 value to each port in the DC range.
    8d9f30 selects the destination port from packet+0x188.
    """
    def __init__(self):
        self.peers = {}

    def connection_made(self, transport):
        self.transport = transport

    def _send_static(self, addr, st):
        if not st['dd_tries']:
            st['static_message'] = range_static_message()
            log('[GAME PROFILE] profiles=3 active=1 equipment=%r wire=%d' %
                (sorted(EQUIP.items()), len(st['static_message'])))
        st['dd_seqs'].add(st['seq'])
        st['dd_tries'] += 1
        self._send(addr, st, st['static_message'],
                   'DD static_match_info uid=0 config=shooting_range checksum=%08x attempt=%d' % (RANGE_MAP_CHECKSUM, st['dd_tries']))
        st['dd_sent'] = time.monotonic()

    def _send(self, addr, st, body, label=None):
        pkt = build_header(st['seq'], st['last']) + body
        self.transport.sendto(pkt, addr)
        st['seq'] = (st['seq'] + 1) & 511
        st['sent'] = time.monotonic()
        if label:
            log('[GAME TX] %s to %s\n%s' % (label, addr, hexdump(pkt)))

    def datagram_received(self, data, addr):
        norm = normalize_pkt(data)
        hdr = parse_header(data)
        if norm is None or hdr is None:
            log('[GAME INVALID] from %s\n%s' % (addr, hexdump(data)))
            return
        seq, ack, bundled, terminal = hdr
        payload = norm[3:]
        now = time.monotonic()
        # Client retries use new ephemeral ports; expire old peer state.
        for peer, old in list(self.peers.items()):
            if now - old['seen'] > 15:
                del self.peers[peer]
        st = self.peers.get(addr)
        if st is None or (seq == 0 and payload[:1] == b'\xc9'
                          and now - st['seen'] > 1):
            st = dict(seq=0, last=seq, seen=now, sent=0, ports=struct.pack('<HH', RANGE_PORT, RANGE_PORT),
                      started=False, confirmed=False, fc=0, report=now,
                      dd_seqs=set(), dd_tries=0, dd_sent=0, dd_acked=False)
            self.peers[addr] = st
            log('[GAME PEER] %s' % (addr,))
        st['last'], st['seen'] = seq, now
        if ack in st['dd_seqs'] and not st['dd_acked']:
            st['dd_acked'] = True
            log('[GAME DD ACK] client acknowledged datagram %d; this is transport receipt, not proof of map load' % ack)
        if payload != b'\xfc':
            log('[GAME RX] from %s len=%d seq=%d ack=%d bundled=%s\n%s' %
                (addr, len(data), seq, ack, bundled, hexdump(data, 65535)))
        offset = 0
        while offset < len(payload):
            op = payload[offset]
            # 661CD0 table: CB body=5; D4 body=74 plus message UID.
            # D4 builder 6268C0: 16-byte string, 2 flags, 13 u32, float.
            length = {0xc9: 11, 0xca: 5, 0xcb: 6, 0xd4: 76, 0xfc: 1}.get(op)
            if length is None or offset + length > len(payload):
                log('[GAME NEXT] unhandled/truncated op=0x%02x; remaining bytes captured above' % op)
                break
            body = payload[offset + 1:offset + length]
            if op == 0xc9:
                first, second, tail = struct.unpack('<IIH', body)
                log('[GAME C9] fields=%d,%d tail=0x%04x' % (first, second, tail))
                st['started'] = True
                if not st['confirmed']:
                    self._send(addr, st, b'\xdc' + st['ports'], 'DC server port range %d-%d' % (RANGE_PORT, RANGE_PORT))
            elif op == 0xca:
                value = struct.unpack('<I', body)[0]
                if st['started']:
                    if not st['confirmed']:
                        log('[GAME HANDSHAKE OK] CA received after DC; value=%d. Sending static session info.' % value)
                    st['confirmed'] = True
                else:
                    log('[GAME CA] value=%d without C9 on this peer; captured only' % value)
                self._send(addr, st, b'\xfc', 'ACK CA')
                if st['confirmed'] and not st['dd_tries']:
                    self._send_static(addr, st)
            elif op == 0xd4:
                st['graphics_received'] = True
                resolution = body[1:17].split(b'\0', 1)[0].decode('ascii', errors='replace')
                log('[GAME D4] uid=%d resolution=%s; graphics settings received' %
                    (body[0], resolution))
            elif op == 0xcb:
                # 626630 writes five bytes, without a UID. Their full
                # semantics are not established; do not infer world readiness.
                st['cb_fields'] = tuple(body)
                log('[GAME CB] fields=%s; captured, not proof of a valid world' %
                    body.hex(' '))
            else:
                st['fc'] += 1
            offset += length
            if not bundled:
                if offset != len(payload):
                    log('[GAME NEXT] trailing bytes in non-bundled packet: %s' % payload[offset:].hex(' '))
                break
        if (st['dd_tries'] and not st['dd_acked'] and st['dd_tries'] < 6
                and now - st['dd_sent'] >= 0.5):
            self._send_static(addr, st)
        if st['started'] and now - st['sent'] >= 0.25:
            self._send(addr, st, b'\xfc')
        if now - st['report'] >= 5:
            log('[GAME STATUS] peer=%s confirmed=%s FC=%d client_ack=%d server_next_seq=%d DD_tries=%d DD_acked=%s' %
                (addr, st['confirmed'], st['fc'], ack, st['seq'], st['dd_tries'], st['dd_acked']))
            st['report'] = now

    def error_received(self, exc):
        log('[GAME] socket error: %r' % (exc,))


class MatchEndpoint(asyncio.DatagramProtocol):
    """Pass the match UDP socket events to the proven Rudnya server."""
    def __init__(self, server):
        self.server = server

    def connection_made(self, transport):
        self.server.connection_made(transport)

    def datagram_received(self, data, address):
        self.server.datagram_received(data, address)

    def error_received(self, exc):
        log('[GAME] match socket error: %r' % (exc,))


class Lobby(asyncio.DatagramProtocol):
    def __init__(self, stage, matchmaker=None):
        self.stage = stage
        self.matchmaker = matchmaker
        self.peers = {}
        self.count = 0
        self.match_profiles = {}
        self.solo_maps = []   # [SOLO EDIT 2/6] maps for --match-world solo, after --solo-filter (set in main)

    def connection_made(self, transport):
        self.transport = transport
        self.keepalive = asyncio.get_running_loop().create_task(self._keepalive())

    def connection_lost(self, exc):
        self.keepalive.cancel()

    def error_received(self, exc):
        log('[UDP] socket error (ignored): %r' % (exc,))

    def _send(self, addr, st, body):
        pkt = build_header(st['seq'], st['last'] & 0x1ff) + body
        self.transport.sendto(pkt, addr)
        st['seq'] = (st['seq'] + 1) & 0x1ff
        return pkt

    async def _keepalive(self):
        while True:
            await asyncio.sleep(0.5)
            now = time.monotonic()
            for addr, st in list(self.peers.items()):
                if st['init'] >= len(INIT) and 0.75 < now - st['seen'] < 15:
                    self._send(addr, st, b'\xfc')

    async def _run_init(self, addr, st):
        try:
            while self.peers.get(addr) is st and st['init'] < len(INIT):
                op, build = INIT[st['init']]
                await asyncio.sleep(0.25 if op == 0xb0 else 0.025)
                if self.peers.get(addr) is not st:
                    return
                body = build(st['uid'])
                parts = ordered_parts(body)
                for part in parts:
                    pkt = self._send(addr, st, part)
                log('[INIT %2d/%d] op=0x%02x uid=%d len=%d fragments=%d' %
                    (st['init'] + 1, len(INIT), op, st['uid'], len(body), len(parts)))
                log('  sent (last datagram):\n' + hexdump(pkt, 256))
                if op not in NO_UID:
                    st['uid'] += 1
                st['init'] += 1
            log('[INIT] sequence complete (client is now in the lobby, or has stalled)')
            if self.matchmaker and st.get('login', '').startswith('observer-'):
                route = self.matchmaker.observer_route(st['login'])
                if route:
                    match, connect = route
                    for op, payload in ((0x85, struct.pack('<BIIB', 2, match.id, 0, 0)),
                                         (0x82, connect)):
                        packet = self._send(addr, st, bytes((op, st['uid'] & 255)) + payload)
                        st['uid'] = (st['uid'] + 1) & 255
                        log('[OBSERVER] auto-connect match=%d op=0x%02x\n%s' %
                            (match.id, op, hexdump(packet)))
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # keep the probe alive
            log('[INIT] failed: %r' % exc)

    def build_match_options(self, match):
        """Freeze the final 20 profile blocks and match settings once per match."""
        account = match.accounts[0]
        name, items = self.match_profiles[account]
        log('[MATCH OPTIONS] map=%s mode=%s local_world=%d items=%d' % (match.map_name, MATCH_WORLD_MODE, int(MATCH_WORLD_MODE == 'local'), len(items) if items is not None else len(rudnya.DUMMY_ITEMS)))
        active = rudnya.profile_block(name, items)[0]
        empty = (b'\0' + rudnya.short_string('') + rudnya.short_string('')
                 + struct.pack('<QIIIBBBBB', 0, 0, 0, 0xFFFFFFFF, 0, 0, 0, 0, 0))
        return (active + empty * 19
                + struct.pack('<HBIBBBBH', 5000, len(match.accounts), match.id,
                              0, int(MATCH_WORLD_MODE == 'local'), 0, 0, 1)
                + rudnya.short_string(match.map_name) + bytes(80))

    def send_matchmaker_lobby(self, account, message_type, payload):
        st = self.peers.get(account)
        if st is None:
            log('[MATCHMAKER] lobby peer disappeared before opcode 0x%02x' % message_type)
            return
        addr = account
        packet = self._send(addr, st, bytes((message_type, st['uid'] & 255)) + payload)
        st['uid'] = (st['uid'] + 1) & 255
        log('[MATCHMAKER] sent lobby opcode 0x%02x for match\n%s' %
            (message_type, hexdump(packet)))

    @staticmethod
    def send_matchmaker_match(match, slot, message_type, payload):
        peers = getattr(match, 'peers', {})
        target_slot = 19 if slot is None else slot
        peer = peers.get(target_slot)
        if peer is None:
            log('[MATCHMAKER] match %d has no connected peer for slot %d' %
                (match.id, target_slot))
            return
        peer.send(message_type, payload)

    async def _create_match(self, addr, st, shooting_range=False):
        if not self.matchmaker:
            return
        try:
            account = addr
            name = st.get('login') or PLAYER_NAMES.get(addr[0], NAME)
            profile_name, items = match_profile_for(addr[0])
            self.match_profiles[account] = (name if name else profile_name, items)
            requested = ('shooting_range', 0x507f73ae) if shooting_range else None
            match = await self.matchmaker.create_match([account], requested_map=requested,
                                                       notify=not shooting_range)
            if shooting_range:
                self.send_matchmaker_lobby(addr, 0x82,
                    range_redirect(0, '127.0.0.1', RANGE_PORT, match.id,
                                   RANGE_FLAG, match.keys[account])[2:])
            selected_map = (match.map_name, match.checksum)
            PLAYER_MATCH_MAPS[addr[0]] = selected_map
            st['match_id'] = match.id
            log('[PLAY] created match=%d map=%s checksum=%08x' %
                (match.id, selected_map[0], selected_map[1]))
        except Exception as exc:
            log('[MATCHMAKER] match creation failed before player notification: %r' % exc)
            self.send_matchmaker_lobby(addr, 0x85, b'\0')
        finally:
            st['match_creation'] = False

    # ===== [SOLO EDIT 3/6] Play in solo mode: the client runs the match itself =====
    def _start_solo_match(self, addr, st, payload, tutorial=False, shooting_range=False, training_map=None):
        if st['init'] < len(INIT):
            log('[SOLO] lobby init not complete; press Play again after the lobby loads')
            return
        tutorial_request = Path(__file__).with_name('next_solo_tutorial.flag')
        tutorial = not training_map and not shooting_range and (tutorial or tutorial_request.exists())
        if not training_map and not shooting_range and not tutorial and not self.solo_maps:
            log('[SOLO] no maps available; nothing sent')
            return
        # [SOLO EDIT 7/7] a random map of the filtered list on every Play (was: a rotation that always began
        # with the alphabetically first map, level_01_day_ah = Rudnya artefact hunt).
        # Play 0x2F = u32, u8, u8 ticked modes, u8; the bit -> mode order is not known yet, so it is only logged.
        if payload[:1] == b'\x2f' and len(payload) >= 8:
            log('[SOLO] Play request: ticked modes byte=0x%02x (bits %s)' % (payload[7], format(payload[7], '08b')))
        if shooting_range:
            map_name, bots = 'shooting_range', 0
        elif tutorial:
            map_name, bots = 'tutorial', len(TUTORIAL_ACTORS)
        elif training_map:
            map_name, bots = training_map, SOLO_BOTS
        else:
            map_name, bots = random.choice(self.solo_maps)[0], SOLO_BOTS
        name = st.get('login') or PLAYER_NAMES.get(addr[0], NAME)
        _profile_name, items = match_profile_for(addr[0])
        effective = rudnya.DUMMY_ITEMS if items is None else items
        if not any(item[4] in (7, 10) for item in effective):
            log('[SOLO] warning: the loadout has no weapon in slot 7 or 10; a loadout without a weapon '
                'crashed the 0.69 client at the first spawn')
        try:
            options = solo_match_options(map_name, name, items, bots)
            body = solo_local_match_message(st['uid'], SOLO_KIND, options)
            parts = ordered_parts(body)
        except (ValueError, struct.error) as exc:
            log('[SOLO] could not build the match options: %r' % (exc,))
            return
        for part in parts:
            packet = self._send(addr, st, part)
        if shooting_range:
            st['range_redirect_at'] = time.monotonic()
        if training_map:
            st['training_started_at'] = time.monotonic()
            st['training_uid'] = payload[1]
        if tutorial:
            tutorial_request.unlink(missing_ok=True)
            st['tutorial_started_at'] = time.monotonic()
        st['uid'] = (st['uid'] + 1) & 255
        log('[SOLO] 0x83/0x5B local match: map=%s kind=%d bots=%d options=%d B packed=%d B fragments=%d\n%s' %
            (map_name, SOLO_KIND, bots, len(options), len(body) - 8, len(parts), hexdump(packet, 64)))
    # ===== [SOLO EDIT 3/6 end] =====

    def _handle_request(self, addr, st, payload):
        """Understands a few client requests (opcode 0x45). Everything else is only logged."""
        global EQUIP_ON
        if payload[:1] == b'\x47' and len(payload) >= 4 and payload[2] == 0:
            if len(payload) != 4 + 3 * payload[3]:
                log('[SKILLS] incomplete Apply request')
                return
            entries = list(struct.iter_unpack('<HB', payload[4:]))
            temporary = SKILL_FILE.with_suffix('.tmp')
            try:
                temporary.write_text(json.dumps(entries), encoding='utf-8')
                temporary.replace(SKILL_FILE)
            except OSError as exc:
                log('[SKILLS] save failed: %r' % (exc,))
                return
            self._send(addr, st, m_8c(st['uid']))
            st['uid'] = (st['uid'] + 1) & 255
            log('[SKILLS] saved %d skills' % len(entries))
            return
        if MATCH_WORLD_MODE == 'solo' and len(payload) == 12 and payload[0] == 0x5b and payload[2] == 1:
            selection = struct.unpack_from('<IBI', payload, 3)
            training_map = BOT_TRAINING_MAPS.get(selection)
            if training_map is None:
                log('[TRAINING] unknown map/mode/weather %r' % (selection,))
            elif (payload[1] != st.get('training_uid') or
                  time.monotonic() - st['training_started_at'] >= 5):
                self._start_solo_match(addr, st, payload, training_map=training_map)
            return
        tutorial_click = len(payload) == 3 and payload[0] == 0x5b and payload[2] == 2
        if MATCH_WORLD_MODE == 'solo' and (tutorial_click or payload[:1] == b'\x2f'):
            if not tutorial_click and time.monotonic() - st.get('training_started_at', float('-inf')) < 5:
                return
            # The UI can send a regular Play immediately after the tutorial click.
            if time.monotonic() - st.get('tutorial_started_at', float('-inf')) >= 5:
                self._start_solo_match(addr, st, payload, tutorial=tutorial_click)
            return
        if payload and payload[0] == 0x2f:
            # Freeze map, profile list, match id and tickets before notifying
            # the player. Depending on --match-world, create_match either sets
            # local simulation or waits for the observer snapshot.
            if self.matchmaker:
                if not st.get('match_creation'):
                    st['match_creation'] = True
                    st['match_task'] = asyncio.get_running_loop().create_task(
                        self._create_match(addr, st))
                else:
                    log('[PLAY] duplicate request ignored while match is being prepared')
            else:
                log('[PLAY] matchmaker is not configured; refusing a black-screen match')
            return
        # 0x48 wire layout observed in the 0.47 client: opcode, message id, command, u32 profile id.
        # The message id changes on every request (05, 06, ...); command 0x02 selects a profile.
        if payload and payload[0] == 0x48 and len(payload) >= 7 and payload[2] == 0x02:
            profile, = struct.unpack_from('<I', payload, 3)
            if not set_active_profile(profile):
                log('[PROFILE] unsupported profile selection: ' + payload.hex(' '))
                return
            save_equip_state()
            for part in ordered_parts(m_87(st['uid'])):
                self._send(addr, st, part)
            st['uid'] = (st['uid'] + 1) & 255
            log('[PROFILE] selected profile %d from 0x48 %s' % (profile, payload.hex(' ')))
            return
        if payload and payload[0] == 0x48 and payload[2:3] == b'\x0f':
            idle = b'\x85' + bytes((st['uid'] & 255,)) + b'\0'
            packet = self._send(addr, st, idle)
            st['uid'] = (st['uid'] + 1) & 255
            log('[PLAY] returned to lobby; matchmaking idle 0x85\n%s' %
                hexdump(packet))
            return
        if payload and payload[0] == 0x4a and len(payload) >= 3 and payload[2] == 0:
            try:
                if not select_faction(payload):
                    log('[FACTION] invalid selection: ' + payload.hex(' '))
                    return
            except OSError as exc:
                log('[FACTION] save failed: %r' % exc)
                return
            for response in (m_8e, m_9d):
                self._send(addr, st, response(st['uid']))
                st['uid'] = (st['uid'] + 1) & 255
            log('[FACTION] selected and saved id=%d' % ACTIVE_FACTION)
            return
        if payload and payload[0] == 0x5b:
            log('[RANGE REQUEST] ' + payload.hex(' '))
            if len(payload) != 8 or payload[2] != 3:
                log('[RANGE] unsupported length/subtype; capture only')
                return
            parameter, flag = struct.unpack_from('<IB', payload, 3)
            log('[RANGE] request_uid=%d parameter=%d trailing_byte=%d' %
                (payload[1], parameter, flag))
            if st['init'] < len(INIT):
                log('[RANGE] init not complete; click again after lobby loads')
                return
            now = time.monotonic()
            if now - st.get('range_redirect_at', -100) < 10:
                log('[RANGE] duplicate/repeated click suppressed for 10 seconds')
                return
            if MATCH_WORLD_MODE == 'solo':
                self._start_solo_match(addr, st, payload, shooting_range=True)
                return
            if not st.get('match_creation'):
                st['match_creation'] = True
                st['range_redirect_at'] = now
                st['match_task'] = asyncio.get_running_loop().create_task(
                    self._create_match(addr, st, shooting_range=True))
            return
        try:
            if payload[0] != 0x45 or len(payload) < 4:
                return
            body = payload[2:]
            if body[0] == 0x00:
                profile, entries = parse_equip_request(body)
                if not set_active_profile(profile):
                    log('  equipment request for unsupported profile %d ignored' % profile)
                    return
                log('  equipment request (profile %d): %s' % (profile, '; '.join(
                    'inst %d id %d slot %d -> %d qty %d' % (i, t, f, to, q) for i, t, f, to, q, _ in entries)))
                EQUIP_ON = True
                apply_equip_entries(profile, entries)
                save_equip_state()
                log('  equipment now: ' + ', '.join('slot %d = id %d x%d' % (k, v[0], v[1]) for k, v in sorted(EQUIP.items())))
                for part in ordered_parts(m_87(st['uid'])):
                    self._send(addr, st, part)
                st['uid'] += 1
                log('  -> 0x87 equipment revision=%08x (local model cache refresh)' %
                    (zlib.crc32(profile_payload(False)) & 0xffffffff))
            elif body[0] in (0x0a, 0x0b):
                before_revision = zlib.crc32(profile_payload(False)) & 0xffffffff
                inst, tid, name, upgrade, extra = weapon_modules.install(body, ITEMS)
                after_revision = zlib.crc32(profile_payload(False)) & 0xffffffff
                # 83/45/0B reads a complete item and explicitly rebuilds the open
                # workshop preview (608CF0 -> 6DB550 -> 6CAB80 in 0.47b2).
                # Keep the existing local profile refresh for the lobby.
                for response in (m_87(st['uid']), m_workshop_item((st['uid'] + 1) & 255, inst, body[0])):
                    for part in ordered_parts(response):
                        self._send(addr, st, part)
                    st['uid'] = (st['uid'] + 1) & 255
                log('[MODULE REFRESH v7] revision %08x -> %08x; workshop item=%d action=%02x' %
                    (before_revision, after_revision, inst, body[0]))
                log('[MODULE] saved inst=%d weapon=%d name=%s upgrade=%d extra=%d' %
                    (inst, tid, name, upgrade, extra))
        except Exception as exc:
            log('  !! could not handle the client request: %r' % (exc,))

    def datagram_received(self, data, addr):
        self.count += 1
        log('[UDP] #%d from %s len=%d\n%s' % (self.count, addr, len(data), hexdump(data)))
        norm = normalize_pkt(data)
        hdr = parse_header(data) if norm is not None else None
        if hdr is None:
            log('  !! cannot parse packet header (new framing in this build?)')
            return
        seq, ack, bundled, terminal = hdr
        payload = norm[3:]
        first = payload[0] if payload else None
        log('  client_seq=%d client_ack=%d bundled=%s term=0x%02x first_byte=%s payload_len=%d' %
            (seq, ack, bundled, terminal,
             '0x%02x' % first if first is not None else '-', len(payload)))

        st = self.peers.get(addr)
        if st is None or (seq == 0 and st['signin'] and st['last'] not in (0, 510, 511)):
            if st is not None:
                log('  peer reset (client_seq=0)')
            st = dict(seq=0, signin=False, pc=0, init=0, uid=0, last=0, seen=0, task=None,
                      login=PLAYER_NAMES.get(addr[0], NAME))
            self.peers[addr] = st
        st['seen'] = time.monotonic()
        st['last'] = seq

        if not st['signin'] and seq >= 2:
            pkt = self._send(addr, st, msg_connection_successful())
            st['signin'] = True
            log('  -> 0x80 connection_successful\n' + hexdump(pkt))
        else:
            if (st['signin'] and self.stage >= 1 and st['pc'] >= 2
                    and st['init'] < len(INIT) and st['task'] is None):
                st['task'] = asyncio.get_running_loop().create_task(self._run_init(addr, st))
                log('  init sequence scheduled')
            if st['signin'] and st['pc'] >= 1 and payload and payload != b'\xfc':
                log('  ** client request after sign-in: first_byte=0x%02x -- inspect this' %
                    payload[0])
                # Both messages have fixed sizes. Prioritize the selected mode if
                # the lobby bundles the tutorial click and Play in either order.
                if bundled and MATCH_WORLD_MODE == 'solo' and len(payload) == 12 and (
                        (payload[0] == 0x2f and payload[9] == 0x5b and payload[11] == 2) or
                        (payload[0] == 0x5b and payload[2:4] == b'\x02\x2f')):
                    click = payload[9:] if payload[0] == 0x2f else payload[:3]
                    self._handle_request(addr, st, click)
                elif bundled and MATCH_WORLD_MODE == 'solo' and len(payload) >= 12 and payload[0] == 0x5b and payload[2] == 1:
                    self._handle_request(addr, st, payload[:12])
                elif bundled and payload[:1] == b'\x2f' and len(payload) >= 21 and payload[9] == 0x5b and payload[11] == 1 and MATCH_WORLD_MODE == 'solo':
                    self._handle_request(addr, st, payload[9:21])
                elif bundled and payload[0] == 0x5b:
                    log('[RANGE] bundled request: capture only; no guessed splitting')
                else:
                    self._handle_request(addr, st, payload)
            self._send(addr, st, b'\xfc')
        if st['signin']:
            st['pc'] += 1


def make_tcp_handler(key, ip, udp_port):
    pubkey = public_key_der(key)

    async def handle(reader, writer):
        global NAME
        peer = writer.get_extra_info('peername')
        log('=== [TCP] connection from %s ===' % (peer,))
        n = 0
        try:
            while True:
                fr = await read_frame(reader)
                if fr is None:
                    log('[TCP] client closed after %d frame(s)' % n)
                    break
                size, body = fr
                log('[TCP] frame #%d size=%d\n%s' % (n, size, hexdump(body, 2048)))
                if n == 0:
                    info = describe_hello(body)
                    if info:
                        log('  hello: ' + info)
                    try:
                        login_name, _ = read_lpstr(body, 2)
                        if login_name:
                            client_ip = peer[0]
                            PLAYER_NAMES[client_ip] = login_name
                            rudnya.clients[client_ip] = (login_name, ip)
                            NAME = login_name
                            log('  [PLAYER] captured lobby nickname %r for %s' %
                                (login_name, client_ip))
                    except (IndexError, struct.error, ValueError):
                        log('  [PLAYER] could not parse login name from hello')
                    writer.write(build_frame(msg_request_secure_data(pubkey)))
                    await writer.drain()
                    log('  -> 0x0D request_secure_data (RSA-1024 pubkey, %d bytes)' % len(pubkey))
                elif n == 1:
                    info = describe_credentials(key, body)
                    if info:
                        log('  credentials: ' + info)
                    else:
                        for off, plain in try_decrypt(key, body):
                            log('  decrypt window@%d -> %d bytes: %r' % (off, len(plain), plain))
                    writer.write(build_frame(msg_sign_in_success(ip, udp_port)))
                    await writer.drain()
                    log('  -> 0x0B sign_in_success lobby=%s:%d' % (ip, udp_port))
                else:
                    log('  (no scripted reply for frame #%d)' % n)
                n += 1
        except (ConnectionResetError, asyncio.IncompleteReadError):
            log('[TCP] connection reset after %d frame(s)' % n)
        except Exception as exc:
            log('!! [TCP] handler error: %r' % exc)
        finally:
            writer.close()
            log('=== [TCP] closed %s ===' % (peer,))

    return handle


async def main(args):
    key = load_or_create_key()
    loop = asyncio.get_running_loop()
    # Windows: when we send to a client port that has just been closed, ICMP "port unreachable" comes back
    # and the next recvfrom fails with WSAECONNRESET (10054). asyncio's Proactor loop then stops reading
    # that socket for good (the server goes deaf). Two defences: the Selector loop (see __main__) and
    # switching the behaviour off here with WSAIoctl (Python's socket module has no constant for it).
    usock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    # no SO_REUSEADDR: on Windows it would let two server windows share the UDP port and split the packets
    try:
        usock.bind((args.host, args.udp_port))
    except OSError as exc:
        log('!! cannot bind UDP %s:%d (%r). Another server window is still running - close it (Ctrl+C) and start again.'
            % (args.host, args.udp_port, exc))
        print('\n*** UDP port %d is busy: close the other server window first. ***\n' % args.udp_port)
        raise SystemExit(1)
    usock.setblocking(False)
    if sys.platform == 'win32':
        try:
            import ctypes
            SIO_UDP_CONNRESET = 0x9800000C
            off = ctypes.c_ulong(0)
            returned = ctypes.c_ulong(0)
            rc = ctypes.windll.ws2_32.WSAIoctl(
                ctypes.c_size_t(usock.fileno()), ctypes.c_ulong(SIO_UDP_CONNRESET),
                ctypes.byref(off), ctypes.c_ulong(4), None, ctypes.c_ulong(0),
                ctypes.byref(returned), None, None)
            log('UDP connreset protection: %s' % ('on' if rc == 0 else 'FAILED rc=%d' % rc))
        except Exception as exc:
            log('UDP connreset protection: FAILED %r' % (exc,))
    lobby_protocol = Lobby(args.stage)
    observer_matchmaker = None
    if args.stage == 2:
        game_bin_dir = resolve_observer_game_dir(args.observer_game_dir, args.observer_exe)
        launcher_path = Path(args.observer_launcher).resolve()
        expected_profile = match_profile_signature(match_profile_for('127.0.0.1'))
        saved = (load_saved_worlds(args.snapshot_dir, log,
                                   expected_profile_signature=expected_profile)
                 if args.match_world == 'snapshot' else {})
        catalog_checksums = dict(MATCH_MAPS)
        play_maps = (sorted(k for k in saved if k[0].startswith('level_')
                             and catalog_checksums.get(k[0]) == k[1])
                     if saved else get_play_maps())
        if args.play_map:
            play_maps = [entry for entry in play_maps if entry[0] == args.play_map]
            if not play_maps:
                raise RuntimeError('Requested play map is not available: ' + args.play_map)
        if args.match_world == 'snapshot' and not play_maps:
            raise RuntimeError('No validated play snapshots available')
        observer_matchmaker = Matchmaker(
            maps=play_maps,
            build_options=lobby_protocol.build_match_options,
            send_lobby=lobby_protocol.send_matchmaker_lobby,
            send_match=lobby_protocol.send_matchmaker_match,
            public_host=args.host,
            match_port=args.range_port,
            game_bin_dir=str(game_bin_dir),
            launcher_path=str(launcher_path),
            observer_exe=args.observer_exe,
            control_port=args.observer_control_port or args.range_port + 1,
            log_dir=str(args.log.resolve().parent),
            min_players=1,
            max_players=1,
            queue_wait_s=0,
            started_timeout_s=args.observer_timeout,
            local_world=(args.match_world == 'local'),
            snapshots=saved if args.match_world == 'snapshot' else {},
            snapshot_join_ticks=getattr(saved, 'join_ticks', {}),
            log=log,
        )
        await observer_matchmaker.start()
        lobby_protocol.matchmaker = observer_matchmaker
        lobby_protocol.solo_maps = solo_filter_maps(play_maps, args.solo_filter)  # [SOLO EDIT 5/6] + 7/7
        rudnya.MATCH_TICKET_PROVIDER = observer_matchmaker.ticket
        rudnya.MATCH_PLAYER_LOADED = observer_matchmaker.player_loaded
        if args.capture_world_snapshots:
            log('[CAPTURE] snapshot collection enabled; this run uses one observer at a time')
        elif args.match_world == 'snapshot':
            log('[MATCH] local single-client mode: %d validated snapshots loaded; no observer process' % len(play_maps))
        elif args.match_world == 'solo':  # [SOLO EDIT 5/6]
            log('[MATCH] solo mode: Play sends lobby 0x83 sub 0x5B (kind %d, %d bot(s)); the client runs the match, '
                'no match server, no observer, no snapshot' % (SOLO_KIND, SOLO_BOTS))
            if not lobby_protocol.solo_maps:  # [SOLO EDIT 7/7]
                raise SystemExit('No map matches --solo-filter %r; examples: tdm, ah, ctp, br, level_03, '
                                 'level_03_day_tdm' % args.solo_filter)
            log('[MATCH] solo maps: %d (filter %r), a random one on every Play' %
                (len(lobby_protocol.solo_maps), args.solo_filter or 'none'))
        elif args.match_world == 'local':
            log('[MATCH] local-world mode enabled; observer launch and snapshot injection are disabled')
        else:
            log('[OBSERVER] manager ready: game=%s exe=%s control=127.0.0.1:%d' %
                (game_bin_dir, args.observer_exe,
                 args.observer_control_port or args.range_port + 1))
    udp, _ = await loop.create_datagram_endpoint(lambda: lobby_protocol, sock=usock)
    try:
        server = await asyncio.start_server(
            make_tcp_handler(key, args.host, args.udp_port), args.host, args.tcp_port)
    except OSError as exc:
        log('!! cannot bind TCP %s:%d (%r). Another server window is still running - close it (Ctrl+C).'
            % (args.host, args.tcp_port, exc))
        print('\n*** TCP port %d is busy: close the other server window first. ***\n' % args.tcp_port)
        udp.close()
        raise SystemExit(1)
    log('probe ready: TCP %s:%d  UDP %s:%d  stage=%d  init messages=%d' %
        (args.host, args.tcp_port, args.host, args.udp_port, args.stage, len(INIT)))
    log('start the client with: -server=%s:%d -account_name=test -account_password=test '
        '-silent_login_client' % (args.host, args.tcp_port))
    try:
        async with server:
            if args.capture_world_snapshots:
                if args.stage != 2 or observer_matchmaker is None:
                    raise RuntimeError('--capture-world-snapshots requires --stage 2')
                await capture_world_snapshots(args, lobby_protocol, observer_matchmaker)
            else:
                await server.serve_forever()
    finally:
        udp.close()


async def capture_world_snapshots(args, lobby_protocol, matchmaker):
    """Load each catalog map in the observer and persist a verified slot-0 DE."""
    if args.match_world != 'observer':
        raise RuntimeError('snapshot collection requires --match-world observer')
    output_dir = Path(args.capture_world_snapshots).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    # Keep all collector, observer, and launcher diagnostics in --log. Previous
    # versions left one observer file per map, so fold those into this log once
    # before starting the new run and remove them after a successful append.
    aggregate_log = Path(args.log).resolve()
    matchmaker.archive_observer_logs_path = str(aggregate_log)
    old_observer_logs = sorted(
        path for pattern in ('observer_m*.log', 'observer_launch_m*.log')
        for path in aggregate_log.parent.glob(pattern)
        if path.resolve() != aggregate_log
    )
    if old_observer_logs:
        with aggregate_log.open('a', encoding='utf-8', errors='replace') as log_file:
            log_file.write('\n[CAPTURE] Consolidating observer logs left by earlier runs\n')
            for path in old_observer_logs:
                try:
                    contents = path.read_text(encoding='utf-8', errors='replace')
                    log_file.write(f'\n[OBSERVER archived] source={path.name}\n')
                    log_file.write(contents)
                    if contents and not contents.endswith('\n'):
                        log_file.write('\n')
                    path.unlink()
                except OSError as exc:
                    log_file.write(f'[OBSERVER archive error] {path.name}: {exc}\n')
        log('[CAPTURE] consolidated %d old observer log files into %s' %
            (len(old_observer_logs), aggregate_log))
    manifest_path = output_dir / 'manifest.json'
    try:
        manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
        if not isinstance(manifest, dict):
            manifest = {}
    except (OSError, ValueError):
        manifest = {}

    capture_account = ('snapshot-collector', args.range_port)
    capture_profile = match_profile_for('127.0.0.1')
    capture_signature = match_profile_signature(capture_profile)
    lobby_protocol.match_profiles[capture_account] = capture_profile
    log('[CAPTURE] profile mode=%s equip=%s item_records=%d signature=%s' % (
        MATCH_PROFILE_MODE, bool(EQUIP_ON),
        len(rudnya.DUMMY_ITEMS if capture_profile[1] is None else capture_profile[1]),
        capture_signature))
    matchmaker.send_lobby = lambda *_args: None
    original_maps = list(matchmaker.maps)
    maps = list(get_play_maps())
    maps.append(('shooting_range', 0x507f73ae))
    capture_map = getattr(args, 'capture_map', None)
    if capture_map:
        maps = [entry for entry in maps if entry[0] == capture_map]
        if not maps:
            raise RuntimeError('Requested capture map is not in the catalog: ' + capture_map)
    force_recapture = bool(getattr(args, 'recapture_snapshots', False))
    # Keep only successful entries backed by both files. This clears stale
    # all-map failure manifests from a previous incompatible executable run.
    manifest = {
        map_name: row for map_name, row in manifest.items()
        if row.get('status') == 'captured'
        and (output_dir / row.get('file', '')).is_file()
        and (output_dir / f"{map_name}_{row.get('checksum', '')}.json").is_file()
    }
    log('[CAPTURE] %d maps queued; complete .de files are kept and skipped on resume' % len(maps))

    class CapturePeer:
        def send(self, *_args):
            return None

    def write_manifest():
        tmp = manifest_path.with_suffix('.json.tmp')
        tmp.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        tmp.replace(manifest_path)

    write_manifest()

    for index, (map_name, checksum) in enumerate(maps, 1):
        stem = f'{map_name}_{checksum:08x}'
        payload_path = output_dir / f'{stem}.de'
        metadata_path = output_dir / f'{stem}.json'
        if payload_path.is_file() and metadata_path.is_file() and not force_recapture:
            manifest[map_name] = {'checksum': f'{checksum:08x}', 'status': 'captured', 'file': payload_path.name}
            write_manifest()
            log('[CAPTURE %d/%d] keeping existing %s' % (index, len(maps), stem))
            continue

        future = asyncio.get_running_loop().create_future()

        def receive_snapshot(match, slot, world_ms, state):
            if match.map_name == map_name and match.checksum == checksum and slot == 0 and not future.done():
                future.set_result((world_ms, state))

        matchmaker.snapshot_sink = receive_snapshot
        matchmaker.maps = [(map_name, checksum)]
        matchmaker.next_map = 0
        matchmaker.bad_maps.clear()
        match = None
        try:
            log('[CAPTURE %d/%d] loading %s (%08x)' % (index, len(maps), map_name, checksum))
            match = await matchmaker.create_match([capture_account])
            match.peers = dict(getattr(match, 'peers', {}))
            match.peers[0] = CapturePeer()
            matchmaker.player_loaded(match, 0)
            world_ms, state = await asyncio.wait_for(
                future, timeout=max(20.0, args.observer_timeout)
            )
            packet = struct.pack('<IIB', world_ms, 0, 0) + state
            tmp_payload = payload_path.with_suffix('.de.tmp')
            tmp_payload.write_bytes(packet)
            tmp_payload.replace(payload_path)
            metadata = {
                'map': map_name,
                'checksum': f'{checksum:08x}',
                'slot': 0,
                'world_ms': world_ms,
                'state_bytes': len(state),
                'de_payload_bytes': len(packet),
                'sha256': hashlib.sha256(packet).hexdigest(),
                'captured_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                'match_profile_mode': MATCH_PROFILE_MODE,
                'equip_enabled': bool(EQUIP_ON),
                'profile_items_sha256': capture_signature,
                'player_join_tick': match.player_join_ticks.get(0),
            }
            tmp_meta = metadata_path.with_suffix('.json.tmp')
            tmp_meta.write_text(json.dumps(metadata, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
            tmp_meta.replace(metadata_path)
            manifest[map_name] = {'checksum': f'{checksum:08x}', 'status': 'captured', 'file': payload_path.name}
            write_manifest()
            log('[CAPTURE %d/%d] saved %s (%d-byte state)' % (index, len(maps), payload_path.name, len(state)))
        except Exception as exc:
            manifest[map_name] = {'checksum': f'{checksum:08x}', 'status': 'failed', 'error': str(exc)}
            write_manifest()
            log('[CAPTURE %d/%d] failed %s: %r' % (index, len(maps), map_name, exc))
            if isinstance(exc, ObserverCompatibilityError):
                log('[CAPTURE] stopping: observer047.dll signatures do not match %s; '
                    'use the executable build this DLL was made for' % args.observer_exe)
                break
        finally:
            matchmaker.snapshot_sink = None
            if match is not None:
                matchmaker.discard_candidate(match)
            else:
                for active in list(matchmaker.matches.values()):
                    if active.map_name == map_name:
                        matchmaker.discard_candidate(active)
            await asyncio.sleep(0.5)

    matchmaker.maps = original_maps
    matchmaker.snapshot_sink = None
    matchmaker.archive_observer_logs_path = None
    successes = sum(1 for row in manifest.values() if row.get('status') == 'captured')
    failures = sum(1 for row in manifest.values() if row.get('status') == 'failed')
    bundle_path = output_dir.with_suffix('.zip')
    with zipfile.ZipFile(bundle_path, 'w', compression=zipfile.ZIP_DEFLATED) as bundle:
        for file_path in sorted(output_dir.iterdir()):
            if file_path.is_file():
                bundle.write(file_path, arcname=file_path.name)
    log('[CAPTURE] finished: %d captured, %d failed; files are in %s; bundle=%s' %
        (successes, failures, output_dir, bundle_path))


async def main_with_range_capture(args):
    global RANGE_PORT, RANGE_MATCH_ID, RANGE_FLAG, RANGE_TOKEN, MATCH_PROFILE_MODE, MATCH_WORLD_MODE
    RANGE_PORT = args.range_port
    RANGE_MATCH_ID = args.range_match_id
    RANGE_FLAG = args.range_flag
    RANGE_TOKEN = args.range_token
    MATCH_PROFILE_MODE = args.match_profile
    MATCH_WORLD_MODE = args.match_world
    global SOLO_BOTS, SOLO_KIND  # [SOLO EDIT 6/6]
    SOLO_BOTS, SOLO_KIND = args.bots, args.solo_kind
    # The lobby redirect and the match responder must advertise the same
    # port and match id. The responder supplies the known-good DE world snapshot.
    rudnya.MATCH_PORT = RANGE_PORT
    rudnya.DUMMY_MATCH_ID = RANGE_MATCH_ID
    rudnya.MATCH_PROFILE_PROVIDER = match_profile_for
    rudnya.MATCH_MAP_PROVIDER = match_map_for
    # Match item records use the source layout plus the weapon attachment list.
    # This serializer preserves that layout and includes installed modules.
    rudnya.MATCH_ITEM_RECORD_PROVIDER = match_item_record
    if args.host != '127.0.0.1':
        raise SystemExit('This diagnostic build supports --host 127.0.0.1 only')
    loop = asyncio.get_running_loop()
    match_server = rudnya.UdpServer(
        rudnya.match, rudnya.MATCH_IDS.get, rudnya.MATCH_FIXED_SIZES)
    match_transport, _ = await loop.create_datagram_endpoint(
        lambda: MatchEndpoint(match_server), local_addr=(args.host, RANGE_PORT))
    async def match_ticks():
        while True:
            await asyncio.sleep(0.05)
            match_server.tick()
    tick_task = loop.create_task(match_ticks())
    log('[MAPS] loaded %d usable maps from %s; Play rotates through the full list' %
        (len(MATCH_MAPS), MAP_CATALOG_PATH))
    log('[GAME] match server on %s:%d; Play -> all catalog maps; '
        'weapon context action -> shooting_range' % (args.host, RANGE_PORT))
    try:
        await main(args)
    finally:
        tick_task.cancel()
        match_transport.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--tcp-port', type=int, default=65000)
    parser.add_argument('--udp-port', type=int, default=65001)
    parser.add_argument('--stage', type=int, choices=(0, 1, 2, 3, 4, 5), default=1,
                        help='0 = login only, 1 = init with empty inventory, 2 = init with a starter loadout, '
                             '3 = id scan: warehouse gets dictionary ids from --scan, '
                             '4 = valid-id scan: finds which ids exist (client log), then crashes on purpose, '
                             '5 = stackable probe: finds which of the valid ids are stackable (needs --valid)')
    parser.add_argument('--scan', default='1-40', help='stage 3/4: dictionary id range, e.g. 1-40 (stage 4: at most about 700)')
    parser.add_argument('--skip', default='',
                        help='comma-separated hex opcodes to leave out of the init sequence, e.g. 8a,9d')
    parser.add_argument('--log', type=Path, default=LOG_PATH)
    parser.add_argument('--valid', default='valid_ids.txt', help='stage 5: file with the existing dictionary ids')
    parser.add_argument('--max-id', type=int, default=372, help='stage 5: ignore ids above this (the scan table cut-off)')
    parser.add_argument('--equip-reply', default='87', choices=('87',),
                        help='message sent after the client changes equipment (default 87 = full profile, confirmed to work)')
    parser.add_argument('--fresh', action='store_true', help='stage 2: forget the saved equipment (profile_state.json)')
    parser.add_argument('--equip-slots', default='',
                        help='stage 2: put items on profile 1, e.g. 2:31,4:45,7:106,8:50:60  (slot:dictionary id[:count])')
    parser.add_argument('--equip', action='store_true',
                        help='stage 2: also equip the starter items on profile 1 (slot numbers are from 0.69, unverified)')
    parser.add_argument('--items-file', default='', help='stage 2: file with one "id" or "id:s" per line (all_items.txt)')
    parser.add_argument('--items', default='',
                        help='stage 2: dictionary ids to give, e.g. 31,45,106,50:s:60  (":s" = stackable, ":N" = quantity)')
    parser.add_argument('--range-port', type=int, default=65002)
    parser.add_argument('--range-match-id', type=int, default=1)
    parser.add_argument('--range-flag', type=int, choices=range(256), default=0)
    parser.add_argument('--range-token', type=int, default=1)
    parser.add_argument('--observer-game-dir', default=str(Path(__file__).resolve().parent),
                        help='game binaries directory used by the hidden observer')
    parser.add_argument('--observer-launcher', default=str(Path(__file__).resolve().parent / 'simhost047.py'),
                        help='simhost047.py path')
    parser.add_argument('--observer-exe', choices=('survarium.exe', 'survarium-2.exe'),
                        default='survarium.exe', help='renderer used by the hidden observer')
    parser.add_argument('--observer-control-port', type=int, default=None,
                        help='observer control UDP port (default: match port + 1)')
    parser.add_argument('--observer-timeout', type=float, default=60.0,
                        help='seconds to wait for observer world-start notification')
    parser.add_argument('--match-world', choices=('local', 'observer', 'snapshot', 'solo'), default='observer',  # [SOLO EDIT 6/6] + solo
                        help='local: client simulates the match world; observer: inject a live observer snapshot; '
                             'solo: Play starts a client-run local match through lobby 0x83 sub 0x5B')
    parser.add_argument('--bots', type=int, choices=range(0, 16), default=0, metavar='N',  # [SOLO EDIT 6/6]
                        help='solo: number of bots across both teams, 0..15')
    parser.add_argument('--solo-filter', default='', metavar='TEXT',  # [SOLO EDIT 7/7]
                        help='solo: maps to pick from at random: empty = all, a mode (tdm, ah, ctp, br, slr_vn), a level '
                             '(level_03), both (level_03_day_tdm) or an exact map name')
    parser.add_argument('--solo-kind', type=int, choices=range(1, 256), default=1, metavar='N',  # [SOLO EDIT 6/6]
                        help='solo: local match kind byte of the 0x83 sub 0x5B message (non-zero; 1 first, 2 is handled differently by the client)')
    parser.add_argument('--play-map', default=None, help='pin one available map for reproduction; default is shuffled rotation')
    parser.add_argument('--recapture-snapshots', action='store_true', help='overwrite existing captures using the player-matched observer render settings')
    parser.add_argument('--capture-map', default=None, help='capture only this named map when collecting snapshots')
    parser.add_argument('--snapshot-dir', type=Path, default=Path(__file__).resolve().parent / 'world_snapshots')
    parser.add_argument('--capture-world-snapshots', nargs='?', const='world_snapshots', default=None, metavar='DIR',
                        help='offline batch: load every catalog map in an observer and save per-slot 0xDE payloads to DIR')
    parser.add_argument('--match-profile', choices=('source', 'primary', 'sidearm', 'ammo', 'weapons', 'all'),
                        default='all', help='match test profile: keep source kit or overlay selected lobby slots')
    options = parser.parse_args()
    if options.capture_world_snapshots:
        options.match_world = 'observer'
    _log_file = options.log.open('a', encoding='utf-8', errors='replace')
    STARTER = options.stage == 2
    EQUIP_REPLY = options.equip_reply
    EQUIP_ON = (bool(options.equip) or bool(options.equip_slots.strip())) and options.stage == 2
    if options.equip_slots.strip():
        EQUIP.clear()
        for tok in options.equip_slots.split(','):
            parts = [int(x) for x in tok.strip().split(':')]
            EQUIP[parts[0]] = (parts[1], parts[2] if len(parts) > 2 else 1)
    ITEMS[:] = []
    if options.stage == 2:
        if options.items_file:
            # one entry per line: "id" or "id:s" or "id:s:quantity" (see parse_stack_log.py -> all_items.txt)
            toks = [t for t in Path(options.items_file).read_text().split() if t.strip()]
            for n, tok in enumerate(toks, 1):
                parts = tok.split(':')
                stack = 's' in parts[1:]
                qty = next((int(x) for x in parts[1:] if x.isdigit()), 100 if stack else 1)
                ITEMS.append((n, int(parts[0]), qty, stack))
        elif options.items.strip():
            for n, tok in enumerate(options.items.split(','), 1):
                parts = tok.strip().split(':')
                qty = next((int(x) for x in parts[1:] if x.isdigit()), 1)
                ITEMS.append((n, int(parts[0]), qty, 's' in parts[1:]))
        else:
            ITEMS[:] = STARTER_ITEMS
    elif options.stage == 5:
        ids = [int(x) for x in Path(options.valid).read_text().split() if int(x) <= options.max_id]
        if not ids:
            raise SystemExit('no ids in %s (<= %d)' % (options.valid, options.max_id))
        STACK_IDS[:] = ids
        INIT[:] = [e for e in INIT if e[0] != 0x89]
        INIT.insert(2, (0x89, m_89_stackprobe))
        log('stackable probe: %d ids, %d bytes of units; the client will crash afterwards on purpose' % (len(ids), 59 * len(ids)))
    elif options.stage == 4:
        lo, hi = parse_range(options.scan)
        SCAN_VALID = (lo, hi)
        # 0x8a (table) right after the profile, and a deliberately broken warehouse at the very end
        INIT[:] = [e for e in INIT if e[0] != 0x8a]
        INIT.insert(1, (0x8a, m_8a))
        INIT.append((0x89, m_89_crash))
        log('valid-id scan: table with dictionary ids %d..%d, the client will crash at the end on purpose' % (lo, hi))
    elif options.stage == 3:
        SCAN = True
        lo, hi = parse_range(options.scan)
        ITEMS[:] = [(n - lo + 1, n, 1, False) for n in range(lo, hi + 1)]
        log('id scan: dictionary ids %d..%d (all sent as NOT stackable)' % (lo, hi))
    if options.stage == 2 and not options.equip_slots.strip() and not options.fresh:
        saved = load_equip_state()
        if saved:
            PROFILE_EQUIP[1].clear()
            PROFILE_EQUIP[1].update(saved)
            EQUIP_ON = True
            log('equipment loaded from %s' % STATE_FILE)
        saved_profiles, saved_active = load_extra_profile_state()
        for profile in (2, 3):
            PROFILE_EQUIP[profile].update(saved_profiles[profile])
            if saved_profiles[profile]:
                EQUIP_ON = True
        set_active_profile(saved_active)
    if options.stage == 2 and options.fresh:
        for state_file in (STATE_FILE, EXTRA_PROFILE_STATE_FILE):
            if state_file.exists():
                state_file.unlink()
        PROFILE_EQUIP[2].clear()
        PROFILE_EQUIP[3].clear()
        set_active_profile(1)
    if EQUIP_ON:
        for equipment in PROFILE_EQUIP.values():
            limit_pocket_counts(equipment)
            ensure_sidearm_ammo(equipment)
        log('equipment (profile 1): ' + ', '.join('slot %d = id %d x%d' % (k, v[0], v[1]) for k, v in sorted(EQUIP.items())))
    log('warehouse (0x89): %d item(s): %s' % (len(ITEMS), ', '.join(
        'id %d x%d%s' % (t, q, ' stack' if st else '') for _, t, q, st in ITEMS[:40])))
    skipped = {int(x, 16) for x in options.skip.split(',') if x.strip()}
    INIT[:] = [entry for entry in INIT if entry[0] not in skipped]
    if sys.platform == 'win32':   # the Proactor loop stops reading UDP after one socket error
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    try:
        asyncio.run(main_with_range_capture(options))
    except KeyboardInterrupt:
        log('stopped by user')
