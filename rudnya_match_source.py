import asyncio
import base64
import collections
import ctypes
import lzma
import secrets
import socket
import struct
import sys
import time

LOGIN_PORT, LOBBY_PORT, MATCH_PORT = 65000, 65001, 65002
MAP, MAP_CHECKSUM = (
    "level_01_day_tdm",
    0xC572C924,
)  # the client compares the level's collision checksum
MATCH_SECONDS = (
    int(sys.argv[1]) if __name__ == "__main__" and len(sys.argv) > 1
    and sys.argv[1].isdigit() else 900
)  # the mode's match_time; another value needs the same
# -force_match_time_in_sec=N on the client
MATCH_STARTS_MS = 21600  # world time of "Match started" (the end of the countdown)
MATCH_PROFILE_PROVIDER = None  # optional lobby callback: ip -> (name, equipped_items)
MATCH_ITEM_RECORD_PROVIDER = None  # optional serializer for lobby-owned item records
MATCH_MAP_PROVIDER = None  # optional lobby callback: ip -> (map name, collision checksum)
MATCH_TICKET_PROVIDER = None  # optional: connect key -> (match, slot), used by observer-backed matches
MATCH_PLAYER_LOADED = None  # optional: callback(match, slot), sends a live observer snapshot to the player

# ---- DUMMY data
DUMMY_RSA_N = (1 << 1023) | 0x5D  # dummy password encryption
DUMMY_ACCOUNT, DUMMY_MATCH_ID = (
    1,
    1,
)  # every player is account 1, every match is match 1
DUMMY_SILVER, DUMMY_GOLD = 5000, 500
ITEM_BASE = 0x100000  # item instance ids must stay out of the dictionary-id range
# DUMMY kit: (instance id, dictionary id, amount, stackable, loadout slot), faction 1's starter items
DUMMY_ITEMS = [
    (1, 106, 1, False, 7),
    (2, 18, 1, False, 10),  # assault rifle, pistol
    (3, 50, 200, True, 8),
    (4, 1178, 50, True, 9),  # rifle and pistol ammo
    (5, 66, 2, True, 13),
    (6, 5, 1, True, 14),
    (7, 219, 2, True, 15),  # medkits, grenades
    (8, 31, 1, False, 2),
    (9, 45, 1, False, 4),
    (10, 37, 1, False, 6),
]  # body armour, leg armour, boots
TYPE_SLOTS = {
    8,
    9,
    *range(11, 23),
}  # ammo and pocket slots name dictionary ids, the others item instances


# Pre-generated world snapshot to start a TDM match on Rudnya, compressed
DUMMY_WORLD = lzma.decompress(
    base64.b85decode(
        "{Wp48S^xk9=GL@E0stWa8~^|S5YJf5;1LT08C?KC2|O5JDnJ+rL-TH!<$LNvp9K;nXIV>(=F2F){^e*)DAb0(M!D3dPR5|>CBf$}2=Xx2T>I!M#I}UBq"
        "k?qY;-cx@b=-DGX?eCOev><bwIX^TJ7axYq{eZU@bnNM$IvKp;>2#Y!+xF?*cj-6FMHDAQD6Yt11PU3NfNtVcveVoaV~-1(_#OkG5}qe39%P^c&7eJ|4"
        "?aBhDc|ZNZRN8A|d8lZ6MWX)k977QxOG#XibNf-@17uj{^@5lS>m74lz|U{FjSS_(W=q>2RCUb6p@`bhT*!fD9e5o*lsG^1^PF$DT}GS+2Q-$hFf02JG"
        "I-F_Z}MLXcwNL0VyTyA7{bb(yPR8!$A(wXYW#I%LQ(wrd~u2@*8Z7QKAm(I=pmbiw^2h_+S<G*sOd)$4@@SE`c}AG)%Bpz=pk{wq8Bg9=sYMCmA%W?o|"
        "uZFmFx3dBbs@}9auz8<{ZBInbmk)*EU{Y(?9z1{?j1G!{JPK2?)pme~I{&4RQ>kH7hm({*SdQtLW=}wRvNh*SvrY6hRlkl%oxKF)<b(e_a^x8s&V@ZlB"
        "jbvhFBSEY;4<`pjpIK<YAb$zx|NA{LOS4b)9W2C5Zh$#WEgf<uPS7I!FH8%RjDaUfB;6@K<XE^$vqiDns@-*24+=3|7MEl*2OM;yY}}DUfGsFAF>`|>$"
        "imqDE0<kd_5+x(lhVXsrUmB;VH>OIiR+3ZoJc%Y0@hOi=a8l`fbUYU@L%JOb!yjrkXS70Tzi!)Gj+un3q}&}!}rYvEDab9FbGD#(^vT0F}jH${;7kf$J"
        "H|g&KD!?Bso#X#s$CHbrb70W4b!JSCbzD0KWeQX<146+6V|2M!*vDJjO2HgV3S6kR>b{A--B|R^AW_jb8(y9Fgy+qWM17`>rWBrL4Qw9EW8zCm2K*h-%"
        "IX8SgL!D&})C$yxl`?LKj{{-+HDTEpA!y6{p_jMNavv#FOg9rwO*--*Ibj~X9L`5+YptMo6*Ogqp`vO$a*PUVAhW~VtJoUi1$!|zrA00000K`6A{8f-9"
        "400FfIj3NL4wm4LpvBYQl0ssI200dcD"
    )
)

# ---- login (TCP): u8 length (0 = u32 length follows) + message
def der_element(tag, body):  # ASN.1 DER: tag, length, body
    length = (
        bytes([len(body)])
        if len(body) < 0x80
        else b"\x82" + len(body).to_bytes(2, "big")
    )
    return bytes([tag]) + length + body


def der_integer(value):
    return der_element(0x02, value.to_bytes((value.bit_length() + 8) // 8, "big"))


clients = {}  # client IP -> (login name, the address as that client reaches us)


async def login(reader, writer):
    # 0x01 sign_in (u8 auth, str login, ...) -> 0x0D: plain password, RSA key, nonce
    # 0x02 encrypted password -> 0x0B sign_in_success: account, lobby IPv4, lobby port, 1
    my_ip, client_ip = (
        writer.get_extra_info("sockname")[0],
        writer.get_extra_info("peername")[0],
    )

    def send(message):
        writer.write(
            bytes([len(message)]) + message
            if len(message) < 0x100
            else b"\0" + struct.pack("<I", len(message)) + message
        )

    try:
        while True:
            size = (await reader.readexactly(1))[0] or struct.unpack(
                "<I", await reader.readexactly(4)
            )[0]
            message = await reader.readexactly(size)
            if message[0] == 0x01:
                clients[client_ip] = (
                    message[3 : 3 + message[2]].decode("utf-8", "replace"),
                    my_ip,
                )
                key = der_element(0x30, der_integer(DUMMY_RSA_N) + der_integer(65537))
                send(
                    bytes([0x0D, 0, 0])
                    + struct.pack("<I", len(key))
                    + key
                    + struct.pack("<I", secrets.randbits(32))
                )
            elif message[0] == 0x02:
                lobby_ip = socket.inet_aton(my_ip)[::-1]  # IPv4 as a little-endian u32
                send(
                    bytes([0x0B, 0])
                    + struct.pack("<I", DUMMY_ACCOUNT)
                    + lobby_ip
                    + struct.pack("<HB", LOBBY_PORT, 1)
                )
                print(f"[login] {clients[client_ip][0]!r} from {client_ip}")
            await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionError):
        writer.close()


# ---- reliable UDP protocol from Vostok network_core
LOBBY_ORDERED = {
    *range(0x83, 0x99),
    0x9B,
    0x9C,
    0x9D,
    0x9F,
    0xA1,
    0xA2,
    *range(0xA5, 0xAC),
    0xB0,
    0xB2,
    0xB3,
    0xB5,
    0xB6,
    0xB8,
}
LOBBY_UNIQUE = {
    *range(0x2E, 0x36),
    *range(0x37, 0x3C),
    *range(0x45, 0x5F),
    0x80,
    0x81,
    0x82,
    0x9A,
    0x9E,
    0xAD,
    0xAE,
    0xAF,
    0xB1,
    0xB7,
    *range(0xB9, 0xC2),
}
MATCH_IDS = {
    0xD4: "order",
    0xF2: "order",
    0xDD: "unique",
    0xDE: "unique",
    0xF1: "unique",
    0xF5: "unique",
}
MATCH_FIXED_SIZES = {
    0xC9: 10,
    0xCA: 4,
    0xCB: 5,
    0xCC: 10,
    0xCD: 11,
    0xCE: 12,
    0xCF: 5,
    0xD0: 3,
    0xD1: 1,
    0xD2: 0,
    0xD3: 0,
    0xD4: 74,
    0xD6: 1,
}  # client messages without a length field


def lobby_id_mode(message_type):
    return (
        "order"
        if message_type in LOBBY_ORDERED
        else "unique"
        if message_type in LOBBY_UNIQUE
        else None
    )


class Peer:
    def __init__(self, address, transport, id_mode, fixed_sizes):
        self.address, self.transport, self.id_mode, self.fixed_sizes = (
            address,
            transport,
            id_mode,
            fixed_sizes,
        )
        self.local_seq, self.remote_seq, self.received_bits = (
            0,
            None,
            0,
        )  # received_bits: bit n = packet remote_seq - n
        self.next_id = {"order": 0, "unique": 0}
        self.unacked = {}  # seq -> message bytes, time sent
        self.seen = collections.deque(
            maxlen=128
        )  # ids of received messages (the client resends until acked)
        self.last_heard = self.last_sent = time.monotonic()
        self.ack_owed = False

    def packet(self, body):
        seq, ack = self.local_seq, 0x1FF if self.remote_seq is None else self.remote_seq
        self.local_seq = (seq + 1) % 512
        ack_bits = sum(
            0x40 >> back for back in range(4) if self.received_bits >> back & 1
        )  # packets ack .. ack-3 arrived
        flags = ack_bits | (ack >> 8 & 1) << 2 | (seq >> 8 & 1) << 1
        self.transport.sendto(
            bytes([seq & 0xFF, ack & 0xFF, flags]) + body, self.address
        )
        self.last_sent, self.ack_owed = time.monotonic(), False
        return seq

    def send(self, message_type, payload):
        mode = self.id_mode(message_type)
        message_id = None
        if mode:
            message_id = self.next_id[mode]
            self.next_id[mode] = (message_id + 1) & 0xFF
        chunks = [
            payload[start : start + 1000] for start in range(0, len(payload), 1000)
        ] or [
            b""
        ]  # the client buffers 1200 B
        for part, chunk in enumerate(chunks):
            head = bytes([message_type] + ([message_id] if mode else []))
            if len(chunks) > 1:
                head = (
                    b"\xff"
                    + head
                    + bytes([part] + ([len(chunks)] if part == 0 else []))
                )
            self.unacked[self.packet(head + chunk)] = (head + chunk, time.monotonic())

    def receive(self, data):
        ack_bytes, end = [data[2]], len(data)
        while ack_bytes[-1] & 0x80:
            end -= 1
            ack_bytes.append(data[end])  # more ack bytes come from the end
        flags = ack_bytes[-1]
        seq, ack, several = (
            data[0] | (flags >> 1 & 1) << 8,
            data[1] | (flags >> 2 & 1) << 8,
            flags & 1,
        )
        back = 0  # how far before `ack`
        for ack_byte in ack_bytes:  # 7 ack bits per byte, 4 in the last
            count = 7 if ack_byte & 0x80 else 4
            for bit in range(count):
                if ack_byte & (0x40 >> bit):
                    self.unacked.pop((ack - back - bit) % 512, None)
            back += count
        if self.remote_seq is None:
            self.remote_seq, self.received_bits = seq, 1
        elif 0 < (seq - self.remote_seq) % 512 < 256:
            self.received_bits = (
                self.received_bits << (seq - self.remote_seq) % 512 | 1
            ) & 0xFFFF
            self.remote_seq = seq
        elif (self.remote_seq - seq) % 512 < 16:
            self.received_bits |= 1 << (self.remote_seq - seq) % 512
        self.last_heard, self.ack_owed = time.monotonic(), True
        body, messages, position = data[3:end], [], 0
        if body and 0xFA <= body[0] <= 0xFD:
            return [(body[0], b"")]
        while position < len(body):
            message_type = body[position]
            position += 1
            escaped = message_type == 0xFF
            if escaped:
                message_type = body[position]
                position += 1
            mode = self.id_mode(message_type)
            key = (mode, body[position] if mode else None)
            if mode:
                position += 1
            if escaped:
                position += 2 if body[position] == 0 else 1
            size = self.fixed_sizes.get(message_type)
            if not several:
                size = len(body) - position
            elif size is None:
                size = body[position]
                position += 1
                if size == 0xFF:
                    size = body[position] | body[position + 1] << 8
                    position += 2
            if mode is None or key not in self.seen:
                messages.append((message_type, body[position : position + size]))
            if mode:
                self.seen.append(key)
            position += size
        return messages

    def tick(self):
        now = time.monotonic()
        for seq, (message, sent) in list(
            self.unacked.items()
        ):  # resend what is not acked yet
            if now - sent > 0.5:
                del self.unacked[seq]
                self.unacked[self.packet(message)] = (message, now)
        if self.ack_owed or now - self.last_sent > 0.5:
            self.packet(b"\xfc")  # ack / keepalive


class UdpServer(asyncio.DatagramProtocol):
    def __init__(self, handler, id_mode, fixed_sizes):
        self.handler, self.id_mode, self.fixed_sizes, self.peers = (
            handler,
            id_mode,
            fixed_sizes,
            {},
        )

    def connection_made(self, transport):
        self.transport = transport
        if (
            sys.platform == "win32"
        ):  # Windows: a send to a closed port would end this socket's receiving (SIO_UDP_CONNRESET off)
            disabled = ctypes.c_int(0)
            ctypes.windll.ws2_32.WSAIoctl(
                transport.get_extra_info("socket").fileno(),
                0x9800000C,
                ctypes.byref(disabled),
                4,
                None,
                0,
                ctypes.byref(ctypes.c_ulong()),
                None,
                None,
            )

    def datagram_received(self, data, address):
        peer = self.peers.get(address)
        if peer is None:
            peer = self.peers[address] = Peer(
                address, self.transport, self.id_mode, self.fixed_sizes
            )
        try:
            messages = peer.receive(data)
        except IndexError:
            return
        for message_type, payload in messages:
            if message_type in (0xFA, 0xFD):
                peer.packet(b"\xfb")
                del self.peers[address]
                return  # disconnect
            if message_type < 0xFA:
                self.handler(peer, message_type, payload)
        peer.tick()

    def tick(self):
        for address, peer in list(self.peers.items()):
            if time.monotonic() - peer.last_heard > 30:
                del self.peers[address]
            else:
                peer.tick()


# ---- lobby
def short_string(text):
    data = text.encode()
    return bytes([len(data)]) + data


def raw_lzma(data):
    return lzma.compress(
        data,
        format=lzma.FORMAT_RAW,
        filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 4096}],
    )


def item_record(item_id, dictionary_id, amount, stackable):
    # u32 instance id, u16 dictionary id, u32 condition (or stack count), [u32, u32 if not stackable], 4 empty lists
    record = struct.pack(
        "<IHI", item_id, dictionary_id, amount if stackable else 1_000_000
    )
    return record + (b"" if stackable else bytes(8)) + bytes(7)


def pocket_slots():
    """Six native pocket descriptors, read by 5B5E90 and exposed by 633EB1.

    Wire fields: slot ID, owner kind, owner slot, pocket type, depth.
    Type IDs from 6A9E2E: generic=0, grenade=1, trap=2, drug=3.
    Owner kind 1 is character-owned (UI ownerSlot=0), not attached to armor.
    """
    kinds = (3, 1, 2, 0, 0, 0)
    return struct.pack('<I', 0x3f) + b''.join(
        struct.pack('<5B', 13 + i, 1, 0, kind, 2)
        for i, kind in enumerate(kinds))


def profile_block(name, items=None):
    # team, name, clan, account, AI index -1 (human), face; one loadout over items (slot -> item index, amount)
    items = DUMMY_ITEMS if items is None else items
    loadout_id = DUMMY_ACCOUNT << 4 | 1
    block = b"\0" + short_string(name) + short_string("")
    block += struct.pack(
        "<QIIIBBBBB", DUMMY_ACCOUNT, 0, 0, 0xFFFFFFFF, 0, 0, 0, 1, len(items)
    )
    slot_mask = sum(1 << item[4] for item in items)
    block += (
        struct.pack("<BBI", 0, 1, loadout_id)
        + short_string("DUMMY loadout")
        + struct.pack("<I", slot_mask)
    )
    for index, item in sorted(enumerate(items), key=lambda pair: pair[1][4]):
        block += struct.pack("<HH", index, item[2])
    block += pocket_slots() + bytes(16)
    for item_id, dictionary_id, amount, stackable, slot in items:
        if MATCH_ITEM_RECORD_PROVIDER:
            block += MATCH_ITEM_RECORD_PROVIDER(
                item_id, dictionary_id, amount, stackable, slot)
        else:
            block += item_record(
                dictionary_id if slot in TYPE_SLOTS else ITEM_BASE + item_id,
                dictionary_id,
                amount,
                stackable,
            )
    return block, loadout_id


def sign_in_messages(name):
    # LOADING DATA closes after: name 0x8F, inventory 0x89 (before the profile), profile 0x87, idle matchmaking 0x85,
    # money 0x8B, reputations 0x92, tutorial settings 0x9D (all tutorials done)
    block, loadout_id = profile_block(name)
    inventory = raw_lzma(
        b"".join(item_record(ITEM_BASE + item[0], *item[1:4]) for item in DUMMY_ITEMS)
    )
    return [
        (0x8F, b"\0" + short_string(name)),
        (0x89, struct.pack("<II", len(DUMMY_ITEMS), len(inventory)) + inventory),
        (0x87, block + struct.pack("<IIBIII", 1, loadout_id, 0, 0, 0, 0)),
        (0x85, b"\0"),
        (0x8B, struct.pack("<6I", DUMMY_SILVER, DUMMY_GOLD, 0, 0, 0, 0)),
        (0x92, struct.pack("<BBIIIB", 0, 1, 0, 0, 0, 0)),
        (0x9D, struct.pack("<BIIBH", 0, 0xFFFFFFFF, 0, 1, 0)),
    ]


def lobby(peer, message_type, payload):
    name, my_ip = clients.get(peer.address[0], ("DUMMY player", "127.0.0.1"))
    if message_type == 0x2E:  # sign-in
        peer.send(0x80, b"\0\0" + struct.pack("<QIB", DUMMY_ACCOUNT, 0, 0) + bytes(8))
        for reply in sign_in_messages(name):
            peer.send(*reply)
        print(f"[lobby] {name} signed in")
    elif message_type == 0x2F:  # PLAY: a match at once (found, then where to connect)
        peer.send(0x85, struct.pack("<BIIB", 2, DUMMY_MATCH_ID, 0, 0))
        peer.send(
            0x82,
            short_string(my_ip)
            + struct.pack(
                "<HIBI", MATCH_PORT, DUMMY_MATCH_ID, 0, secrets.randbits(32) | 1
            ),
        )
    elif (
        message_type == 0x48 and payload[:1] == b"\x0f"
    ):  # back in the lobby after a match
        peer.send(0x85, b"\0")  # matchmaking idle: FIND MATCH works again


# ---- match
def match_options(name=None, items=None, map_name=None):
    # 20 profiles, then u16 duration, u8 players, u32 match id, bit-packed-inputs
    # byte, local-world byte, two reserved bytes, u16 level code, map, padding.
    empty = (
        b"\0"
        + short_string("")
        + short_string("")
        + struct.pack("<QIIIBBBBB", 0, 0, 0, 0xFFFFFFFF, 0, 0, 0, 0, 0)
    )
    blocks = profile_block(name or "DUMMY player", items)[0] + empty * 19
    return raw_lzma(
        blocks
        + struct.pack("<HBIBBBBH", 5000, 1, DUMMY_MATCH_ID, 0, 1, 0, 0, 1)
        + short_string(MAP if map_name is None else map_name)
        + bytes(80)
    )


def match(peer, message_type, payload):
    if message_type == 0xC9:  # u32 key -> the port range for 0xCA
        if MATCH_TICKET_PROVIDER and len(payload) >= 4:
            ticket = MATCH_TICKET_PROVIDER(struct.unpack_from("<I", payload)[0])
            if ticket:
                match_state, slot = ticket
                peer.match_state, peer.match_slot = match_state, slot
                if not hasattr(match_state, "peers"):
                    match_state.peers = {}
                match_state.peers[slot] = peer
        peer.send(0xDC, struct.pack("<HH", MATCH_PORT, MATCH_PORT))
    elif (
        message_type == 0xCA
    ):  # -> slot 0, collision checksum, options: the level loads
        match_state = getattr(peer, "match_state", None)
        slot = getattr(peer, "match_slot", None)
        if match_state is not None and slot in match_state.static_infos:
            peer.match_map_name = match_state.map_name
            peer.match_map_checksum = match_state.checksum
            peer.send(0xDD, match_state.static_infos[slot])
            print(
                f"[match] {peer.address[0]} received frozen DD for match "
                f"{match_state.id}, slot {slot}, {match_state.map_name}"
            )
            return
        if MATCH_TICKET_PROVIDER:
            print(f"[match] refusing CA without a valid observer-backed match ticket from {peer.address}")
            return
        name, items = MATCH_PROFILE_PROVIDER(peer.address[0]) if MATCH_PROFILE_PROVIDER else (None, None)
        map_name, checksum = (
            MATCH_MAP_PROVIDER(peer.address[0]) if MATCH_MAP_PROVIDER
            else (MAP, MAP_CHECKSUM)
        )
        peer.match_map_name, peer.match_map_checksum = map_name, checksum
        peer.send(0xDD, struct.pack("<BI", 0, checksum) + match_options(name, items, map_name))
    elif (
        message_type == 0xCB
    ):  # level loaded -> the world (u32 time, u32 hash, u8 raw, state)
        match_state = getattr(peer, "match_state", None)
        slot = getattr(peer, "match_slot", None)
        if match_state is not None:
            if slot == 19:
                # The observer reports world readiness over its control socket.
                print(f"[match] observer loaded {match_state.map_name} for match {match_state.id}")
                return
            if MATCH_PLAYER_LOADED:
                MATCH_PLAYER_LOADED(match_state, slot)
                return
        elif MATCH_TICKET_PROVIDER:
            print(f"[match] refusing CB from unassigned peer {peer.address}")
            return
        map_name = getattr(peer, "match_map_name", MAP)
        map_checksum = getattr(peer, "match_map_checksum", MAP_CHECKSUM)
        if map_name == "shooting_range":
            # There is no captured shooting_range DE snapshot. Holding here
            # preserves the old black loading screen and avoids sending the
            # incompatible Rudnya world state into the range client.
            print(f"[match] {peer.address[0]} in shooting_range; withholding DE snapshot")
            return
        if (map_name, map_checksum) != (MAP, MAP_CHECKSUM):
            # The map catalog can select any known level, but the bundled DE
            # world is only valid for Rudnya's exact variant/checksum.
            # Do not inject Rudnya state into another map; its snapshot will
            # be supplied separately when captured.
            print(
                f"[match] {peer.address[0]} loaded {map_name} "
                f"({map_checksum:08x}); waiting for a matching DE snapshot"
            )
            return
        world_time = struct.unpack_from("<I", DUMMY_WORLD)[0]
        peer.send(0xDE, struct.pack("<IIB", world_time, 0, 0) + DUMMY_WORLD)
        print(f"[match] {peer.address[0]} in the world for {MATCH_SECONDS} s")
        # the client runs the match itself; at its end the server says "your slot leaves" (0xE0: u8 tick, u8 slot 0), which
        # brings up the results screen. The tick is the client's own at that moment, two ticks ahead.
        end_ms = MATCH_STARTS_MS + MATCH_SECONDS * 1000 + 500
        slot_leaves = struct.pack("<BB", (end_ms // 50 + 2) & 0xFF, 0)
        asyncio.get_running_loop().call_later(
            (end_ms - world_time) / 1000, peer.send, 0xE0, slot_leaves
        )


async def main():
    loop = asyncio.get_running_loop()
    await asyncio.start_server(login, "0.0.0.0", LOGIN_PORT)
    servers = []
    for port, handler, id_mode, fixed_sizes in (
        (LOBBY_PORT, lobby, lobby_id_mode, {}),
        (MATCH_PORT, match, MATCH_IDS.get, MATCH_FIXED_SIZES),
    ):
        server = UdpServer(handler, id_mode, fixed_sizes)
        await loop.create_datagram_endpoint(
            lambda: server, local_addr=("0.0.0.0", port)
        )
        servers.append(server)
    print(
        f"mini047: login {LOGIN_PORT}, lobby {LOBBY_PORT}, match {MATCH_PORT} - start the game with -server=<this PC>:{LOGIN_PORT}"
    )
    while True:
        await asyncio.sleep(0.05)
        for server in servers:
            server.tick()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
