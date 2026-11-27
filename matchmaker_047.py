import asyncio
import lzma
import os
import random
import secrets
import subprocess
import struct
import sys
import time

OBSERVER_SLOT = 19
OBSERVER_LOGIN_PREFIX = "observer-"
OBSERVER_SETTINGS = {
    "r_fullscreen": "off", "r_resolution": "640x480", "r_vsync": "off",
    # The hidden renderer only produces world state; keep it silent.
    "s_general_volume": "0.0", "s_ingame_volume": "0.0",
    "s_music_volume": "0.0", "sound_commands_volume": "0.0",
}
TICK_MS = 50
WORLD_START_MS = 1000
JOIN_AHEAD_TICKS = 2
FIRST_JOIN_DELAY_S = 0.5
SNAPSHOT_MIN_AGE_S = 1.0
SNAPSHOT_RETRY_S = 0.25
SNAPSHOT_RETRIES = 40
OVER_PHASES = (4, 5)
LZMA_FILTERS = [{"id": lzma.FILTER_LZMA2, "dict_size": 4096}]
MAX_MAP_ATTEMPTS_PER_PLAY = 3


class ObserverCompatibilityError(RuntimeError):
    pass


def short_string(text):
    data = text.encode()
    return bytes([len(data)]) + data


def match_found(match_id):
    return struct.pack("<BIIB", 2, match_id, 0, 0)


def connect_to_match(host, port, match_id, team, key):
    return short_string(host) + struct.pack("<HIBI", port, match_id, team, key)


def static_info(slot, checksum, options):
    return struct.pack("<BI", slot, checksum) + lzma.compress(
        options, format=lzma.FORMAT_RAW, filters=LZMA_FILTERS
    )


def dynamic_info(world_ms, state):
    return struct.pack("<IIB", world_ms, 0, 0) + state


def player_joins(tick, slot):
    return struct.pack("<BB", tick & 0xFF, slot)


def player_leaves(tick, slot):
    return struct.pack("<BB", tick & 0xFF, slot)


def state_has_slot(state, slot):
    return len(state) >= 13 and (struct.unpack_from("<I", state, 9)[0] >> slot) & 1 == 1


def write_observer_settings(product_name):
    """Inherit visual state flags from the player's Survarium config.

    The effect-presence bit serialized for damage zones must match the client.
    Observers use separate product folders, so copy emitter-affecting settings
    from the normal Survarium user.cfg before launching the hidden client.
    """
    folder = os.path.join(os.environ.get("LOCALAPPDATA", ""), product_name)
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, "user.cfg")
    lines = []
    source = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Survarium", "user.cfg")
    inherited = {}
    if os.path.isfile(source):
        with open(source, encoding="utf-8", errors="replace") as source_file:
            for raw in source_file:
                parts = raw.strip().split(None, 1)
                if len(parts) == 2 and (parts[0] in {"r_particles_quality", "r_graphics_quality", "r_effects_quality", "r_geometry_quality", "r_lighting_quality", "r_shading_quality", "renderer_version"}):
                    inherited[parts[0]] = parts[1]
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as settings_file:
            lines = [
                line.rstrip("\r\n").replace("\0", "")
                for line in settings_file
                if line.split(" ", 1)[0] not in OBSERVER_SETTINGS
            ]
    lines = [line for line in lines if line.split(" ", 1)[0] not in inherited]
    lines += [f"{key} {value}" for key, value in inherited.items()]
    lines += [f"{key} {value}" for key, value in OBSERVER_SETTINGS.items()]
    with open(path, "w", encoding="utf-8", newline="\r\n") as settings_file:
        settings_file.write("\n".join(line for line in lines if line.strip()) + "\n")


class Observer:
    def __init__(self, login, password, process):
        self.login, self.password, self.process = login, password, process
        self.address = None
        self.started_at = None
        self.snapshot_parts = {}
        self.snapshot_waiting = []
        self.next_snapshot_id = 1


class Match:
    def __init__(self, match_id, map_name, checksum, accounts):
        self.id, self.map_name, self.checksum = match_id, map_name, checksum
        self.accounts = list(accounts)
        self.slots = {account: slot for slot, account in enumerate(self.accounts)}
        self.keys = {account: secrets.randbits(32) | 1 for account in self.accounts}
        self.observer_key = secrets.randbits(32) | 1
        self.static_infos = {}
        self.observer = None
        self.world_started_at = None
        self.waiting_players = []
        self.loaded_players = set()
        self.player_join_ticks = {}
        self.saved_join_tick = None
        self.over = False
        self.world_ready = None

    def team(self, slot):
        return slot % 2

    def world_ms(self):
        return WORLD_START_MS + int((time.monotonic() - self.world_started_at) * 1000)

    def join_tick(self):
        return self.world_ms() // TICK_MS + JOIN_AHEAD_TICKS


class Matchmaker(asyncio.DatagramProtocol):
    def __init__(
        self,
        maps,
        build_options,
        send_lobby,
        send_match,
        public_host,
        match_port,
        game_bin_dir,
        launcher_path,
        observer_exe,
        control_port,
        log_dir,
        min_players=1,
        max_players=8,
        queue_wait_s=10.0,
        started_timeout_s=60.0,
        local_world=False,
        snapshots=None,
        snapshot_join_ticks=None,
        on_match_over=None,
        log=print,
    ):
        self.maps = [(name, checksum) for name, checksum in maps if checksum]
        random.shuffle(self.maps)
        self.build_options = build_options
        self.send_lobby, self.send_match = send_lobby, send_match
        self.public_host, self.match_port = public_host, match_port
        self.game_bin_dir, self.launcher_path = game_bin_dir, launcher_path
        self.observer_exe = observer_exe
        self.control_port, self.log_dir = control_port, log_dir
        self.min_players, self.max_players = min_players, min(max_players, OBSERVER_SLOT)
        self.queue_wait_s, self.started_timeout_s = queue_wait_s, started_timeout_s
        self.local_world = bool(local_world)
        self.snapshots = snapshots or {}
        self.snapshot_join_ticks = snapshot_join_ticks or {}
        self.on_match_over, self.log = on_match_over, log
        self.queue = {}
        self.matches = {}
        self.tickets = {}
        self.observers_by_address = {}
        self.unbound_observers = []
        self.observer_matches = {}
        self.next_match_id = 1
        self.next_map = 0
        self.bad_maps = set()
        self.transport = None
        # Optional consumer used by the offline map snapshot collector.
        # It receives a verified per-slot world state before the DE is sent.
        self.snapshot_sink = None

    async def start(self):
        loop = asyncio.get_running_loop()
        await loop.create_datagram_endpoint(lambda: self, local_addr=("127.0.0.1", self.control_port))
        loop.create_task(self.form_matches_forever())

    def connection_made(self, transport):
        self.transport = transport

    def enqueue(self, account):
        self.queue.setdefault(account, time.monotonic())

    def leave_queue(self, account):
        self.queue.pop(account, None)

    async def form_matches_forever(self):
        while True:
            await self.form_ready_matches()
            await asyncio.sleep(1.0)

    async def form_ready_matches(self):
        while len(self.queue) >= self.min_players:
            oldest_wait = time.monotonic() - min(self.queue.values())
            if len(self.queue) < self.max_players and oldest_wait < self.queue_wait_s:
                return
            accounts = sorted(self.queue, key=self.queue.get)[: self.max_players]
            for account in accounts:
                del self.queue[account]
            await self.create_match(accounts)

    async def create_match(self, accounts, requested_map=None, notify=True):
        loop = asyncio.get_running_loop()
        match_id = self.next_match_id
        match = None
        last_error = None
        # Do not redirect the player until this map's observer has loaded it.
        # A stale checksum can make the client reject the map; skip that catalog
        # entry and try the next one instead of sending the player into a crash.
        choices = [requested_map] if requested_map is not None else self.maps
        max_attempts = 1 if requested_map is not None or len(choices) == 1 else min(len(choices), MAX_MAP_ATTEMPTS_PER_PLAY)
        for _ in range(max_attempts):
            map_name, checksum = choices[0] if requested_map is not None else choices[self.next_map % len(choices)]
            if requested_map is None:
                self.next_map += 1
            if map_name in self.bad_maps:
                continue
            candidate = Match(match_id, map_name, checksum, accounts)
            candidate.world_ready = loop.create_future()
            self.matches[match_id] = candidate
            options = self.build_options(candidate)
            for account, slot in candidate.slots.items():
                candidate.static_infos[slot] = static_info(slot, checksum, options)
                self.tickets[candidate.keys[account]] = (candidate, slot)
            candidate.static_infos[OBSERVER_SLOT] = static_info(OBSERVER_SLOT, checksum, options)
            self.tickets[candidate.observer_key] = (candidate, OBSERVER_SLOT)
            self.log(f"[mm] match {match_id}: checking {map_name} ({len(accounts)} player(s))")
            if self.snapshots:
                candidate.saved_payload = self.snapshots[(map_name, checksum)]
                candidate.saved_join_tick = self.snapshot_join_ticks.get((map_name, checksum))
                match = candidate
                self.log(f"[mm] match {match_id}: saved snapshot ready for {map_name}")
                break
            if self.local_world:
                # The client option marks this as a locally simulated world;
                # it should create its own initial state without an observer DE.
                match = candidate
                self.log(f"[mm] match {match_id}: local-world option set; skipping observer snapshot")
                break
            try:
                await self.launch_observer(candidate)
            except Exception:
                self.discard_candidate(candidate)
                raise
            try:
                await self.wait_for_observer_world(candidate)
                await self.wait_for_initial_snapshot(candidate)
                match = candidate
                self.log(f"[mm] match {match_id}: {map_name} passed world and snapshot checks")
                break
            except ObserverCompatibilityError as exc:
                last_error = exc
                self.log(f"[mm] observer is incompatible with {self.observer_exe}; stopping map checks: {exc}")
                self.discard_candidate(candidate)
                raise
            except Exception as exc:
                last_error = exc
                self.bad_maps.add(map_name)
                self.log(f"[mm] match {match_id}: skipping {map_name}; observer did not load it: {exc!r}")
                self.discard_candidate(candidate)
        if match is None:
            raise RuntimeError(f"no map produced an observer snapshot after checking {max_attempts} maps; last error: {last_error!r}")
        self.next_match_id += 1
        for account, slot in (match.slots.items() if notify else []):
            self.send_lobby(account, 0x85, match_found(match.id))
            self.send_lobby(
                account,
                0x82,
                connect_to_match(self.public_host, self.match_port, match.id, match.team(slot), match.keys[account]),
            )
        if not self.local_world:
            asyncio.get_running_loop().call_later(self.started_timeout_s, self.check_started, match)
        return match

    async def wait_for_observer_world(self, match):
        await self.wait_for_observer_signal(match, match.world_ready, "world")

    async def wait_for_initial_snapshot(self, match):
        loop = asyncio.get_running_loop()
        snapshot_ready = loop.create_future()

        def received(state):
            if snapshot_ready.done():
                return
            if len(state) < 13:
                snapshot_ready.set_exception(
                    RuntimeError(f"observer snapshot is too short ({len(state)} bytes)")
                )
            else:
                snapshot_ready.set_result(state)

        self.log(f"[mm] match {match.id}: requesting initial snapshot for {match.map_name}")
        self.request_snapshot(match, 0, received)
        state = await self.wait_for_observer_signal(match, snapshot_ready, "initial snapshot")
        self.log(f"[mm] match {match.id}: initial snapshot received for {match.map_name} ({len(state)} bytes)")

    async def wait_for_observer_signal(self, match, future, label):
        deadline = asyncio.get_running_loop().time() + self.started_timeout_s
        while not future.done():
            observer = match.observer
            if observer is None or observer.process is None:
                raise RuntimeError("observer process was not created")
            observer_log = getattr(observer, "observer_log_path", "")
            try:
                with open(observer_log, encoding="utf-8", errors="replace") as stream:
                    output = stream.read()
            except OSError:
                output = ""
            mismatches = [
                line.strip() for line in output.splitlines()
                if "SIGNATURE MISMATCH" in line or "BYTES MISMATCH" in line or "SLOT MISMATCH" in line
            ]
            if mismatches:
                archive_path = getattr(self, "archive_observer_logs_path", None)
                details = f"observer diagnostics are in {archive_path}" if archive_path else f"see {observer_log}"
                raise ObserverCompatibilityError(
                    "; ".join(mismatches[:4]) + f" ({details})"
                )
            code = observer.process.poll()
            if code is not None:
                launch_log = getattr(observer, "launcher_log_path", "")
                try:
                    with open(launch_log, encoding="utf-8", errors="replace") as stream:
                        tail = " | ".join(stream.read().splitlines()[-8:])
                except OSError:
                    tail = ""
                detail = f"; launcher log: {launch_log}"
                if tail:
                    detail += f"; output: {tail}"
                raise RuntimeError(f"observer launcher exited with code {code} before {label}{detail}")
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                raise TimeoutError(f"observer {label} was not ready within {self.started_timeout_s:.0f}s")
            try:
                await asyncio.wait_for(asyncio.shield(future), min(0.25, remaining))
            except asyncio.TimeoutError:
                pass
        return future.result()

    def discard_candidate(self, match):
        observer = match.observer
        if observer is not None:
            if observer.address:
                self.send_observer(observer, "quit")
            if observer.process is not None and observer.process.poll() is None:
                observer.process.kill()
                try:
                    observer.process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
            self.archive_observer_logs(match)
            self.observer_matches.pop(observer, None)
            self.observers_by_address.pop(observer.address, None)
            if observer in self.unbound_observers:
                self.unbound_observers.remove(observer)
        for key in [match.observer_key, *match.keys.values()]:
            self.tickets.pop(key, None)
        self.matches.pop(match.id, None)

    def archive_observer_logs(self, match):
        """Append temporary observer output to the collector's single log."""
        archive_path = getattr(self, "archive_observer_logs_path", None)
        observer = match.observer
        if not archive_path or observer is None:
            return
        for label, attr in (("observer", "observer_log_path"),
                            ("launcher", "launcher_log_path")):
            source = getattr(observer, attr, "")
            if not source:
                continue
            try:
                contents = open(source, "r", encoding="utf-8", errors="replace").read()
            except OSError:
                contents = ""
            try:
                with open(archive_path, "a", encoding="utf-8", errors="replace") as archive:
                    archive.write(f"\\n[{time.strftime('%Y-%m-%d %H:%M:%S')}] [OBSERVER {label}] "
                                  f"map={match.map_name} checksum={match.checksum:08x} "
                                  f"login={observer.login} source={os.path.basename(source)}\\n")
                    if contents:
                        archive.write(contents)
                        if not contents.endswith("\\n"):
                            archive.write("\\n")
            except OSError as exc:
                self.log(f"[mm] could not archive {label} log {source}: {exc}")
            try:
                os.remove(source)
            except OSError:
                pass

    async def launch_observer(self, match):
        if not os.path.isfile(os.path.join(self.game_bin_dir, self.observer_exe)):
            raise FileNotFoundError(
                f"observer game executable not found: {os.path.join(self.game_bin_dir, self.observer_exe)}"
            )
        if not os.path.isfile(self.launcher_path):
            raise FileNotFoundError(f"observer launcher not found: {self.launcher_path}")
        dll_dir = os.path.dirname(self.launcher_path)
        if not (os.path.isfile(os.path.join(dll_dir, "observer047.dll"))
                or os.path.isfile(os.path.join(dll_dir, "bin", "observer047.dll"))):
            raise FileNotFoundError(f"observer047.dll not found next to {self.launcher_path}")
        number = 1
        in_use_numbers = set()
        for active in self.observer_matches:
            suffix = active.login[len(OBSERVER_LOGIN_PREFIX):]
            prefix_number = suffix.split("-", 1)[0]
            if prefix_number.isdigit():
                in_use_numbers.add(int(prefix_number))
        while number in in_use_numbers:
            number += 1
        # Every map preflight needs a distinct product name. A previous attempt
        # may still have a BugTrap dialog open even after its launcher timed out.
        login = f"{OBSERVER_LOGIN_PREFIX}{number}-{os.getpid()}-{secrets.token_hex(4)}"
        password = secrets.token_hex(16)
        product_name = f"Survarium-047-{login}"
        write_observer_settings(product_name)
        log_path = os.path.join(self.log_dir, f"observer_m{match.id}_{login}.log")
        launcher_log_path = os.path.join(self.log_dir, f"observer_launch_m{match.id}_{login}.log")
        observer = Observer(login, password, None)
        observer.launcher_log_path = launcher_log_path
        observer.observer_log_path = log_path
        match.observer = observer
        self.observer_matches[observer] = match
        self.unbound_observers.append(observer)
        try:
            # This server deliberately uses WindowsSelectorEventLoopPolicy so a
            # WSAECONNRESET on a UDP socket cannot stop lobby reads. Selector
            # loops do not implement asyncio subprocesses on Windows, so spawn
            # the long-lived observer with Popen instead.
            with open(launcher_log_path, "ab", buffering=0) as launcher_log:
                process = subprocess.Popen(
                    [
                        sys.executable,
                        self.launcher_path,
                        self.game_bin_dir,
                        f"127.0.0.1:{self.control_port}",
                        log_path,
                        f"--observer-exe={self.observer_exe}",
                        f"-product_name={product_name}",
                        f"-account_name={login}",
                        f"-account_password={password}",
                        "-silent_login_client=1",
                        "-game_statistics_gathering=0",
                    ],
                    stdout=launcher_log,
                    stderr=subprocess.STDOUT,
                )
        except Exception:
            self.archive_observer_logs(match)
            self.observer_matches.pop(observer, None)
            if observer in self.unbound_observers:
                self.unbound_observers.remove(observer)
            match.observer = None
            raise
        observer.process = process
        self.log(f"[mm] match {match.id}: observer {login} launched, pid {process.pid}, log {log_path}")

    def check_started(self, match):
        if self.local_world:
            return
        if match.world_started_at is None and not match.over:
            self.log(f"[mm] match {match.id}: observer did not start within {self.started_timeout_s:.0f} s")
            self.finish(match)

    def observer_password(self, login, address):
        if address != "127.0.0.1":
            return None
        for observer in self.observer_matches:
            if observer.login == login:
                return observer.password
        return None

    def observer_signed_in(self, login):
        for observer, match in self.observer_matches.items():
            if observer.login == login:
                return connect_to_match("127.0.0.1", self.match_port, match.id, 0, match.observer_key)
        return None

    def observer_route(self, login):
        """Return the match and 0x82 payload for a freshly signed-in observer."""
        for observer, match in self.observer_matches.items():
            if observer.login == login and not match.over:
                return match, connect_to_match(
                    "127.0.0.1", self.match_port, match.id, 0, match.observer_key
                )
        return None

    def ticket(self, key):
        return self.tickets.get(key)

    def player_loaded(self, match, slot):
        payload = getattr(match, 'saved_payload', None)
        if payload is not None:
            if slot in match.loaded_players:
                return
            if not state_has_slot(payload[9:], slot):
                raise ValueError(f"saved snapshot lacks slot {slot}")
            match.loaded_players.add(slot)
            snapshot_world_ms = struct.unpack_from("<I", payload)[0]
            # The captured DE state already contains the joined player. Keep
            # the match clock on that world's timeline; replaying DF to the
            # player would duplicate a join event normally handled by the
            # observer before it captures the state.
            match.world_started_at = time.monotonic() - max(
                0, snapshot_world_ms - WORLD_START_MS
            ) / 1000.0
            self.log(
                f"[mm] match {match.id}: aligned server clock to saved world "
                f"at {snapshot_world_ms} ms (origin {WORLD_START_MS} ms)"
            )
            self.send_match(match, slot, 0xDE, payload)
            self.log(f"[mm] match {match.id}: sent saved DE for {match.map_name}, slot {slot}, {len(payload)} bytes")
            return
        if self.local_world:
            if slot not in match.loaded_players:
                match.loaded_players.add(slot)
                # The local-world option makes the client build the world, but
                # it still needs the local slot's join event after level load
                # to create its player state. There is no observer snapshot in
                # this mode, so start the local tick clock here and send only DF.
                match.world_started_at = time.monotonic()
                tick = match.join_tick()
                self.send_match(match, slot, 0xDF, player_joins(tick, slot))
                self.log(f"[mm] match {match.id}: local slot {slot} joined at tick {tick}; no observer DE")
            return
        if match.world_started_at is None:
            if slot not in match.waiting_players:
                match.waiting_players.append(slot)
            return
        if slot in match.loaded_players:
            return
        match.loaded_players.add(slot)
        tick = match.join_tick()
        match.player_join_ticks[slot] = tick
        self.send_match(match, None, 0xDF, player_joins(tick, slot))
        tries = [0]

        def deliver(state):
            if not state_has_slot(state, slot):
                tries[0] += 1
                if tries[0] > SNAPSHOT_RETRIES:
                    self.log(f"[mm] match {match.id}: slot {slot} never appeared in the observer world")
                    return
                asyncio.get_running_loop().call_later(
                    SNAPSHOT_RETRY_S, self.request_snapshot, match, 1 << slot, deliver
                )
                return
            world_ms = struct.unpack_from("<I", state)[0]
            if self.snapshot_sink is not None:
                try:
                    self.snapshot_sink(match, slot, world_ms, state)
                except Exception as exc:
                    self.log(f"[mm] snapshot sink failed for {match.map_name}: {exc!r}")
            self.send_match(match, slot, 0xDE, dynamic_info(world_ms, state))

        self.request_snapshot(match, 1 << slot, deliver)

    def request_snapshot(self, match, mask, callback):
        observer = match.observer
        observer.snapshot_waiting.append(callback)
        if len(observer.snapshot_waiting) > 1:
            return
        snapshot_id = observer.next_snapshot_id
        observer.next_snapshot_id += 1
        delay = max(0.0, SNAPSHOT_MIN_AGE_S - (time.monotonic() - observer.started_at))
        asyncio.get_running_loop().call_later(
            delay, self.send_observer, observer, f"snap {snapshot_id} {mask:x}"
        )

    def send_observer(self, observer, text):
        if observer.address and self.transport:
            self.transport.sendto(text.encode(), observer.address)

    def datagram_received(self, data, address):
        header, _, body = data.partition(b"\n")
        words = header.decode(errors="replace").split()
        if not words:
            return
        observer = self.observers_by_address.get(address)
        if words[0] == "hello":
            if observer is None and self.unbound_observers:
                observer = self.unbound_observers.pop(0)
                observer.address = address
                self.observers_by_address[address] = observer
            return
        match = self.observer_matches.get(observer)
        if match is None:
            return
        if words[0] == "started":
            self.observer_started(match, int(words[1]))
        elif words[0] == "snap":
            self.snapshot_part(observer, int(words[1]), int(words[2]), int(words[3]), body)
        elif words[0] == "phase":
            phase = int(words[1])
            self.log(f"[mm] match {match.id}: phase {phase} at t={words[2]}")
            if phase in OVER_PHASES:
                self.finish(match)
        elif words[0] == "note":
            self.log(f"[observer m{match.id}] {header.decode(errors='replace')}")

    def observer_started(self, match, world_ms):
        match.observer.started_at = time.monotonic()
        match.world_started_at = time.monotonic() - (world_ms - WORLD_START_MS) / 1000
        self.log(f"[mm] match {match.id}: observer world started at t={world_ms}")
        if match.world_ready is not None and not match.world_ready.done():
            match.world_ready.set_result(None)
        waiting, match.waiting_players = match.waiting_players, []
        asyncio.get_running_loop().call_later(
            FIRST_JOIN_DELAY_S, lambda: [self.player_loaded(match, slot) for slot in waiting]
        )

    def snapshot_part(self, observer, snapshot_id, part, parts, body):
        received = observer.snapshot_parts.setdefault(snapshot_id, {})
        received[part] = body
        if len(received) < parts:
            return
        state = b"".join(received[index] for index in range(parts))
        del observer.snapshot_parts[snapshot_id]
        match = self.observer_matches.get(observer)
        if match is not None:
            self.log(f"[mm] match {match.id}: observer snapshot assembled ({len(state)} bytes, {parts} part(s))")
        waiting, observer.snapshot_waiting = observer.snapshot_waiting, []
        for callback in waiting:
            callback(state)

    def finish(self, match):
        if match.over:
            return
        match.over = True
        tick = match.join_tick() if match.world_started_at is not None else 0
        for account, slot in match.slots.items():
            self.send_match(match, slot, 0xE0, player_leaves(tick, slot))
        if self.on_match_over:
            self.on_match_over(match)
        asyncio.get_running_loop().call_later(5.0, self.stop_observer, match)

    def stop_observer(self, match):
        observer = match.observer
        if observer is None:
            return
        self.send_observer(observer, "quit")
        if observer.process.poll() is None:
            observer.process.kill()
        self.observer_matches.pop(observer, None)
        self.observers_by_address.pop(observer.address, None)
        if observer in self.unbound_observers:
            self.unbound_observers.remove(observer)
        for key in [match.observer_key, *match.keys.values()]:
            self.tickets.pop(key, None)
        self.matches.pop(match.id, None)
