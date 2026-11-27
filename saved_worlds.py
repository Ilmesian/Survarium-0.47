"""Validate saved raw 0xDE payloads before admitting maps to matchmaking."""
import hashlib
import json
import struct
from pathlib import Path


class SavedWorlds(dict):
    def __init__(self):
        super().__init__()
        self.join_ticks = {}


def load_saved_worlds(directory, log=print, expected_profile_signature=None):
    root = Path(directory)
    manifest = json.loads((root / 'manifest.json').read_text(encoding='utf-8'))
    worlds = SavedWorlds()
    legacy_profile_warning_logged = False
    for name, row in manifest.items():
        if row.get('status') != 'captured':
            continue
        try:
            checksum = int(row['checksum'], 16)
            filename = f'{name}_{checksum:08x}.de'
            if row['file'] != filename or Path(filename).name != filename:
                raise ValueError('invalid filename')
            payload = (root / filename).read_bytes()
            metadata = json.loads((root / filename).with_suffix('.json').read_text(encoding='utf-8'))
            if metadata['map'] != name or int(metadata['checksum'], 16) != checksum:
                raise ValueError('map/checksum mismatch')
            if expected_profile_signature is not None:
                if 'profile_items_sha256' not in metadata:
                    raise ValueError('legacy snapshot has no equipment fingerprint; recapture with collect_map_snapshots.bat')
                if metadata.get('match_profile_mode') != 'all' or metadata.get('equip_enabled') is not True:
                    raise ValueError('snapshot was captured without the full equipped profile')
                if metadata.get('profile_items_sha256') != expected_profile_signature:
                    raise ValueError('snapshot equipment differs from current lobby equipment')
            if len(payload) < 22 or payload[8] != 0:
                raise ValueError('invalid raw DE header')
            if len(payload) != metadata['de_payload_bytes'] or len(payload)-9 != metadata['state_bytes']:
                raise ValueError('size mismatch')
            if hashlib.sha256(payload).hexdigest() != metadata['sha256']:
                raise ValueError('SHA256 mismatch')
            if struct.unpack_from('<I', payload)[0] != metadata['world_ms'] or struct.unpack_from('<I', payload, 9)[0] != metadata['world_ms']:
                raise ValueError('world clock mismatch')
            if metadata['slot'] != 0 or not struct.unpack_from('<I', payload, 18)[0] & 1:
                raise ValueError('missing player slot 0')
            worlds[name, checksum] = payload
            # Captures made before join-tick metadata use a two-tick lead into
            # the saved world time; newer captures store the actual DF tick.
            worlds.join_ticks[name, checksum] = int(
                metadata.get('player_join_tick', metadata['world_ms'] // 50 - 2)
            ) & 0xff
        except (OSError, ValueError, KeyError, TypeError, struct.error) as exc:
            log(f'[SNAPSHOT] excluded {name}: {exc}')
    if not worlds:
        raise RuntimeError(f'No valid snapshots in {root}')
    return worlds
