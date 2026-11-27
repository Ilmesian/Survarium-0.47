import json,struct
from pathlib import Path
ROOT=Path(__file__).resolve().parent
UPGRADES=json.loads((ROOT/'upgrades.json').read_text())
STATE=ROOT/'modules_state.json'
try:
    INSTALLED=json.loads(STATE.read_text())
    if not isinstance(INSTALLED,dict): raise ValueError('invalid state')
except FileNotFoundError: INSTALLED={}

def install(body,items):
    if len(body)<6 or body[0] not in (10,11): raise ValueError('invalid module request')
    inst=struct.unpack_from('<I',body,1)[0];n=body[5]
    expected=6+n+(4 if body[0]==11 else 0)
    if len(body)!=expected: raise ValueError('invalid module request length')
    name=body[6:6+n].decode('utf-8')
    extra=struct.unpack_from('<I',body,6+n)[0] if body[0]==11 else 0
    item=next((it for it in items if it[0]==inst),None)
    if item is None: raise ValueError('unknown weapon instance')
    matches=[u for u in UPGRADES if u['weapon_dict_id']==item[1] and u['attach_name']==name]
    if len(matches)!=1: raise ValueError('module is not uniquely compatible with weapon')
    u=matches[0];key=str(inst)
    new=dict(INSTALLED);slots=dict(new.get(key,{}))
    slots[str(u['upgrade_slot_id'])]={'weapon_id':item[1],'upgrade_id':u['upgrade_id']}
    new[key]=slots
    tmp=STATE.with_suffix('.tmp');tmp.write_text(json.dumps(new,indent=2));tmp.replace(STATE)
    INSTALLED.clear();INSTALLED.update(new)
    return inst,item[1],name,u['upgrade_id'],extra

def wire(inst,tid):
    # The model loader needs explicit default attachments as well as upgrades.
    # A user-selected attachment replaces the default in the same slot.
    compatible={u['upgrade_id']:u for u in UPGRADES if u['weapon_dict_id']==tid}
    slots={u['upgrade_slot_id']:u['upgrade_id'] for u in compatible.values() if u['is_default']}
    for v in INSTALLED.get(str(inst),{}).values():
        if v['weapon_id'] != tid:
            continue
        u=compatible.get(v['upgrade_id'])
        if u is not None:
            slots[u['upgrade_slot_id']]=u['upgrade_id']
    rows=[struct.pack('<IBB',slots[slot],1,1) for slot in sorted(slots)]
    if len(rows)>255: raise ValueError('too many modules')
    return bytes((len(rows),))+b''.join(rows)
