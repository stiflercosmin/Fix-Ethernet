"""Read-only network checks. No external traffic or privileged commands."""
import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from datetime import datetime

TITLES = {"dns":"DNS servers", "dot":"DNS over TLS", "gateway":"Default gateways",
          "mac":"Gateway hardware addresses", "proxy":"Desktop proxy",
          "roots":"Trusted certificate authorities", "apps":"Established TCP connections"}
ERRORS = (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired)
def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()

def collect(run, nic, desktop):
    data = {}
    def get(*args):
        return run(['/usr/bin/'+args[0],*args[1:]],5)
    def attempt(key, func):
        try: data[key]=func()
        except ERRORS: data[key]=None

    def dns():
        try:
            text=get('resolvectl','dns',nic)
            if ':' not in text: raise ValueError()
            return text.split(':',1)[1].split()
        except ERRORS:
            text=get('nmcli','-e','no','-g','IP4.DNS,IP6.DNS','device','show',nic)
            return text.split()
    def dot():
        text=get('resolvectl','dnsovertls',nic)
        mode=text.rsplit(':',1)[-1].strip().lower()
        return mode if mode in ('yes','no','opportunistic') else None
    def routes():
        routes=[]
        for version in ('-4','-6'):
            rows=json.loads(get('ip','-j',version,'route','show','default','dev',nic))
            routes.extend(r.get('gateway','on-link') for r in rows if r.get('dst','default')=='default')
        return sorted(set(routes))
    def mac():
        result={}
        for addr in data.get('gateway') or []:
            if addr=='on-link': continue
            entries=json.loads(get('ip','-j','neigh','show','to',addr,'dev',nic))
            for e in entries:
                if e.get('lladdr') and not set(e.get('state',[])) & {'FAILED','INCOMPLETE'}:
                    result[addr]=e['lladdr']
        return result or None
    def proxy():
        if 'KDE' in desktop.upper():
            def kde(k,default=''):
                return get('kreadconfig6','--file','kioslaverc','--group','Proxy Settings','--key',k,'--default',default)
            key=kde('ProxyType','0')
            mode={'0':'Off','1':'Manual','2':'Automatic script','3':'Auto discovery','4':'Environment'}.get(key)
            if not mode: return None
            settings=[kde(k) for k in (['httpProxy','httpsProxy','socksProxy'] if key=='1' else ['Proxy Config Script'] if key=='2' else [])]
            name='KDE'
        elif 'GNOME' in desktop.upper():
            def gnome(s,k):
                return get('gsettings','get','org.gnome.system.proxy'+s,k).strip("'")
            mode=gnome('','mode')
            settings=[gnome('.'+s,k) for s in ('http','https','socks') for k in ('host','port')] if mode=='manual' else [gnome('','autoconfig-url')] if mode=='auto' else []
            name='GNOME'
        else: return None
        # Never put raw proxy URLs, usernames, or passwords into the report.
        return {'desktop':name,'mode':mode,'targets':digest(json.dumps(settings))}
    def roots():
        text=get('trust','list','--filter=ca-anchors')
        found={}
        for item in re.split(r'(?m)(?=^pkcs11:)',text):
            if not item.startswith('pkcs11:'): continue
            m=re.search(r'(?m)^\s*label:\s*(.+)$',item)
            title=m[1].strip() if m else 'Unnamed authority'
            found[digest(item.splitlines()[0]+' '+title)]=title
        return found or None
    def sockets():
        peers=[]
        for line in get('ss','-Hntp','state','established').splitlines():
            cols=line.split()
            if cols and cols[0]=='ESTAB': cols=cols[1:]
            if len(cols)<4: continue
            m=re.search(r'\("([^"]+)"',line)
            peers.append([m[1] if m else 'Unattributed',cols[3]])
        data['peers']=sorted(peers)
        return sorted({a for a,_ in peers if a!='Unattributed'})
    for k,f in [('dns',dns),('dot',dot),('gateway',routes),('mac',mac),('proxy',proxy),('roots',roots),('apps',sockets)]:
        if nic=='no-adapter' and k in ('dns','dot','gateway','mac'): data[k]=None
        else: attempt(k,f)
    return data

def describe(k,v):
    if v is None: return 'Unavailable'
    if k=='dot': return {'yes':'Required','no':'Off','opportunistic':'Opportunistic, fallback allowed'}[v]
    if k=='proxy': return v['desktop']+' · '+v['mode']
    if k=='roots': return f'{len(v)} system trust entries'
    if k=='mac': return '\n'.join(f'{a}  →  {m}' for a,m in sorted(v.items()))
    return ', '.join(v) or 'None reported'

def changes(data,base):
    out={}
    for k in TITLES:
        a,b=base.get(k),data.get(k)
        if a is None or b is None or a==b: continue
        if k=='apps':
            new=sorted(set(b)-set(a))
            if new: out[k]='New since baseline: '+', '.join(new)
        elif k=='roots':
            parts=[]
            for tag,x,y in [('Added',b,a),('Removed',a,b)]:
                names=sorted(x[i] for i in x.keys()-y.keys())
                if names: parts.append(f'{tag} ({len(names)}): '+', '.join(names[:6])+(' …' if len(names)>6 else ''))
            out[k]='\n'.join(parts)
        elif k=='proxy' and describe(k,a)==describe(k,b):
            out[k]='Proxy target settings changed'
        else: out[k]='Previously: '+describe(k,a)
    return out

def save(path,data):
    if not any(data.get(k) is not None for k in TITLES): raise ValueError('No readings')
    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    obj={'saved':datetime.now().astimezone().isoformat(timespec='minutes'),
         'values':{k:data.get(k) for k in TITLES}}
    fd,name=tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd,'w') as f: json.dump(obj,f)
        os.replace(name,path)
    finally:
        Path(name).unlink(missing_ok=True)
    return obj

def load(path):
    if not path.exists(): return {}
    obj=json.loads(path.read_text())
    if not isinstance(obj,dict) or not isinstance(obj.get('values'),dict) or not isinstance(obj.get('saved'),str):
        raise ValueError()
    for k,v in obj['values'].items():
        if k not in TITLES or v is None: continue
        expected=dict if k in ('mac','roots','proxy') else str if k=='dot' else list
        if not isinstance(v,expected) or not all(isinstance(x,str) for x in (v.values() if isinstance(v,dict) else v)):
            raise ValueError()
        if k=='proxy' and not {'desktop','mode','targets'}<=v.keys(): raise ValueError()
        if k=='dot' and v not in ('yes','no','opportunistic'): raise ValueError()
    return obj
