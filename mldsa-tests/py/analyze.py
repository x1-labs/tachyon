#!/usr/bin/env python3
"""analyze.py <results-dir>: decode every captured transaction
(<results-dir>/explorer/<run>/*.json) and write
<results-dir>/analysis/all.json (per tx: size, version, header, config,
decoded instructions, signature slots, CU, fee, logs),
<results-dir>/analysis/explorer-links.md and
<results-dir>/analysis/tx-types.json (one example per ML-DSA tx type, for the
"how to identify ML-DSA transactions on chain" guide).
Program ids can be overridden with X1_MLDSA_V0 / X1_MLDSA_V3 /
X1_MLDSA_VAULT_IDS (comma separated)."""
import json, base64, hashlib, glob, os, struct, sys, urllib.parse
ROOT = sys.argv[1] if len(sys.argv) > 1 else "."
RPC_URL = os.environ.get("X1_MLDSA_EXPLORER_RPC", "http://127.0.0.1:61899")
B58='123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
def b58d(s):
    n=0
    for c in s: n=n*58+B58.index(c)
    b=n.to_bytes((n.bit_length()+7)//8,'big') if n else b''
    return b'\0'*(len(s)-len(s.lstrip('1')))+b
def b58e(b):
    n=int.from_bytes(b,'big'); s=''
    while n: n,r=divmod(n,58); s=B58[r]+s
    return '1'*(len(b)-len(b.lstrip(b'\0')))+s
def short(k): return k if (k.endswith('1111') or k.startswith('MLDSA')) else k[:4]+'..'+k[-4:]
PRE='MLDSASigVerify11111111111111111111111111111'; AUTH='MLDSAAccountAuth111111111111111111111111111'; ED='Ed25519SigVerify111111111111111111111111111'
V0=os.environ.get('X1_MLDSA_V0','54YscWN3QhMd3TtGjU6wsFjfV37rPzf6v9GucRJ63ahU'); V3=os.environ.get('X1_MLDSA_V3','7cj8VrDhHvBLm5J6qaqzxa8nLUBQaiT47cQPhvgpuBi3')
VAULTS=os.environ.get('X1_MLDSA_VAULT_IDS','BRh9YB57t4HBQtUnyd8F1B24TLXVziexFdeoMnQ88cJm,5v7goV3sKCv39PZeRUKJsfvWdYrk48ckGvZEF4a3EHmW').split(',')
PK={44:1312,65:1952,87:2592}; SG={44:2420,65:3309,87:4627}; TAG={1:44,3:87}
def decode_pre(d):
    n=d[0]; recs=[]
    for i in range(n):
        o=2+22*i; r=d[o:o+22]
        if len(r)<22: break
        f=struct.unpack('<BBHHHHHHHHHH',r)
        recs.append(dict(rec_off=o,parameter_set=f[0],reserved=f[1],sig_off=f[2],sig_ix=f[3],pk_off=f[4],pk_ix=f[5],msg_off=f[6],msg_len=f[7],msg_ix=f[8],ctx_off=f[9],ctx_len=f[10],ctx_ix=f[11],pk_len=PK.get(f[0]),sig_len=SG.get(f[0])))
    return dict(kind='mldsa-precompile',num_signatures=n,padding=d[1],records=recs,data_len=len(d))
def decode_ed(d):
    n=d[0]; recs=[]
    for i in range(n):
        o=2+14*i; f=struct.unpack('<HHHHHHH',d[o:o+14]); recs.append(dict(rec_off=o,sig_off=f[0],sig_ix=f[1],pk_off=f[2],pk_ix=f[3],msg_off=f[4],msg_len=f[5],msg_ix=f[6]))
    return dict(kind='ed25519-precompile',num_signatures=n,records=recs,data_len=len(d))
def decode_auth(d, keys):
    out=dict(kind='mldsa-account-auth',num_entries=d[0],version=d[1],data_len=len(d),entries=[])
    o=2
    for _ in range(d[0]):
        si,sc=d[o],d[o+1]; lvl=TAG.get(sc); pkl=PK.get(lvl,0); sgl=SG.get(lvl,0)
        pk=d[o+2:o+2+pkl]; sig=d[o+2+pkl:o+2+pkl+sgl]
        der=None
        for bump in range(255,-1,-1):
            h=hashlib.sha256(b'x1-mldsa-account-v2'+bytes([lvl or 0])+pk+bytes([bump])).digest()
            if si<len(keys) and b58e(h)==keys[si]: der=bump; break
            if bump<250: break
        out['entries'].append(dict(entry_off=o,signer_index=si,scheme=sc,level=lvl,pk_off=o+2,pk_len=len(pk),sig_off=o+2+pkl,sig_len=len(sig),pk_sha256_8=hashlib.sha256(pk).hexdigest()[:16],address=keys[si] if si<len(keys) else None,derived_bump=der,_sig=sig))
        o+=2+pkl+sgl
    return out
def decode_verify_example(d):
    t=d[0]
    if t==0: return dict(kind='verify-example Register',tag=0,parameter_set=d[1],pk_len=len(d)-2,data_len=len(d))
    if t==1: return dict(kind='verify-example Verify (sol_mldsa_verify)',tag=1,data_len=len(d),sig_plus_msg=len(d)-1)
    if t==2: return dict(kind='verify-example Consume',tag=2,payload=len(d)-1,data_len=len(d))
    return dict(kind='verify-example ?',tag=t,data_len=len(d))
VAULT_TAGS={0:'Create',1:'Transfer',2:'TransferToken',3:'RotateKey',4:'SetPolicy',5:'Prepare',6:'Cancel',7:'RevertRotate'}
def decode_vault(d):
    t=d[0] if d else None; out=dict(kind='mldsa-vault '+VAULT_TAGS.get(t,'?'),tag=t,data_len=len(d))
    if t==0: out.update(parameter_set=d[1],pk_len=len(d)-2)
    elif t==5: out.update(row_mask=d[1] if len(d)>1 else None)
    elif t in (1,2,3,4,6):
        out.update(mode=d[1],mode_name={0:'inline signature',1:'precompile introspection'}.get(d[1]),valid_until_slot=struct.unpack('<Q',d[2:10])[0])
        tail=len(d)-10
        # action fields: Transfer/TransferToken amount u64, RotateKey new_parameter_set u8 + pubkey,
        # SetPolicy policy u8 + hybrid [32], Cancel none; the rest is the inline signature (mode 0).
        if t==3 and len(d)>10: fields=1+PK.get(d[10],0); out['new_parameter_set']=d[10]
        else: fields={1:8,2:8,4:33,6:0}.get(t,0)
        if d[1]==0:
            sl=tail-fields; out['sig_len']=sl
            out['level']={n:lvl for lvl,n in SG.items()}.get(sl)
        out['fields_plus_sig']=tail
    return out
def slot_info(sigb, auth_sigs):
    i=dict(hex_tail=sigb[56:].hex(), magic=sigb[57:64]==b'x1mldsa', tag=sigb[56] if sigb[57:64]==b'x1mldsa' else None)
    if i['magic']:
        for s in auth_sigs:
            c=hashlib.sha256(s).digest()+hashlib.sha256(b'\x01'+s).digest()[:24]
            i['commitment_ok']= (c==sigb[:56])
    return i
def analyze(prefix):
    j=json.load(open(prefix+'.json.json')).get('result')
    b=json.load(open(prefix+'.base64.json')).get('result')
    if not j: return None
    raw=base64.b64decode(b['transaction'][0])
    m=j['transaction']['message']; keys=m['accountKeys']; meta=j['meta']
    ixs=[]; auth_sigs=[]
    for ix in m['instructions']:
        pid=keys[ix['programIdIndex']]; d=b58d(ix['data'])
        if pid==PRE: dec=decode_pre(d)
        elif pid==ED: dec=decode_ed(d)
        elif pid==AUTH:
            dec=decode_auth(d,keys); auth_sigs=[e.pop('_sig') for e in dec['entries']]
        elif pid in (V0,V3): dec=decode_verify_example(d)
        elif pid in VAULTS: dec=decode_vault(d)
        elif pid=='11111111111111111111111111111111': dec=dict(kind='system',data_len=len(d),sys_ix=struct.unpack('<I',d[:4])[0] if len(d)>=4 else None)
        else: dec=dict(kind='other',data_len=len(d))
        dec['program']=pid; dec['accounts']=[keys[a] for a in ix['accounts']]; ixs.append(dec)
    sigs=[dict(sig=s, **slot_info(b58d(s).rjust(64,b'\0'), auth_sigs)) for s in j['transaction']['signatures']]
    return dict(signature=j['transaction']['signatures'][0],slot=j['slot'],version=j.get('version'),size=len(raw),
        header=m['header'],account_keys=keys,config=m.get('transactionConfig'),instructions=ixs,sig_slots=sigs,
        logs=meta.get('logMessages'),cu=meta.get('computeUnitsConsumed'),cost_units=meta.get('costUnits'),fee=meta.get('fee'),err=meta.get('err'),
        pre=meta.get('preBalances'),post=meta.get('postBalances'))
res={}
for idx in glob.glob(f'{ROOT}/explorer/*/index.jsonl'):
    run=idx.split('/')[-2]
    for l in open(idx):
        e=json.loads(l); p=f"{ROOT}/explorer/{run}/{e['name']}"
        try: a=analyze(p)
        except Exception as ex: a=None; print('skip',p,ex)
        if a: a['scenario']=e['scenario']; a['id']=e['id']; a['run']=run; a['source']=e.get('source'); res[f"{run}/{e['name']}"]=a
os.makedirs(f'{ROOT}/analysis',exist_ok=True)
json.dump(res,open(f'{ROOT}/analysis/all.json','w'),indent=1)
q=urllib.parse.quote(RPC_URL,safe='')
with open(f'{ROOT}/analysis/explorer-links.md','w') as fh:
    fh.write(f"# Explorer links (localnet, RPC {RPC_URL}; restart the matching ledger first)\n\n")
    fh.write("| run | case | sig | slot | ver | size | CU | fee | status | link |\n|---|---|---|---|---|---|---|---|---|---|\n")
    for k,a in sorted(res.items(), key=lambda kv:(kv[1]['run'],kv[1]['slot'])):
        st='ok' if a['err'] is None else 'err: '+json.dumps(a['err']).replace('|','/')
        fh.write(f"| {a['run']} | {a['id']} {a.get('scenario') or ''} | {a['signature']} | {a['slot']} | {a['version']} | {a['size']} | {a['cu']} | {a['fee']} | {st} | https://explorer.solana.com/tx/{a['signature']}?cluster=custom&customUrl={q} |\n")
def ttype(a):
    kinds=[i['kind'] for i in a['instructions']]
    for k in kinds:
        if k.startswith('mldsa-vault'): return k
    if 'mldsa-account-auth' in kinds:
        lv=sorted({e['level'] for i in a['instructions'] if i['kind']=='mldsa-account-auth' for e in i['entries']})
        return 'native ML-DSA account tx (auth ix, levels %s)%s' % (','.join(map(str,lv)), ' + ed25519 signer' if a['header']['numRequiredSignatures']>len([s for s in a['sig_slots'] if s.get('magic')]) else '')
    if any(k.startswith('verify-example') for k in kinds):
        k=[k for k in kinds if k.startswith('verify-example')][0]
        return k + (' + ML-DSA precompile' if 'mldsa-precompile' in kinds else '') + (' + Ed25519 precompile' if 'ed25519-precompile' in kinds else '')
    if 'mldsa-precompile' in kinds:
        lv=sorted({r['parameter_set'] for i in a['instructions'] if i['kind']=='mldsa-precompile' for r in i['records']})
        return 'ML-DSA precompile (levels %s)' % ','.join(map(str,lv)) + (' + Ed25519 precompile' if 'ed25519-precompile' in kinds else '')
    return 'other: '+','.join(kinds)
types={}
for k,a in sorted(res.items()):
    t=ttype(a); ok=a['err'] is None
    e=types.setdefault(t,dict(count=0,ok=0,example=None,failed_example=None))
    e['count']+=1; e['ok']+=ok
    slot='example' if ok else 'failed_example'
    if e[slot] is None: e[slot]=dict(key=k,signature=a['signature'],run=a['run'],id=a['id'],size=a['size'],cu=a['cu'],fee=a['fee'],err=a['err'],version=a['version'],header=a['header'],config=a['config'],instructions=a['instructions'],sig_slots=a['sig_slots'],logs=a['logs'])
json.dump(types,open(f'{ROOT}/analysis/tx-types.json','w'),indent=1)
print(len(res),'transactions,',len(types),'types')
