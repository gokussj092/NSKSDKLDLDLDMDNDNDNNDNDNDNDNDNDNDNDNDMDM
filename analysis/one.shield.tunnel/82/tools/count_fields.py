import base64,json,re,sys
sys.path.insert(0,'pylibs')
from collections import Counter
def is_env(v,k=''):
    if not isinstance(v,str): return False
    n=v.replace('\r','').replace('\n','')
    if len(n)<44 or len(n)%4: return False
    if k=='SlowDNSKey' and re.fullmatch(r'[0-9a-fA-F]{64}',n): return False
    if not re.fullmatch(r'[A-Za-z0-9+/]*={0,2}',n): return False
    try: blob=base64.b64decode(n,validate=True)
    except Exception: return False
    return len(blob)>=44
for path in sys.argv[1:]:
    d=json.load(open(path)); locs={}
    def collect(node,where):
        if isinstance(node,dict):
            for k,v in node.items():
                p=f"{where}.{k}" if where else k
                if is_env(v,k): locs.setdefault(v,[]).append(p)
                else: collect(v,p)
        elif isinstance(node,list):
            for i,v in enumerate(node): collect(v,f"{where}[{i}]")
    collect(d,'')
    fields=Counter(p.rsplit('.',1)[-1] for ps in locs.values() for p in ps)
    lens=Counter(len(v) for v in locs)
    print(path,'Version',d.get('Version'),'Servers',len(d.get('Servers',[])),'Networks',len(d.get('Networks',[])),
          'unique',len(locs),'locations',sum(len(v) for v in locs.values()))
    print(' fields',dict(fields.most_common()))
    print(' short lens',sorted((l,c) for l,c in lens.items() if l<80))
    json.dump(sorted(locs),open(path+'.envs.json','w'))
