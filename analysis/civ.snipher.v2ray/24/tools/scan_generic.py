import sys,json,re,base64
from concurrent.futures import ProcessPoolExecutor
sys.path.insert(0,'/home/hatch/workspace/repo-integration/scratch-cat140/remote/decoders/Python/apps/Aura_Net_VPN')
import codec
def try_open(v):
 for exp in (False,True):
  try: return codec.open_envelope(v,exported=exp)
  except Exception: pass
 return None
def collect(obj,path='',out=None):
 if out is None: out=[]
 if isinstance(obj,dict):
  for k,v in obj.items(): collect(v,f'{path}.{k}',out)
 elif isinstance(obj,list):
  for i,v in enumerate(obj): collect(v,f'{path}[{i}]',out)
 elif isinstance(obj,str):
  p=obj.replace('\r','').replace('\n','')
  if len(p)>=60 and len(p)%4==0 and re.fullmatch(r'[A-Za-z0-9+/]*={0,2}',p):
   try:
    raw=base64.b64decode(p,validate=True)
    if len(raw)>=44: out.append((path,p))
   except Exception: pass
 return out
for f in sys.argv[1:]:
 data=open(f,'rb').read(); text=codec.input_text(data)
 try: clear=codec.open_envelope(text,exported=True); outer='EXPORT'
 except Exception: clear=codec.open_envelope(text); outer='FIELD'
 doc=codec.parse_document(clear)
 locs=collect(doc); uniq=sorted({v for _,v in locs})
 with ProcessPoolExecutor(max_workers=8) as ex: res=dict(zip(uniq,ex.map(try_open,uniq)))
 sealed=[(p,len(v)) for p,v in locs if res[v] is None]
 print(f,outer,'Version',doc.get('Version'),'Servers',len(doc.get('Servers',[])),'Networks',len(doc.get('Networks',[])))
 print(' locations',len(locs),'unique',len(uniq),'open_loc',len(locs)-len(sealed),'sealed_loc',len(sealed),'sealed_unique',len({v for p,v in locs if res[v] is None}))
 print(' sealed',sealed[:60])
 json.dump({'version':doc.get('Version'),'servers':len(doc.get('Servers',[])),'networks':len(doc.get('Networks',[])),'locations':len(locs),'unique':len(uniq),'sealed':sealed},open('scan_'+f.split('/')[-1]+'.json','w'),indent=1)
