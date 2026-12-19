import sys
sys.path.insert(0,sys.argv[1].rsplit('/',1)[0])
import arpro
doc,stats=arpro.decode_catalog(open(sys.argv[2],'rb').read())
leaves=lambda o: sum(leaves(v) for v in o.values()) if isinstance(o,dict) else sum(leaves(v) for v in o) if isinstance(o,list) else 1
print('servers',len(doc.get('Servers') or []),'tweaks',len(doc.get('Tweaks') or []),
      'leafFields',leaves(doc),'stats',stats)
