from dex import *
import sys
targets=set()
for i,s in enumerate(strings):
    if any(k in s for k in ['roosterkid','opentunnel.net','get-account','.tnl','cached_servers','free_servers','publicServer','inbuilt','ClientSecrets','encryptString','decryptString','getSecret','getPassword','optnlconfig']):
        targets.add(i); print('STR',i,repr(s))
print('--- methods referencing ---')
for name,(acc,cd) in classes().items():
    if not cd: continue
    sf,inf,dm,vm=class_members(cd)
    for m,acc2,code in dm+vm:
        if not code: continue
        try: lines=disasm(code)
        except Exception as e: print('ERR',name,m,e); continue
        hit=[l for l in lines if any(repr(strings[t]) in l for t in targets) or 'ClientSecrets' in l]
        if hit:
            print('\n',name,m,'code',code)
            for l in hit: print(' ',l)
