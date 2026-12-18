from dex import *
targets=[i for i,s in enumerate(strings) if s in ('tnl-','gen_ssh_user','gen_ssh_pass','gen_ssh_exp','user_exists_flag','requests','expiry','device_id','action','client') or 'SSH credentials' in s]
for t in targets: print(t,repr(strings[t]))
for name,(acc,cd) in classes().items():
    if not cd: continue
    sf,inf,dm,vm=class_members(cd)
    for m,a,code in dm+vm:
        if not code: continue
        try: lines=disasm(code)
        except: continue
        hit=[l for l in lines if any(repr(strings[t]) in l for t in targets)]
        if hit:
            print('\n',name,m)
            for l in hit: print(' ',l)
