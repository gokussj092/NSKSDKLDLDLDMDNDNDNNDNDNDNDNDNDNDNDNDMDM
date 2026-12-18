from dex import *
import sys
for target in sys.argv[1:]:
    for name,(acc,cd) in classes().items():
        if name==target:
            sf,inf,dm,vm=class_members(cd)
            print('FIELDS',sf,inf)
            for m,a,code in dm+vm:
                print('\n===',m,'acc',hex(a),'code',code)
                if code:
                    for l in disasm(code): print(l)
