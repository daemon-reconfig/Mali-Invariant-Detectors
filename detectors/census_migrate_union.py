import re, os, sys

ARMS = r'(mem_pool|mapped|pt_mapped|free_isolated|free_pt_isolated)'
RE_DATA   = re.compile(r'->data\.' + ARMS + r'\b')
# FIX 1: trylock counts as acquiring the lock
RE_LOCK   = re.compile(r'spin_(?:try)?lock(?:_irqsave)?\s*\(\s*&\s*[A-Za-z_][\w\.\->\[\]]*->migrate_lock')
RE_UNLOCK = re.compile(r'spin_unlock(?:_irqrestore)?\s*\(\s*&\s*[A-Za-z_][\w\.\->\[\]]*->migrate_lock')
RE_STATUS = re.compile(r'PAGE_STATUS_GET\s*\(\s*[A-Za-z_][\w\.\->\[\]]*->status')
RE_ISOL   = re.compile(r'IS_PAGE_ISOLATED\s*\(\s*[A-Za-z_][\w\.\->\[\]]*->status')

def scan(root):
    out=[]
    for dp,_,fs in os.walk(root):
        for f in sorted(fs):
            if not f.endswith('.c'): continue
            p=os.path.join(dp,f)
            L=open(p,encoding='utf-8',errors='replace').read().split('\n')
            fn='?'; bd=0; lockdepth=None
            for i,line in enumerate(L,1):
                s=line.strip()
                if line and not line[0].isspace() and '(' in line and not s.startswith(('#','/','*','}')):
                    m=re.match(r'^(?:static\s+|inline\s+|const\s+|__always_inline\s+)*[\w \t\*]*?\**([A-Za-z_]\w*)\s*\(', line)
                    if m: fn=m.group(1)
                if line.startswith('}'):
                    bd=0; lockdepth=None    # function boundary
                if RE_LOCK.search(line) and lockdepth is None:
                    lockdepth=bd
                held = lockdepth is not None
                for m in RE_DATA.finditer(line):
                    out.append((p,i,fn,'data.'+m.group(1),held,s[:118]))
                if RE_STATUS.search(line): out.append((p,i,fn,'STATUS_GET',held,s[:118]))
                if RE_ISOL.search(line):   out.append((p,i,fn,'IS_ISOLATED',held,s[:118]))
                # FIX 2: an unlock deeper than the lock is an early-return path; it
                # does NOT end the outer critical section.
                if RE_UNLOCK.search(line) and lockdepth is not None and bd <= lockdepth:
                    lockdepth=None
                bd += line.count('{') - line.count('}')
                if bd < 0: bd = 0
    return out

root=sys.argv[1]
rows=scan(root)
un=[r for r in rows if not r[4]]
print(f"ROOT {root}")
print(f"total={len(rows)}  guarded={len(rows)-len(un)}  UNGUARDED={len(un)}")
print("\n================ UNGUARDED ================")
cur=None
for p,i,fn,kind,held,txt in un:
    b=os.path.relpath(p,root)
    if (b,fn)!=cur:
        cur=(b,fn); print(f"\n-- {b} :: {fn}()")
    print(f"   {i:5d}  {kind:<22} {txt}")
