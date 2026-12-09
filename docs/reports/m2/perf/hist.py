import re,sys
def load(p):
    d={}
    for l in open(p):
        m=re.match(r'(\S+?)(\{[^}]*\})? ([\d.e+-]+)$',l.strip())
        if m: d[(m.group(1),m.group(2) or '')]=float(m.group(3))
    return d
b=load(sys.argv[1]); a=load(sys.argv[2])
for name in sys.argv[3:]:
    agg={}
    for (n,l),v in a.items():
        if n==name+'_bucket':
            le=re.search(r'le="([^"]+)"',l).group(1); le=float('inf') if le=='+Inf' else float(le)
            agg[le]=agg.get(le,0)+v-b.get((n,l),0)
    rr=sorted(agg.items()); tot=rr[-1][1]
    def qq(p):
        for le,c in rr:
            if c>=tot*p: return le
    s=a.get((name+'_sum',''),0)-b.get((name+'_sum',''),0)
    print(f"{name}: n={int(tot)} mean={1000*s/max(tot,1):.1f}ms p50<={qq(.5)} p99<={qq(.99)} p99.9<={qq(.999)}")
