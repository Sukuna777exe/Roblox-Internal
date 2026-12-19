import sys, struct, math
sys.path.insert(0, r"tools\schubfach")
from proto import *
v=1.0
bits=struct.unpack("<Q",struct.pack("<d",v))[0]
biased=(bits>>52)&0x7FF; mant=bits&((1<<52)-1)
c,q=mant|(1<<52), biased-1023-52
irregular = (c==(1<<52)) and q>-1074
k = floor_log10_3_4_pow2(q) if irregular else floor_log10_pow2(q)
e_tab=-k
g1,g0=TABLE[e_tab+292]
L=floor_log2_pow10(e_tab)
for hh in (2,3,4,5):
    h=q+L+hh
    print("h_add",hh,"k",k,"L",L,"h",h,"g",(g1<<63)|g0, "log2g", math.log2((g1<<63)|g0))
    for name,cc in [("cb",4*c),("cbl",4*c-2),("cbr",4*c+2)]:
        print(" ",name, round_odd(g1,g0,cc<<h), "expected", cc*(1<<h)*((g1<<63)|g0)/(1<<128))
