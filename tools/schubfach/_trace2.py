import sys, struct, math
sys.path.insert(0, r"tools\schubfach")
import proto
bits=2
v=struct.unpack("<d", struct.pack("<Q", bits))[0]
print("v", v, "repr", repr(v))
# manual decomposition
biased=(bits>>52)&0x7FF; mant=bits&((1<<52)-1)
print("biased",biased,"mant",mant)
c,q = (mant,-1074) if biased==0 else (mant|(1<<52), biased-1023-52)
print("c q",c,q,"value",c*2.0**q)
delta_k=0
irregular=(c==(1<<52)) and (q>-1074)
k = proto.floor_log10_3_4_pow2(q) if irregular else proto.floor_log10_pow2(q)
e_tab=-k
g1,g0=proto.TABLE[e_tab+292]
h=q+proto.floor_log2_pow10(e_tab)+3
print("irregular",irregular,"k",k,"e_tab",e_tab,"L",proto.floor_log2_pow10(e_tab),"h",h)
cb=4*c; cbl=4*c-(1 if irregular else 2); cbr=4*c+2
for nm,cc in [("vbl",cbl),("vb",cb),("vbr",cbr)]:
    r=proto.round_odd(g1,g0,cc<<h)
    print(nm,r, "scaled", r*10.0**k)
s=(proto.round_odd(g1,g0,cb<<h))>>2
print("s",s,"10*s",10*s)
print("result", proto.schubfach(v))
