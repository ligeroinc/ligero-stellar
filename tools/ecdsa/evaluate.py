#!/usr/bin/env python3
"""Standalone, streaming quadratic-gate evaluation; not a Ligero prover.

Inputs are variable, including the digest. No lookup argument or extension field.
The evaluator checks the generated witness and counts an explicit Q/L lowering.
It does not retain wire IDs or serialize a circuit: counts are adaptation costs,
not measurements of OpenVM, Plonky2, or the production Ligero VM.
"""
import argparse, collections, hashlib, json, math, random, time
from dataclasses import dataclass
from pathlib import Path
P = 2**256 - 2**32 - 977
N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
G = (0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,
     0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8)
FIELDS = {'babybear': 2013265921, 'koalabear': 2130706433, 'goldilocks': 2**64-2**32+1}
def words(v): return sum(x << (64*i) for i,x in enumerate(v))
BETA = words([13923278643952681454,11308619431505398165,7954561588662645993,8856726876819556112])
LAM = words([16069571880186789234,1310022930574435960,11900229862571533402,6008836872998760672])
A1 = words([16747920425669159701,3496713202691238861])
MB1 = words([8022177200260244675,16448129721693014056])
A2 = words([6323353552219852760,1498098850674701302,1])
def add(a,b):
    if a is None: return b
    if b is None: return a
    x,y=a; X,Y=b
    if x==X and (y+Y)%P==0: return None
    s=((3*x*x)*pow(2*y,-1,P) if a==b else (Y-y)*pow(X-x,-1,P))%P
    u=(s*s-x-X)%P
    return u,(s*(x-u)-y)%P
def mul(k,a=G):
    r=None
    while k:
        if k&1:r=add(r,a)
        a=add(a,a);k>>=1
    return r
def split(k):
    c1=(A1*k+N//2)//N; c2=(MB1*k+N//2)//N
    a=(k-c1*A1-c2*A2)%N;b=(c1*MB1-c2*A1)%N
    a=a if a<=N//2 else a-N;b=b if b<=N//2 else b-N
    assert abs(a)<2**128 and abs(b)<2**128 and (a+LAM*b-k)%N==0
    return a,b

def digits(v,b,n): return [(v>>(b*i))&((1<<b)-1) for i in range(n)]
def conv(a,b):
    out=[0]*(len(a)+len(b)-1)
    for i,x in enumerate(a):
        for j,y in enumerate(b):out[i+j]+=x*y
    return out

class UnsafeWidth(ValueError): pass
@dataclass
class Num:
    v:int
    limbs:list
    bound:int
    const:bool=False

class Circuit:
    def __init__(self,field,b):
        self.p=FIELDS[field];self.b=b;self.B=1<<b;self.m=math.ceil(256/b)
        self.count=collections.Counter();self.ops=collections.Counter();self.stages={};self.max_residual=0
    def alloc(self,n=1):self.count['wires']+=n
    def boolean(self,x):
        assert x in (0,1);self.alloc();self.count['quadratic']+=1;return x
    def product(self,a,b):
        self.alloc();self.count['quadratic']+=1;return a*b%self.p
    def linear(self,v):self.alloc();self.count['linear']+=1;return v%self.p
    def eqlin(self,v):assert v%self.p==0;self.count['linear']+=1
    def eqprod(self,a,b,c=0):assert (a*b-c)%self.p==0;self.count['quadratic']+=1
    def gate(self,g,v):
        if g is None:self.eqlin(v)
        else:self.eqprod(g,self.linear(v))
    def bounded(self,v,bits):
        assert 0<=v<1<<bits
        n=math.ceil(bits/self.b);ls=digits(v,self.b,n);self.alloc(n)
        self.count['range_bits']+=bits
        for i,x in enumerate(ls):
            width=min(self.b,bits-i*self.b)
            bs=[self.boolean((x>>j)&1) for j in range(width)]
            self.eqlin(x-sum(z<<j for j,z in enumerate(bs)))
        return Num(v,ls,(1<<bits)-1)
    def const(self,v):return Num(v,digits(v,self.b,self.m),v,True)
    def canonical(self,v,mod=P):
        a=self.bounded(v,256);d=self.bounded(mod-1-v,256)
        carry=0;target=digits(mod-1,self.b,self.m)
        for i,(x,y,t) in enumerate(zip(a.limbs,d.limbs,target)):
            nxt=(x+y+carry)//self.B
            if i==self.m-1:assert nxt==0
            else:self.boolean(nxt)
            self.eqlin(x+y+carry-t-self.B*nxt);carry=nxt
        a.bound=mod-1;return a
    def convolution(self,a,b):
        c=conv(a.limbs,b.limbs)
        if a.const or b.const:return c
        # Degree < len(c); evaluations at len(c) distinct base-field points.
        self.alloc(len(c))
        for t in range(len(c)):
            def ev(xs):
                out=0
                for x in reversed(xs):out=(out*t+x)%self.p
                return out
            x=self.linear(ev(a.limbs));y=x if a is b else self.linear(ev(b.limbs))
            z=self.linear(ev(c));self.eqprod(x,y,z)
        return c
    def relation(self,terms=(),linear=(),constant=0,mod=P,gate=None):
        """Constrain integer polynomial E = q*mod with signed quotient/carries.
        gate is a Boolean wire or None. Inactive equations still allocate all gates.
        Bounds depend only on types/constants, never the witness.
        """
        self.ops['modular_relations']+=1
        actual=constant+sum(w*a.v*b.v for w,a,b in terms)+sum(w*a.v for w,a in linear)
        bound=abs(constant)+sum(abs(w)*a.bound*b.bound for w,a,b in terms)+sum(abs(w)*a.bound for w,a in linear)
        qb=max(1,((bound+mod-1)//mod).bit_length());offset=1<<qb
        q=actual//mod if gate is None or gate else 0
        if gate is None or gate:assert actual==q*mod
        qs=self.bounded(q+offset,qb+1)
        c=[];bounds=[]
        def accum(xs,w,bs):
            while len(c)<len(xs):c.append(0);bounds.append(0)
            for i,x in enumerate(xs):c[i]+=w*x;bounds[i]+=abs(w)*bs[i]
        for w,a,b in terms:
            xs=self.convolution(a,b)
            aa=a.limbs if a.const else [self.B-1]*len(a.limbs)
            bb=b.limbs if b.const else [self.B-1]*len(b.limbs)
            accum(xs,w,conv(aa,bb))
        for w,a in linear:accum(a.limbs,w,a.limbs if a.const else [self.B-1]*len(a.limbs))
        md=digits(mod,self.b,self.m)
        accum(conv(qs.limbs,md),-1,conv([self.B-1]*len(qs.limbs),md))
        cv=constant+offset*mod
        cs=digits(abs(cv),self.b,max(1,math.ceil(abs(cv).bit_length()/self.b)))
        accum(cs,1 if cv>=0 else -1,cs)
        D=max(bounds);cb=max(1,((D+self.B-2)//(self.B-1)+1).bit_length());C=1<<cb
        residual_bound=D+(self.B+1)*C
        if residual_bound>=self.p:raise UnsafeWidth(f'{self.b}-bit limbs: residual bound {residual_bound} >= {self.p}')
        self.max_residual=max(self.max_residual,residual_bound)
        carry=0
        for i,x in enumerate(c):
            active=gate is None or gate
            nxt=(x+carry)//self.B if active else 0
            if i==len(c)-1:
                if active:assert nxt==0
                nxt=0
            else:self.bounded(nxt+C,cb+1)
            self.gate(gate,x+carry-self.B*nxt);carry=nxt
    def eqnum(self,a,b,g=None):
        for x,y in zip(a.limbs,b.limbs):self.gate(g,x-y)
    def iszero(self,a):
        result=1
        for x in a.limbs:
            z=self.boolean(int(x==0));iv=pow(x,-1,self.p) if x else 0;self.alloc()
            self.eqprod(x,iv,1-z);self.eqprod(x,z)
            result=self.product(result,z)
        return result
    def muxnum(self,c,a,b):
        # Existing canonical/range proofs are preserved by Boolean selection.
        out=[]
        for x,y in zip(a.limbs,b.limbs):
            if a.const and b.const:out.append(self.linear(y+c*(x-y)))
            else:out.append(self.linear(y+self.product(c,self.linear(x-y))))
        return Num(a.v if c else b.v,out,max(a.bound,b.bound),a.const and b.const and a.v==b.v)
    def mark(self,name,before):self.stages[name]={k:self.count[k]-before[k] for k in ('quadratic','linear','wires')}

@dataclass
class Point:
    x:Num
    y:Num
    inf:int
    @property
    def value(self):return None if self.inf else (self.x.v,self.y.v)

class ECDSA:
    def __init__(self,c,share_endo=True):self.c=c;self.share_endo=share_endo
    def point(self,v,const=False):
        f=self.c.const if const else self.c.canonical
        return Point(f(0 if v is None else v[0]),f(0 if v is None else v[1]),int(v is None))
    def select(self,bit,a,b):
        c=self.c
        return Point(c.muxnum(bit,a.x,b.x),c.muxnum(bit,a.y,b.y),c.linear(b.inf+c.product(bit,c.linear(a.inf-b.inf))))
    def double(self,a):
        c=self.c;c.ops['point_doublings']+=1
        out=self.point(add(a.value,a.value));active=c.linear(1-a.inf)
        slope=0 if a.inf else 3*a.x.v*a.x.v*pow(2*a.y.v,-1,P)%P
        s=c.canonical(slope)
        c.relation([(2,s,a.y),(-3,a.x,a.x)],gate=active)
        c.relation([(1,s,s)], [(-2,a.x),(-1,out.x)],gate=active)
        c.relation([(1,s,a.x),(-1,s,out.x)],[(-1,a.y),(-1,out.y)],gate=active)
        out.inf=a.inf
        c.eqnum(out.x,c.const(0),a.inf);c.eqnum(out.y,c.const(0),a.inf)
        return out
    def add(self,a,b):
        c=self.c;c.ops['point_additions']+=1
        # Equality of canonical limb vectors, no foreign-field inverse required.
        def equal(x,y):
            ds=[c.linear(u-v) for u,v in zip(x.limbs,y.limbs)]
            return c.iszero(Num(0,ds,0))
        ex=equal(a.x,b.x);ey=equal(a.y,b.y)
        finite=c.product(c.linear(1-a.inf),c.linear(1-b.inf))
        ordinary=c.product(finite,c.linear(1-ex));same=c.product(finite,ex)
        doubling=c.product(same,ey);inverse=c.product(same,c.linear(1-ey))
        active=c.linear(ordinary+doubling)
        v=add(a.value,b.value);out=self.point(v)
        out.inf=c.linear(c.product(a.inf,b.inf)+inverse)
        if ordinary:slope=(b.y.v-a.y.v)*pow(b.x.v-a.x.v,-1,P)%P
        elif doubling:slope=3*a.x.v*a.x.v*pow(2*a.y.v,-1,P)%P
        else:slope=0
        s=c.canonical(slope)
        c.relation([(1,s,b.x),(-1,s,a.x)], [(-1,b.y),(1,a.y)],gate=ordinary)
        c.relation([(2,s,a.y),(-3,a.x,a.x)],gate=doubling)
        c.relation([(1,s,s)],[(-1,a.x),(-1,b.x),(-1,out.x)],gate=active)
        c.relation([(1,s,a.x),(-1,s,out.x)],[(-1,a.y),(-1,out.y)],gate=active)
        copya=c.product(c.linear(1-a.inf),b.inf)
        for coord in ('x','y'):
            c.eqnum(getattr(out,coord),getattr(b,coord),a.inf)
            c.eqnum(getattr(out,coord),getattr(a,coord),copya)
            c.eqnum(getattr(out,coord),c.const(0),out.inf)
        return out
    def endo(self,a):
        c=self.c;x=c.canonical(a.x.v*BETA%P)
        c.relation([(1,a.x,c.const(BETA))],[(-1,x)])
        return Point(x,a.y,a.inf)
    def signed(self,a,negative):
        c=self.c;ny=c.canonical(-a.y.v%P)
        c.relation(linear=[(1,a.y),(1,ny)])
        return Point(a.x,c.muxnum(negative,ny,a.y),a.inf)
    def decompose(self,k):
        c=self.c;a,b=split(k.v);aa=c.bounded(abs(a),128);bb=c.bounded(abs(b),128)
        sa=c.boolean(int(a<0));sb=c.boolean(int(b<0))
        # Signed limbs have bounds in [-B+1,B-1]. Select a canonical scalar
        # representative instead, so the standard modular checker remains valid.
        ac=c.canonical(a%N,N);bc=c.canonical(b%N,N)
        c.relation(linear=[(1,ac),(-1,aa)],mod=N,gate=c.linear(1-sa))
        c.relation(linear=[(1,ac),(1,aa)],mod=N,gate=sa)
        c.relation(linear=[(1,bc),(-1,bb)],mod=N,gate=c.linear(1-sb))
        c.relation(linear=[(1,bc),(1,bb)],mod=N,gate=sb)
        c.relation([(1,c.const(LAM),bc)],[(1,ac),(-1,k)],mod=N)
        return [(aa,sa),(bb,sb)]
    def table(self,base,w,const=False):
        if const:return [self.point(mul(i,base.value),True) for i in range(1<<w)]
        out=[self.point(None,True),base]
        for i in range(2,1<<w):out.append(self.add(out[-1],base))
        return out
    def lookup(self,table,index,w):
        bits=[self.c.boolean((index>>i)&1) for i in range(w)]
        # Bit linkage to scalar is asserted by msm's radix reconstruction.
        for bit in bits:table=[self.select(bit,table[i+1],table[i]) for i in range(0,len(table),2)]
        return table[0],bits
    def msm(self,u,v,Q,w,glv):
        c=self.c
        if glv:
            us=self.decompose(u);vs=self.decompose(v)
            g=self.point(G,True);eg=self.point((G[0]*BETA%P,G[1]),True)
            bases=[g,eg,Q,self.endo(Q)];scalars=us+vs;nbits=128
        else:bases=[self.point(G,True),Q];scalars=[(u,0),(v,0)];nbits=256
        if glv and self.share_endo:
            qt=self.table(Q,w)
            et=[self.point(None,True),bases[3]]+[self.endo(t) for t in qt[2:]]
            tables=[self.table(bases[0],w,True),self.table(bases[1],w,True),qt,et]
        else:tables=[self.table(b,w,i<(2 if glv else 1)) for i,b in enumerate(bases)]
        windows=math.ceil(nbits/w);acc=self.point(None,True)
        allbits=[[None]*(windows*w) for _ in scalars]
        for j in reversed(range(windows)):
            if j!=windows-1:
                for _ in range(w):acc=self.double(acc)
            for i,(table,(value,sign)) in enumerate(zip(tables,scalars)):
                index=(value.v>>(j*w))&((1<<w)-1)
                selected,bs=self.lookup(table,index,w)
                allbits[i][j*w:(j+1)*w]=bs
                if glv:selected=self.signed(selected,sign)
                acc=self.add(acc,selected)
        for (value,sign),bs in zip(scalars,allbits):
            for i,limb in enumerate(value.limbs):
                c.eqlin(limb-sum(bit<<j for j,bit in enumerate(bs[i*c.b:min((i+1)*c.b,nbits)])))
            for bit in bs[nbits:]:c.eqlin(bit)
        return acc
    def verify(self,z,r,s,Q,w=4,glv=True):
        c=self.c;before=c.count.copy()
        zz=c.bounded(z,256);rr=c.canonical(r,N);ss=c.canonical(s,N)
        c.eqlin(c.iszero(rr));c.eqlin(c.iszero(ss))
        q=self.point(Q);xx=c.canonical(Q[0]*Q[0]%P)
        c.relation([(1,q.x,q.x)],[(-1,xx)])
        c.relation([(1,q.y,q.y),(-1,xx,q.x)],constant=-7)
        c.mark('input_validation',before);before=c.count.copy()
        u=c.canonical(z*pow(s,-1,N)%N,N);v=c.canonical(r*pow(s,-1,N)%N,N)
        c.relation([(1,ss,u)],[(-1,zz)],mod=N)
        c.relation([(1,ss,v)],[(-1,rr)],mod=N)
        c.mark('scalar_divisions',before);before=c.count.copy()
        result=self.msm(u,v,q,w,glv)
        c.mark('joint_scalar_multiplication',before);before=c.count.copy()
        c.eqlin(result.inf)
        # x < P < 2N, so a Boolean quotient implements exact x mod N.
        bit=c.boolean(int(result.x.v>=N))
        carry=0
        for i,(x,y,nd) in enumerate(zip(result.x.limbs,rr.limbs,digits(N,c.b,c.m))):
            total=y+bit*nd+carry
            nxt=total//c.B
            if i==c.m-1:c.eqlin(nxt)
            else:c.boolean(nxt)
            c.eqlin(total-x-c.B*nxt);carry=nxt
        assert result.x.v==r+bit*N
        c.mark('final_x_check',before)
        return result

def vector(d=7,k=11,z=None):
    z=int.from_bytes(hashlib.sha256(b'Ligero secp256k1 evaluation').digest(),'big') if z is None else z
    r=mul(k)[0]%N;s=pow(k,-1,N)*(z+r*d)%N
    return z,r,s,mul(d)

def run(field,b,w,glv,vec=None,share_endo=True):
    c=Circuit(field,b);start=time.perf_counter()
    ECDSA(c,share_endo).verify(*(vec or vector()),w=w,glv=glv)
    return dict(field=field,limb_bits=b,window=w,glv=glv,shared_endomorphism_table=share_endo,**c.count,
                operations=dict(c.ops),stages=c.stages,max_integer_residual=c.max_residual,
                evaluation_seconds=time.perf_counter()-start)

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--field',choices=FIELDS,default='babybear')
    ap.add_argument('--limb-bits',type=int,default=10);ap.add_argument('--window',type=int,default=4)
    ap.add_argument('--no-glv',action='store_true');ap.add_argument('--output');args=ap.parse_args()
    result=run(args.field,args.limb_bits,args.window,not args.no_glv)
    data=json.dumps(result,indent=2);print(data)
    if args.output:Path(args.output).write_text(data+'\n')
if __name__=='__main__':main()
