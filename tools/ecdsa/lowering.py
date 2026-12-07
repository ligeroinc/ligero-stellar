#!/usr/bin/env python3
"""Emit actual affine/quadratic wire constraints and a separate witness.

The circuit fixes the public statement, never internal witness values. This is
an executable lowering of evaluate.py, with explicit wire linkage for all hints.
"""
import argparse, hashlib, json, math, struct, tempfile, time
from pathlib import Path
import evaluate as model
from evaluate import Num, Point, ECDSA, P, N, digits, conv, vector, UnsafeWidth
BN254=21888242871839275222246405745257275088548364400416034343698204186575808495617
model.FIELDS['bn254']=BN254
def file_sha256(path):
    with Path(path).open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()

FIELD_INFO={'babybear':('baby-bear',1,4),'koalabear':('koala-bear',2,4),'goldilocks':('goldilocks',3,8),'bn254':('bn254-legacy',4,32)}

class Expr:
    __slots__=('c','v','terms','constant')
    def __init__(self,c,v,terms=None,constant=0):
        self.c=c;self.v=v%c.p;self.terms=terms or {};self.constant=constant%c.p
    def __add__(self,b):
        if not isinstance(b,Expr):b=Expr(self.c,b,constant=b)
        terms=self.terms.copy()
        for k,v in b.terms.items():
            terms[k]=(terms.get(k,0)+v)%self.c.p
            if not terms[k]:del terms[k]
        return Expr(self.c,self.v+b.v,terms,self.constant+b.constant)
    __radd__=__add__
    def __neg__(self):return self*(-1)
    def __sub__(self,b):return self+-b
    def __rsub__(self,b):return -self+b
    def __mul__(self,b):
        if isinstance(b,Expr):
            if not b.terms:b=b.constant
            elif not self.terms:return b*self.constant
            else:raise TypeError('Nonlinear expression must be assigned a constrained product wire')
        return Expr(self.c,self.v*b,{k:v*b%self.c.p for k,v in self.terms.items() if v*b%self.c.p},self.constant*b)
    __rmul__=__mul__
    def __mod__(self,p):
        if p!=self.c.p:raise TypeError('Expression reduced in wrong native field')
        return self
    def __bool__(self):return bool(self.v) # witness hint branching only
    def __int__(self):return self.v
    def __eq__(self,b):return self.v==(b.v if isinstance(b,Expr) else b)
    def __lshift__(self,b):return self*(1<<b)

class SerializedCircuit(model.Circuit):
    def __init__(self,field,b,body_path=None,witness_body_path=None):
        super().__init__(field,b)
        self.field=field;self.field_id=FIELD_INFO[field][1];self.size=FIELD_INFO[field][2]
        self.body=open(body_path,'w+b') if body_path else tempfile.TemporaryFile()
        self.wbody=open(witness_body_path,'w+b') if witness_body_path else tempfile.TemporaryFile()
        self.wire_count=0;self.operation_count=0;self.linear_count=0;self.quadratic_count=0
        self.public=[];self.constant_wires={};self.labels={};self.stage_counts={}
    def scalar(self,v):return (v%self.p).to_bytes(self.size,'little')
    def value(self,x):return x.v if isinstance(x,Expr) else x
    def wire(self,v,label=None):
        idx=self.wire_count;self.wire_count+=1
        self.wbody.write(self.scalar(self.value(v)))
        out=Expr(self,self.value(v),{idx:1})
        if label:self.labels.setdefault(label,[]).append(idx)
        return out
    def as_expr(self,e):return e if isinstance(e,Expr) else Expr(self,e,constant=e)
    def eqlin(self,e):
        e=self.as_expr(e)
        if e.v:raise ValueError(f'Unsatisfied linear equation: {e.v}')
        terms=sorted(e.terms.items())
        self.body.write(b'\1'+struct.pack('<I',len(terms))+self.scalar(e.constant))
        for idx,v in terms:self.body.write(struct.pack('<I',idx)+self.scalar(v))
        self.operation_count+=1;self.linear_count+=1
    def linear(self,e):
        w=self.wire(e);self.eqlin(w-e);return w
    def as_wire(self,e):
        e=self.as_expr(e)
        if len(e.terms)==1 and not e.constant:
            idx,coeff=next(iter(e.terms.items()))
            if coeff==1:return idx
        if not e.terms:
            if e.constant not in self.constant_wires:
                self.constant_wires[e.constant]=self.linear(e)
            return self.as_wire(self.constant_wires[e.constant])
        return self.as_wire(self.linear(e))
    def eqprod(self,a,b,c=0):
        if (self.value(a)*self.value(b)-self.value(c))%self.p:raise ValueError('Unsatisfied quadratic equation')
        ids=[self.as_wire(x) for x in (a,b,c)]
        self.body.write(b'\2'+struct.pack('<III',*ids));self.operation_count+=1;self.quadratic_count+=1
    def product(self,a,b):
        w=self.wire(self.value(a)*self.value(b));self.eqprod(a,b,w);return w
    def boolean(self,x):
        v=self.value(x)
        if v not in (0,1):raise ValueError('Non-Boolean witness')
        w=self.wire(v,'boolean');self.eqprod(w,w,w);return w
    def bounded(self,v,bits):
        if not 0<=v<1<<bits:raise ValueError('Out-of-range witness')
        ls=[self.wire(x,'range_limb') for x in digits(v,self.b,math.ceil(bits/self.b))]
        for i,x in enumerate(ls):
            width=min(self.b,bits-i*self.b)
            bs=[self.boolean((x.v>>j)&1) for j in range(width)]
            self.eqlin(x-sum(z*(1<<j) for j,z in enumerate(bs)))
        return Num(v,ls,(1<<bits)-1)
    def canonical(self,v,mod=P):
        a=self.bounded(v,256);d=self.bounded(mod-1-v,256)
        carry=0;hint=0
        for i,(x,y,t) in enumerate(zip(a.limbs,d.limbs,digits(mod-1,self.b,self.m))):
            hint=(x.v+y.v+hint)//self.B
            nxt=self.boolean(hint) if i<self.m-1 else 0
            self.eqlin(x+y+carry-t-self.B*nxt);carry=nxt
        a.bound=mod-1;return a
    def convolution(self,a,b):
        if a.const or b.const:return conv(a.limbs,b.limbs)
        cv=conv([self.value(x) for x in a.limbs],[self.value(x) for x in b.limbs])
        cc=[self.wire(x,'convolution') for x in cv]
        for t in range(len(cc)):
            def ev(xs):
                out=0
                for x in reversed(xs):out=(out*t+x)%self.p
                return out
            x=self.linear(ev(a.limbs));y=x if a is b else self.linear(ev(b.limbs))
            z=self.linear(ev(cc));self.eqprod(x,y,z)
        return cc
    def relation(self,terms=(),linear=(),constant=0,mod=P,gate=None):
        self.ops['modular_relations']+=1
        actual=constant+sum(w*a.v*b.v for w,a,b in terms)+sum(w*a.v for w,a in linear)
        bound=abs(constant)+sum(abs(w)*a.bound*b.bound for w,a,b in terms)+sum(abs(w)*a.bound for w,a in linear)
        qb=max(1,((bound+mod-1)//mod).bit_length());offset=1<<qb
        active=gate is None or bool(gate)
        q=actual//mod if active else 0
        if active and actual!=q*mod:raise ValueError('Unsatisfied foreign modular relation')
        qs=self.bounded(q+offset,qb+1)
        coeff=[];bound_coeff=[];integer=[]
        def accum(xs,w,bs,actuals=None):
            while len(coeff)<len(xs):coeff.append(0);bound_coeff.append(0);integer.append(0)
            for i,x in enumerate(xs):
                coeff[i]+=w*x;bound_coeff[i]+=abs(w)*bs[i]
                integer[i]+=w*(actuals[i] if actuals is not None else self.value(x))
        for w,a,b in terms:
            xs=self.convolution(a,b)
            aa=a.limbs if a.const else [self.B-1]*len(a.limbs)
            bb=b.limbs if b.const else [self.B-1]*len(b.limbs)
            accum(xs,w,conv(aa,bb),conv([self.value(x) for x in a.limbs],[self.value(x) for x in b.limbs]))
        for w,a in linear:accum(a.limbs,w,a.limbs if a.const else [self.B-1]*len(a.limbs))
        md=digits(mod,self.b,self.m)
        accum(conv(qs.limbs,md),-1,conv([self.B-1]*len(qs.limbs),md),conv([self.value(x) for x in qs.limbs],md))
        cv=constant+offset*mod
        cs=digits(abs(cv),self.b,max(1,math.ceil(abs(cv).bit_length()/self.b)))
        accum(cs,1 if cv>=0 else -1,cs)
        D=max(bound_coeff);cb=max(1,((D+self.B-2)//(self.B-1)+1).bit_length());C=1<<cb
        residual_bound=D+(self.B+1)*C
        if residual_bound>=self.p:raise UnsafeWidth(f'{self.b}-bit limbs: residual bound {residual_bound} >= {self.p}')
        self.max_residual=max(self.max_residual,residual_bound)
        carry=0;hint=0
        for i,x in enumerate(coeff):
            nh=(integer[i]+hint)//self.B if active else 0
            if i==len(coeff)-1:nxt=0
            else:
                num=self.bounded(nh+C,cb+1)
                nxt=sum(limb*(self.B**j) for j,limb in enumerate(num.limbs))-C
            self.gate(gate,x+carry-self.B*nxt);carry=nxt;hint=nh
    def iszero(self,a):
        result=1
        for x in a.limbs:
            xv=self.value(x);z=self.boolean(int(xv==0))
            iv=self.wire(pow(xv,-1,self.p) if xv else 0,'zero_inverse')
            self.eqprod(x,iv,1-z);self.eqprod(x,z)
            result=self.product(result,z)
        return result
    def bind_public(self,num,name):
        for x in num.limbs:
            idx=self.as_wire(x);self.public.append((idx,self.value(x)))
        self.labels[name]=[self.as_wire(x) for x in num.limbs]
    def snapshot(self):return dict(quadratic=self.quadratic_count,linear=self.linear_count,wires=self.wire_count)
    def mark(self,name,before):
        now=self.snapshot();self.stage_counts[name]={k:now[k]-before[k] for k in now}
    def write(self,circuit_path,witness_path,metadata_path=None):
        cp=Path(circuit_path);wp=Path(witness_path);cp.parent.mkdir(parents=True,exist_ok=True)
        self.body.flush();self.body.seek(0);self.wbody.flush();self.wbody.seek(0)
        import shutil
        with cp.open('wb') as f:
            f.write(b'LCIR0001'+struct.pack('<IIII',self.field_id,self.wire_count,self.operation_count,len(self.public)))
            for idx,v in self.public:f.write(struct.pack('<I',idx)+self.scalar(v))
            shutil.copyfileobj(self.body,f)
        with wp.open('wb') as f:
            f.write(b'LWIT0001'+struct.pack('<II',self.field_id,self.wire_count));shutil.copyfileobj(self.wbody,f)
        info=dict(field=FIELD_INFO[self.field][0],field_id=self.field_id,limb_bits=self.b,wire_count=self.wire_count,
                  operations=self.operation_count,linear_equations=self.linear_count+len(self.public),quadratic_equations=self.quadratic_count,
                  public_bindings=len(self.public),stages=self.stage_counts,max_integer_residual=self.max_residual,
                  circuit=str(cp.resolve()),witness=str(wp.resolve()),circuit_bytes=cp.stat().st_size,witness_bytes=wp.stat().st_size,
                  circuit_sha256=file_sha256(cp),witness_sha256=file_sha256(wp))
        if metadata_path:Path(metadata_path).write_text(json.dumps(info,indent=2)+'\n')
        return info

class SerializedECDSA(ECDSA):
    def verify(self,z,r,s,Q,w=4,glv=True):
        c=self.c;before=c.snapshot()
        zz=c.bounded(z,256);rr=c.canonical(r,N);ss=c.canonical(s,N)
        q=self.point(Q)
        for name,num in [('digest',zz),('r',rr),('s',ss),('Qx',q.x),('Qy',q.y)]:c.bind_public(num,name)
        c.eqlin(c.iszero(rr));c.eqlin(c.iszero(ss))
        xx=c.canonical(Q[0]*Q[0]%P)
        c.relation([(1,q.x,q.x)],[(-1,xx)])
        c.relation([(1,q.y,q.y),(-1,xx,q.x)],constant=-7)
        c.mark('input_validation',before);before=c.snapshot()
        u=c.canonical(z*pow(s,-1,N)%N,N);v=c.canonical(r*pow(s,-1,N)%N,N)
        c.relation([(1,ss,u)],[(-1,zz)],mod=N);c.relation([(1,ss,v)],[(-1,rr)],mod=N)
        c.mark('scalar_divisions',before);before=c.snapshot()
        result=self.msm(u,v,q,w,glv)
        c.mark('joint_scalar_multiplication',before);before=c.snapshot()
        c.eqlin(result.inf)
        bit=c.boolean(int(result.x.v>=N));carry=0;hint=0
        for i,(x,y,nd) in enumerate(zip(result.x.limbs,rr.limbs,digits(N,c.b,c.m))):
            total=y+bit*nd+carry;hint=(y.v+bit.v*nd+hint)//c.B
            nxt=c.boolean(hint) if i<c.m-1 else 0
            c.eqlin(total-x-c.B*nxt);carry=nxt
        c.mark('final_x_check',before)
        return result

def emit(field,b,w,out):
    start=time.perf_counter();c=SerializedCircuit(field,b)
    SerializedECDSA(c).verify(*vector(),w=w)
    name=FIELD_INFO[field][0];r=c.write(out/f'{name}.lcir',out/f'{name}.lwit')
    r.update(window=w,emission_seconds=time.perf_counter()-start)
    return r

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--field',choices=FIELD_INFO);ap.add_argument('--limb-bits',type=int);ap.add_argument('--window',type=int);ap.add_argument('--output',default='build/ecdsa-workload');args=ap.parse_args()
    out=Path(args.output);out.mkdir(parents=True,exist_ok=True)
    selected={'babybear':(11,4),'koalabear':(11,4),'goldilocks':(27,5),'bn254':(86,5)}
    z,r,s,Q=vector();manifest={'schemaVersion':1,'workload':'secp256k1-prehashed','reference':{'digest':f'{z:064x}','r':f'{r:064x}','s':f'{s:064x}','Qx':f'{Q[0]:064x}','Qy':f'{Q[1]:064x}'},'fields':{},'source_sha256':{p:file_sha256(Path(__file__).with_name(p)) for p in ['emit.py','evaluate.py']}}
    for field,(b,w) in selected.items():
        if args.field and args.field!=field:continue
        result=emit(field,args.limb_bits or b,args.window or w,out)
        manifest['fields'][FIELD_INFO[field][0]]=result;print(json.dumps(result),flush=True)
    (out/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    (out/'fixture.wat').write_text('(module (func (export "_start")))\n')
if __name__=='__main__':main()
