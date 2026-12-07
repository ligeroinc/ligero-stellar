"""Deterministic source-equivalent transfer fixtures and JSON input adaptation."""
import argparse
import json
from pathlib import Path
import subprocess
from source import upstream_transfers, validate_sources, run_oracle
from gadgets import native_fold


def from_upstream(vector):
    args=vector['args']
    if len(args)!=41:raise ValueError('Expected upstream TRANSFER arguments')
    def scalar(i):return str(int(args[i-1]['hex'],16))
    def array(i,count,width=32):
        text=args[i-1]['hex']
        if len(text)!=count*width*2:raise ValueError('Unexpected upstream array width')
        return [str(int(text[j*width*2:(j+1)*width*2],16)) for j in range(count)]
    def sigs(i,count):
        values=array(i,3*count)
        return [values[3*j:3*j+3] for j in range(count)]
    def i64(i):return str(args[i-1]['i64'])
    inputs=[]
    input_arrays={name:array(i,2) for name,i in
                  [('value',16),('nonce1',17),('nonce2',18),('leaf_index',20),('height',21)]}
    paths=array(19,14)
    for j in range(2):
        inputs.append({**{name:values[j] for name,values in input_arrays.items()},'path':paths[7*j:7*j+7]})
    owner_elig={'whitelist':sigs(22,1)[0],'blacklist':sigs(23,1)[0],
                'left':scalar(24),'right':scalar(25),'timestamp':scalar(26)}
    out_arrays={name:array(i,3) for name,i in
                [('x',27),('y',28),('value',29),('nonce1',30),('nonce2',31),('left',34),('right',35),('timestamp',36)]}
    out_wl=sigs(32,3);out_bl=sigs(33,3)
    outputs=[]
    for j in range(3):
        outputs.append({'wallet':[out_arrays['x'][j],out_arrays['y'][j]],
            **{name:out_arrays[name][j] for name in ('value','nonce1','nonce2')},
            'eligibility':{'whitelist':out_wl[j],'blacklist':out_bl[j],
                **{name:out_arrays[name][j] for name in ('left','right','timestamp')}}})
    public={'operation':i64(1),'whitelist_key':[scalar(2),scalar(3)],
        'blacklist_key':[scalar(4),scalar(5)],'n_inputs':i64(7),'depth':i64(8),
        'root':scalar(9),'nullifiers':array(10,2),'withdraw':scalar(11),
        'n_outputs':i64(12),'commitments':array(13,3),'sig_scheme':i64(37),
        'chain_id':scalar(38),'pool_id':scalar(39)}
    private={'token':scalar(6),'owner':[scalar(14),scalar(15)],'inputs':inputs,
        'owner_eligibility':owner_elig,'outputs':outputs,
        'owner_signature':{'r':scalar(40),'s':scalar(41)}}
    auth=native_fold([int(public['chain_id']),int(public['pool_id']),int(private['token']),
        int(public['withdraw']),*map(int,public['commitments']),*map(int,public['nullifiers'])])
    variant='ecdsa'
    if public['sig_scheme']=='2':
        variant='ed25519'
        private['owner_signature']={
            name:str(int.from_bytes(bytes.fromhex(args[i-1]['hex']),'little'))
            for name,i in (('R',40),('S',41))}
    elif public['sig_scheme']!='0':
        raise ValueError('Unsupported upstream signature scheme')
    return {'schema':'ligeroclear-transfer-payment.v1','variant':variant,
            'public':public,'private':private,'reference_auth_digest':str(auth)}


def ecdsa_fixtures(count=3):
    return [from_upstream(vector) for vector in upstream_transfers(count)]


def stellar_fixtures(vectors):
    """Give the source scheme-2 fixtures Ed25519 recipients and Stellar domains.

    The upstream generator still creates secp256k1 recipient keys and EVM-like
    domain numbers even for scheme 2. Reissue those outputs/credentials and
    re-sign with its native Ed25519 signer. Validate the updated serialized
    arguments using the original independent read-back verifier.
    """
    return run_oracle('''
const results=[];
const network=adapterInput.network, contract=adapterInput.contract;
const fieldHash=(text)=>bytesToBig(createHash('sha256').update(Buffer.from(text,'utf8')).digest())%P;
const asSignature=(s)=>[s.R.x.toString(),s.R.y.toString(),s.s.toString()];
const asEligibility=(e)=>({whitelist:asSignature(e.wlSig),blacklist:asSignature(e.blSig),
    left:e.blLeft.toString(),right:e.blRight.toString(),timestamp:e.blTimestamp.toString()});
for(let i=0;i<adapterInput.payments.length;i++) {
    const payment=adapterInput.payments[i], pub=payment.public, priv=payment.private;
    const label=i===0?'transfer':`transfer-fresh-${i+1}`;
    const owner=ed25519Wallet(`owner-${label}`);
    check(priv.owner[0]===owner.pub.x.toString()&&priv.owner[1]===owner.pub.y.toString(),
          `${label}: preserved Ed25519 owner`);
    pub.chain_id=fieldHash(network).toString(); pub.pool_id=fieldHash(contract).toString();
    const inputLeaves=new Map();
    for(const note of priv.inputs) {
        const commitment=computeCommitment(owner,BigInt(note.nonce1),BigInt(note.nonce2),
            BigInt(priv.token),BigInt(note.value));
        inputLeaves.set(Number(note.leaf_index),commitmentToLeaf(commitment,BigInt(note.height)));
    }
    const tree=merkleTree(Number(pub.depth),inputLeaves);
    check(tree.root.toString()===pub.root,`${label}: owner replacement did not change input root`);
    for(const note of priv.inputs) note.path=tree.paths.get(Number(note.leaf_index)).map(String);
    for(let j=0;j<priv.outputs.length;j++) {
        const note=priv.outputs[j];
        const recipient=j===2?owner:ed25519Wallet(`${label}-recv-${j===0?'a':'b'}`);
        note.wallet=[recipient.pub.x.toString(),recipient.pub.y.toString()];
        note.eligibility=asEligibility(eligibility(recipient));
        pub.commitments[j]=computeCommitment(recipient,BigInt(note.nonce1),BigInt(note.nonce2),
            BigInt(priv.token),BigInt(note.value)).toString();
    }
    const auth=p1fold([BigInt(pub.chain_id),BigInt(pub.pool_id),BigInt(priv.token),BigInt(pub.withdraw),
        ...pub.commitments.map(BigInt),...pub.nullifiers.map(BigInt)]);
    const message=authWalletMessage(auth,2), sig=owner.sign(message);
    check(owner.verify(message,sig),`${label}: adapted Stellar owner authorization`);
    priv.owner_signature={R:bytesToBig(Buffer.from(sig.subarray(0,32)).reverse()).toString(),
        S:bytesToBig(Buffer.from(sig.subarray(32,64)).reverse()).toString()};
    payment.reference_auth_digest=auth.toString();
    payment.reference_owner_message=message.toString('hex');
    payment.fixture_domain={network_passphrase:network,contract_address:contract,
        deployed:false,description:'Deterministic local fixture; no funded on-chain notes'};
    const vector=adapterInput.vectors[i], args=vector.args;
    const set=(n,text)=>{args[n-1]={hex:text};};
    set(13,pub.commitments.map(x=>be32(BigInt(x))).join(''));
    set(27,priv.outputs.map(n=>raw32(BigInt(n.wallet[0]))).join(''));
    set(28,priv.outputs.map(n=>raw32(BigInt(n.wallet[1]))).join(''));
    set(32,priv.outputs.map(n=>n.eligibility.whitelist.map(x=>be32(BigInt(x))).join('')).join(''));
    set(33,priv.outputs.map(n=>n.eligibility.blacklist.map(x=>be32(BigInt(x))).join('')).join(''));
    for(const [index,name] of [[34,'left'],[35,'right'],[36,'timestamp']])
        set(index,priv.outputs.map(n=>be32(BigInt(n.eligibility[name]))).join(''));
    set(38,be32(BigInt(pub.chain_id)));set(39,be32(BigInt(pub.pool_id)));
    set(40,sig.subarray(0,32).toString('hex'));set(41,sig.subarray(32,64).toString('hex'));
    verifySpendArgs(args,`${label}-adapted-stellar`);
    verifyPrivateIndices({args,privateIndices:vector['private-indices']},vector['private-indices'],label);
    results.push({payment,vector});
}
console.log(JSON.stringify(results));
''',{'payments':[from_upstream(v) for v in vectors],'vectors':vectors,
     'network':'Test SDF Network ; September 2015',
     # Contract StrKey of SHA256("ligetron.payment.stellar.synthetic-contract.v1").
     'contract':'CC7DGG6B37YX5RJDL46IY5PI7YPWD4PS7XUG5TOHYCEJAQHU4XXIYFIO'})


def adapt_babyjub_owner(payment, owner_coordinates, output_wallets=None):
    """Reissue source-compatible notes/credentials for a new owner wallet.

    The caller signs the returned reference_auth_digest with the existing strict
    normalized BabyJubjub/Poseidon2 signer and fills private.owner_signature.
    Recipients keep their original opaque wallet coordinates unless explicitly
    supplied. The change note always belongs to the replacement owner.
    """
    return run_oracle('''
const payment = adapterInput.payment;
const pub = payment.public, priv = payment.private;
const walletFrom = (xy) => {
    const pub = {x:BigInt(xy[0]),y:BigInt(xy[1])};
    return {pub,xHex:raw32(pub.x),yHex:raw32(pub.y)};
};
const asSignature = (s) => [s.R.x.toString(),s.R.y.toString(),s.s.toString()];
const asEligibility = (e) => ({whitelist:asSignature(e.wlSig),blacklist:asSignature(e.blSig),
    left:e.blLeft.toString(),right:e.blRight.toString(),timestamp:e.blTimestamp.toString()});
priv.owner = adapterInput.owner.map(String);
const owner = walletFrom(priv.owner);
priv.owner_eligibility = asEligibility(eligibility(owner));
const inputLeaves = new Map();
for (const n of priv.inputs) {
    const commitment = computeCommitment(owner,BigInt(n.nonce1),BigInt(n.nonce2),
        BigInt(priv.token),BigInt(n.value));
    inputLeaves.set(Number(n.leaf_index),commitmentToLeaf(commitment,BigInt(n.height)));
}
const tree = merkleTree(Number(pub.depth),inputLeaves);
pub.root = tree.root.toString();
for (const n of priv.inputs) {
    n.path = tree.paths.get(Number(n.leaf_index)).map(String);
    check(verifyMerklePath(inputLeaves.get(Number(n.leaf_index)),BigInt(n.leaf_index),
        n.path.map(BigInt),tree.root),'adapted owner path');
}
for (let i=0;i<priv.outputs.length;i++) {
    const n=priv.outputs[i];
    if (adapterInput.outputs) n.wallet=adapterInput.outputs[i].map(String);
    if (i===priv.outputs.length-1) n.wallet=priv.owner.slice();
    const recipient=walletFrom(n.wallet);
    n.eligibility=asEligibility(eligibility(recipient));
    pub.commitments[i]=computeCommitment(recipient,BigInt(n.nonce1),BigInt(n.nonce2),
        BigInt(priv.token),BigInt(n.value)).toString();
}
const auth=p1fold([BigInt(pub.chain_id),BigInt(pub.pool_id),BigInt(priv.token),
    BigInt(pub.withdraw),...pub.commitments.map(BigInt),...pub.nullifiers.map(BigInt)]);
payment.variant='eddsa';pub.sig_scheme='4';
payment.owner_auth_convention='strict normalized BabyJubjub / gnark Poseidon2; new owner scheme 4';
payment.reference_auth_digest=auth.toString();
priv.owner_signature=null;
console.log(JSON.stringify(payment));
''',{'payment':payment,'owner':list(map(str,owner_coordinates)),
     'outputs':output_wallets})


def signed_eddsa_fixtures(payments, signer):
    """Use the independently native-verified fixture signer supplied by this tool."""
    process=subprocess.Popen([str(Path(signer).resolve())],stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE,text=True)
    def request(command,seed,message=None):
        data={'command':command,'seed':seed}
        if message is not None:data['message']=message
        process.stdin.write(json.dumps(data)+'\n');process.stdin.flush()
        result=json.loads(process.stdout.readline())
        if 'error' in result:raise ValueError(result['error'])
        return result
    results=[]
    try:
        for index,payment in enumerate(payments,1):
            seeds=[f'normal-{index}-{role}' for role in ('owner','receiver-a','receiver-b')]
            keys=[request('public',seed) for seed in seeds]
            owner=[keys[0]['Ax'],keys[0]['Ay']]
            recipients=[[keys[i]['Ax'],keys[i]['Ay']] for i in (1,2)]+[owner]
            adapted=adapt_babyjub_owner(payment,owner,recipients)
            signature=request('sign',seeds[0],adapted['reference_auth_digest'])
            if [signature['Ax'],signature['Ay']]!=owner or signature['M']!=adapted['reference_auth_digest']:
                raise ValueError('Native signer returned a different payment statement')
            adapted['private']['owner_signature']={name:signature[name] for name in ('Rx','Ry','S')}
            results.append(adapted)
    finally:
        process.stdin.close();process.stdout.close()
        if process.wait()!=0:raise RuntimeError('Native fixture signer failed')
    return results


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out',type=Path,required=True)
    parser.add_argument('--count',type=int,default=3)
    parser.add_argument('--variant',choices=('ecdsa','eddsa','ed25519'),default='ecdsa')
    parser.add_argument('--signer',type=Path,default=Path('build/payment-signer'),
                        help='Native strict BabyJubjub fixture signer, used for --variant eddsa')
    args=parser.parse_args()
    if args.variant=='eddsa' and not args.signer.is_file():
        parser.error('--variant eddsa requires an existing --signer executable')
    args.out.mkdir(parents=True,exist_ok=False)
    provenance=validate_sources()
    upstream=upstream_transfers(args.count,scheme=2 if args.variant=='ed25519' else 0)
    source_vectors=upstream
    payments=[from_upstream(vector) for vector in upstream]
    if args.variant=='eddsa':payments=signed_eddsa_fixtures(payments,args.signer)
    if args.variant=='ed25519':
        adapted=stellar_fixtures(upstream)
        payments=[record['payment'] for record in adapted]
        upstream=[record['vector'] for record in adapted]
    for i,(vector,payment) in enumerate(zip(upstream,payments),1):
        target=args.out/f'normal-{i}';target.mkdir()
        argv_name='source-ecdsa-argv.json' if args.variant=='eddsa' else 'upstream-argv.json'
        (target/argv_name).write_text(json.dumps(vector,indent=2)+'\n')
        if args.variant=='ed25519':
            (target/'source-stellar-argv.json').write_text(json.dumps(source_vectors[i-1],indent=2)+'\n')
        (target/'input.json').write_text(json.dumps(payment,indent=2)+'\n')
    (args.out/'source.json').write_text(json.dumps(provenance,indent=2)+'\n')
    print(json.dumps({'fixtures':len(upstream),'variant':args.variant,
        'out':str(args.out.resolve()),'upstream_self_checks':True,
        'native_strict_owner_signatures_verified':args.variant=='eddsa',
        'native_openssl_ed25519_signatures_verified':args.variant=='ed25519'}))


if __name__=='__main__':main()
