"""Fixed 2-input/3-output/depth-7 LigeroClear TRANSFER payment prefix.

Owner authorization is composed separately, with internal links to the returned
digest and wallet limbs. The eight original eligibility signatures stay here.
The Stellar Ed25519 profile bounds input/output amounts to uint64 so field
conservation cannot wrap when direct on-chain verification replaces a relayer.
Timestamp freshness and stateful nullifier checks remain application policy.
"""
from pathlib import Path
import sys

_ECDSA = Path(__file__).resolve().parents[1]/'ecdsa'
if str(_ECDSA) not in sys.path:sys.path.insert(0,str(_ECDSA))
from evaluate import Num
from gadgets import FR, bits, canonical_bits, fold, p1, assert_less, legacy_eddsa


def integer(value, bound=FR):
    if isinstance(value, str):
        if not value or not value.isascii() or not value.isdecimal() or (len(value)>1 and value[0]=='0'):
            raise ValueError('Payment integers must use canonical unsigned decimal')
        number = int(value)
    elif type(value) is int:number = value
    else:raise ValueError('Invalid payment integer type')
    if not 0 <= number < bound:raise ValueError('Payment integer outside canonical range')
    return number


def vector(values, size, what):
    if not isinstance(values,list) or len(values)!=size:
        raise ValueError(f'Unexpected {what} dimensions')
    return values


def field(c, value, label):
    return c.wire(integer(value), label)


def wallet(c, coordinates, label):
    coordinates=vector(coordinates,2,label)
    nums=[integer(value,1<<256) for value in coordinates]
    limbs=[]
    for axis,number in zip(('x','y'),nums):
        for half,value in zip(('hi','lo'),(number>>128,number&((1<<128)-1))):
            limb=c.wire(value,f'{label}_{axis}_{half}')
            bits(c,limb,128)
            limbs.append(limb)
    return limbs,nums


def commitment(c, limbs, n1, n2, token, value):
    npk=fold(c,[*limbs,n1,n2])
    return fold(c,[npk,token,value])


def eligibility(c, limbs, data, whitelist_key, blacklist_key, label):
    def signature(name):
        return tuple(field(c,value,f'{label}_{name}_{i}') for i,value in
                     enumerate(vector(data[name],3,name)))
    wl=signature('whitelist');bl=signature('blacklist')
    left=field(c,data['left'],label+'_left')
    right=field(c,data['right'],label+'_right')
    timestamp=field(c,data['timestamp'],label+'_timestamp')
    h=fold(c,limbs)
    legacy_eddsa(c,wl,whitelist_key,h)
    assert_less(c,left,h);assert_less(c,h,right)
    legacy_eddsa(c,bl,blacklist_key,fold(c,[left,right,timestamp]))


def build_payment(c, input_dict, variant):
    if variant not in ('ecdsa','eddsa','ed25519') or input_dict.get('variant')!=variant:
        raise ValueError('Payment signature variant mismatch')
    public=input_dict['public'];private=input_dict['private']
    names=[];values=[]
    def public_field(value,name):
        scalar=field(c,value,name)
        c.bind_public(Num(integer(value),[scalar],FR-1),name)
        names.append(name);values.append(str(integer(value)))
        return scalar
    before=c.snapshot()
    operation=public_field(public['operation'],'operation')
    wl=tuple(public_field(x,f'whitelist_{axis}') for x,axis in
             zip(vector(public['whitelist_key'],2,'whitelist_key'),('x','y')))
    bl=tuple(public_field(x,f'blacklist_{axis}') for x,axis in
             zip(vector(public['blacklist_key'],2,'blacklist_key'),('x','y')))
    n_inputs=public_field(public['n_inputs'],'n_inputs')
    depth=public_field(public['depth'],'depth')
    root=public_field(public['root'],'root')
    nullifiers=[public_field(x,f'nullifier_{i}') for i,x in
                enumerate(vector(public['nullifiers'],2,'nullifiers'))]
    withdraw=public_field(public['withdraw'],'withdraw')
    n_outputs=public_field(public['n_outputs'],'n_outputs')
    commitments=[public_field(x,f'commitment_{i}') for i,x in
                 enumerate(vector(public['commitments'],3,'commitments'))]
    scheme=public_field(public['sig_scheme'],'sig_scheme')
    chain=public_field(public['chain_id'],'chain_id')
    pool=public_field(public['pool_id'],'pool_id')
    # Public dimensions and scheme are part of this deliberately fixed topology.
    for wire,expected in ((operation,3),(n_inputs,2),(depth,7),(n_outputs,3),
                          (scheme,{'ecdsa':0,'eddsa':4,'ed25519':2}[variant])):
        c.eqlin(wire-expected)
    token=field(c,private['token'],'token')
    owner,coords=wallet(c,private['owner'],'owner')
    owner_fields=None
    if variant=='eddsa':
        owner_fields=[]
        for index,value in enumerate(coords):
            if value>=FR:raise ValueError('Strict BabyJubjub owner coordinate is noncanonical')
            scalar=c.wire(value,f'owner_{index}_field')
            encoded=canonical_bits(c,scalar)
            c.eqlin(owner[2*index]-sum(encoded[j]*(1<<(j-128)) for j in range(128,254)))
            c.eqlin(owner[2*index+1]-sum(encoded[j]*(1<<j) for j in range(128)))
            owner_fields.append(scalar)
    c.mark('payment_public_and_wallet',before);before=c.snapshot()
    eligibility(c,owner,private['owner_eligibility'],wl,bl,'owner_eligibility')
    c.mark('payment_owner_eligibility',before);before=c.snapshot()
    input_values=[]
    for i,note in enumerate(vector(private['inputs'],2,'inputs')):
        value=field(c,note['value'],f'input_{i}_value');input_values.append(value)
        if variant=='ed25519':
            bits(c,value,64)
        n1=field(c,note['nonce1'],f'input_{i}_nonce1')
        n2=field(c,note['nonce2'],f'input_{i}_nonce2')
        index=field(c,note['leaf_index'],f'input_{i}_leaf_index')
        index_bits=bits(c,index,7)
        height=field(c,note['height'],f'input_{i}_height')
        node=p1(c,p1(c,commitment(c,owner,n1,n2,token,value),0),height)
        for j,path_value in enumerate(vector(note['path'],7,'path')):
            sibling=field(c,path_value,f'input_{i}_path_{j}')
            swap=c.product(index_bits[j],sibling-node)
            left=c.linear(node+swap);right=c.linear(sibling-swap)
            node=p1(c,left,right)
        c.eqlin(node-root)
        c.eqlin(fold(c,[n2,index])-nullifiers[i])
    c.mark('payment_inputs',before);before=c.snapshot()
    output_values=[]
    for i,note in enumerate(vector(private['outputs'],3,'outputs')):
        receiver,_=wallet(c,note['wallet'],f'output_{i}_owner')
        value=field(c,note['value'],f'output_{i}_value');output_values.append(value)
        if variant=='ed25519':
            bits(c,value,64)
        n1=field(c,note['nonce1'],f'output_{i}_nonce1')
        n2=field(c,note['nonce2'],f'output_{i}_nonce2')
        c.eqlin(commitment(c,receiver,n1,n2,token,value)-commitments[i])
        eligibility(c,receiver,note['eligibility'],wl,bl,f'output_{i}_eligibility')
    c.mark('payment_outputs_and_eligibility',before);before=c.snapshot()
    c.eqlin(sum(input_values)-withdraw-sum(output_values))
    auth=fold(c,[chain,pool,token,withdraw,*commitments,*nullifiers])
    c.mark('payment_balance_and_auth_digest',before)
    before=c.snapshot()
    signature=private['owner_signature']
    signature_limbs=None;signature_fields=None
    if variant=='ecdsa':
        if set(signature)!={'r','s'}:raise ValueError('Expected private ECDSA r,s')
        signature_limbs={name:c.bounded(integer(signature[name],1<<256),256).limbs
                         for name in ('r','s')}
    elif variant=='eddsa':
        if set(signature)!={'Rx','Ry','S'}:raise ValueError('Expected private EdDSA Rx,Ry,S')
        signature_fields={name:field(c,signature[name],'owner_signature_'+name)
                          for name in ('Rx','Ry','S')}
    else:
        if set(signature)!={'R','S'}:raise ValueError('Expected private Ed25519 encoded R and S')
        signature_limbs={}
        for name in ('R','S'):
            value=integer(signature[name],1<<256)
            limbs=[]
            for i in range(2):
                limb=c.wire((value>>(128*i))&((1<<128)-1),f'owner_signature_{name}_{i}')
                bits(c,limb,128)
                limbs.append(limb)
            signature_limbs[name]=tuple(limbs)
    c.mark('payment_private_owner_signature',before)
    return {'auth_digest':auth,'owner_limbs':owner,'owner_coords':coords,
            'owner_fields':owner_fields,'owner_signature':private['owner_signature'],
            'signature_limbs':signature_limbs,'signature_fields':signature_fields,
            'public_order':names,'public_values':values}
