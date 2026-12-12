from budget import Budget
import journal
from journal import Ledger, config, settle
from adapter import authorize, native, seal, request, H
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
import os
import subprocess
from contextlib import ExitStack
from nodes import Node, distributed
from depin import Wallet,Deal,require,canonical
import hashlib, json, shutil, sys, tempfile, uuid
from pathlib import Path
sys.path.insert(0,str(Path(sys.argv[1]).resolve()/'tools'))
import test_hcp_usb_integration as h
hcp=str(Path(sys.argv[2]).resolve())
if hashlib.sha256(Path(hcp).read_bytes()).hexdigest()!='3b53562579d3e6ba25f3ab4c471ec34be3c1e88ba6a96ac83effd5d52733bfda':
    raise ValueError('Unexpected HCP binary')
with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
    d=Path(tmp)
    h.make_fixtures(shutil.which('openssl'),d,h.load_probe().SERVER_NAME)
    job=str(uuid.uuid4())
    pin=hashlib.sha256((d/'caller.der').read_bytes()).hexdigest()
    b,s,m=Wallet(),Wallet(),Wallet()
    validators=[stack.enter_context(Node(d,i)) for i in range(4)]
    cfg=config(b.pub,m.pub,validators)
    (d/'network.json').write_bytes(cfg)
    store=Ledger(d/'blocks.db',cfg)
    for node in validators:
        node.send(cfg.hex())
    lab=store.read()
    deal=Deal(job,pin,b.pub,s.pub,125,5)
    intent=lab.intent(lab.quote(deal))
    agent = Wallet()
    recipient = MLKEM768PrivateKey.generate()
    raw = request(lab, deal, agent.pub, recipient.public_key(), 125, 4)
    offer = s.sign(b'sell', intent)
    checkout = b.sign(b'checkout-v1', raw)
    message = raw + H(checkout) + H(offer)
    payment = b.sign(b'payment-v1', message)
    packet = seal(recipient.public_key(), agent.sign(b'execute-v1', message + H(payment)), raw)
    order = authorize(lab, deal, agent.pub, recipient, 125, 4, checkout, payment,
                      packet, offer, lambda tx: b.sign(b'buy', tx),
                      lambda r: native(os.environ['GOOSE_POLICY'], r),
                      Budget.create(d/'limit.db', lab.genesis, b.pub, agent.pub, 125))
    lab=store.append(order, distributed(validators,order),lab.tip)
    require(lab.bal[b.pub.addr]==(1,875))
    with h.active_receiver(hcp,d) as address:
        args=['--state','node.sqlite']
        h.check_request(hcp,d,address,job,'denied')
        h.run(d,[hcp,'agent','enroll',*args,'--peer-cert','caller.der','--allow-compute'])
        h.check_request(hcp,d,address,job,'queued')
        result=h.run(d,[hcp,'agent','work',*args,'--compute'])
        require(b"HCP_AGENT_WORK=completed" in result and job.encode() in result)
        report=json.loads(h.run(d,[hcp,'agent','usage',*args]))
        h.run(d,[hcp,'agent','revoke',*args,'--peer-cert','caller.der'])
        h.check_request(hcp,d,address,job,'denied')
    msg=lab.receipt(job,report)
    att=m.sign(b'meter',msg)
    ack=b.sign(b'accept',msg)
    cmd=settle(job,report,att,ack)
    sign=distributed(validators[:3],cmd)
    lab=store.append(cmd,sign,lab.tip)
    require(lab.bal[s.pub.addr]==(0,125))
    before=lab.tip
    try:
        Ledger(store.path,cfg).append(cmd,sign,before)
    except ValueError:
        require(lab.tip==before and lab.height==2)
    else:
        raise RuntimeError('double payment')
    subprocess.run([sys.executable,'-B',str(Path(journal.__file__).with_name('audit.py')),str(store.path),
                    str(d/'network.json'),before.hex()],check=True,timeout=20)
    print(canonical(dict(scope='local HCP QUIC + journaled Flock test units',blocks=lab.height,signers=[4,3],
        buyer=lab.bal[b.pub.addr][1],seller=lab.bal[s.pub.addr][1],duplicate_rejected=True,
        receipt_hash=hashlib.sha256(msg).hexdigest(),tip=lab.tip.hex())).decode())
