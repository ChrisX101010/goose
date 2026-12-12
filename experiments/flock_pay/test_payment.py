from budget import Budget
import os
import struct
import tempfile
import unittest
import uuid
from pathlib import Path
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from adapter import H, authorize, native, request, seal
from depin import Deal, Wallet
from journal import Ledger, Signers, config

BINARY = os.environ.get('GOOSE_POLICY')


class Payment(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)
        b, s, a, meter = [Wallet() for _ in range(4)]
        self.a, self.b, self.s = a, b, s
        self.k = MLKEM768PrivateKey.generate()
        validators = [Wallet() for _ in range(4)]
        self.ledger = Ledger(self.path/'ledger', config(b.pub, meter.pub, validators))
        self.signers = Signers(self.path/'signers', validators)
        self.state = self.ledger.read()
        self.deal = Deal(str(uuid.uuid4()), 'ab'*32, b.pub, s.pub, 125, 5)
        self.budget = Budget.create(self.path/'grant.db', self.state.genesis, b.pub, a.pub, 200)
        self.calls = 0
        self.prepare()

    def prepare(self, cap=125, expiry=4):
        raw = request(self.state, self.deal, self.a.pub, self.k.public_key(), cap, expiry)
        offer = self.s.sign(b'sell', self.state.intent(self.state.quote(self.deal)))
        checkout = self.b.sign(b'checkout-v1', raw)
        message = raw + H(checkout) + H(offer)
        payment = self.b.sign(b'payment-v1', message)
        packet = seal(self.k.public_key(), self.a.sign(b'execute-v1', message + H(payment)), raw)
        def sign(intent):
            self.calls += 1
            return self.b.sign(b'buy', intent)
        self.args = dict(budget=self.budget, state=self.state, deal=self.deal, agent=self.a.pub, recipient=self.k,
                         cap=cap, expiry=expiry, checkout_sig=checkout, payment_sig=payment,
                         encrypted_agent_sig=packet, offer=offer, bid=sign,
                         policy=lambda r: native(BINARY, r) if BINARY else b'ALLOW'+r)

    def deny(self, **overrides):
        with self.assertRaises((ValueError, InvalidSignature, InvalidTag)):
            authorize(**{**self.args, **overrides})
        self.assertEqual(self.calls, 0)

    def test_ambiguous_signer(self):
        def fail(intent):
            raise TimeoutError
        with self.assertRaises(TimeoutError):
            authorize(**dict(self.args, bid=fail))
        self.deny(budget=Budget(self.budget.path))

    def test_revoke(self):
        self.budget.revoke()
        self.deny()

    def test_different_agent(self):
        self.a = Wallet()
        self.prepare()
        self.deny()

    def test_cumulative(self):
        from dataclasses import replace
        authorize(**self.args)
        self.calls = 0
        self.deal = replace(self.deal, job=str(uuid.uuid4()))
        self.prepare()
        self.deny()

    def test_race(self):
        self.args['budget'] = Budget.create(self.path/'race.db', self.state.genesis,
                                            self.b.pub, self.a.pub, 500)
        from concurrent.futures import ThreadPoolExecutor
        def attempt(i):
            try:
                authorize(**self.args)
                return 1
            except ValueError:
                return 0
        with ThreadPoolExecutor(2) as workers:
            self.assertEqual(sum(workers.map(attempt, range(2))), 1)
        self.assertEqual(self.calls, 1)

    def test_reserve_once(self):
        cmd = authorize(**self.args)
        end = self.ledger.append(cmd, self.signers, self.state.tip)
        self.assertEqual(end.bal[self.b.pub.addr], (1,875))
        with self.assertRaises(ValueError):
            self.ledger.append(cmd, self.signers, end.tip)
        self.calls = 0
        self.deny(state=end)

    def test_bad_signatures(self):
        for key in ('offer','checkout_sig','payment_sig'):
            self.deny(**{key:self.args[key][:64]})
        self.deny(agent=Wallet().pub)

    def test_substitution(self):
        from dataclasses import replace
        self.deny(deal=replace(self.deal,price=124))
        self.deny(deal=replace(self.deal,pin='cd'*32))
        self.deny(deal=replace(self.deal,job=str(uuid.uuid4())))
        self.deny(deal=replace(self.deal,seller=Wallet().pub))

    def test_tampering(self):
        x = self.args['encrypted_agent_sig']
        for i in (0,1088,len(x)-1):
            self.deny(encrypted_agent_sig=x[:i]+bytes([x[i]^1])+x[i+1:])
        self.deny(recipient=MLKEM768PrivateKey.generate())

    def test_policy(self):
        self.deny(policy=lambda raw:b'ALLOW')
        for c,e in ((124,4),(126,4),(125,0),(125,5)):
            self.prepare(c,e)
            self.deny()

    @unittest.skipUnless(BINARY, 'native Goose compiler required')
    def test_native_rejection(self):
        for x in [(0,125,0,4,5),(125,124,0,4,5),(125,125,4,4,5),(125,125,0,32,33)]:
            self.assertEqual(native(BINARY,struct.pack('>5Q',*x)+bytes(32)),b'DENY')
        self.assertEqual(native(BINARY,b''),b'DENY')


if __name__ == '__main__':
    unittest.main(verbosity=2)
