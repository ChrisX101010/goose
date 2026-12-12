"""Offline Goose/Flock experiment. No real payment rails or AP2 wire support."""
import os
from pathlib import Path
import struct
import subprocess
import tempfile

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from depin import H, require
from journal import reserve

TAG = b'goose-flock/checkout/v1/'
MAX = 125


def request(state, deal, agent, kem, cap, expiry):
    intent = state.intent(state.quote(deal))
    require(all(type(v) is int and 0 <= v < 2**64 for v in (state.height, cap, expiry)))
    digest = H(TAG + agent.addr + H(kem.public_bytes_raw()) + intent)
    return struct.pack('>5Q', deal.price, cap, state.height, expiry, deal.deadline) + digest


def native(binary, raw):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        (root / 'request.bin').write_bytes(raw)
        subprocess.run([str(Path(binary).resolve(strict=True))], cwd=root, timeout=10, check=True)
        return (root / 'decision.bin').read_bytes()


def cipher(secret, encapsulation, context):
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=H(encapsulation),
               info=TAG + H(context)).derive(secret)
    return AESGCM(key)


def seal(kem, body, context):
    require(len(body) == 3373 and len(context) == 72)
    secret, ct = kem.encapsulate()
    nonce = os.urandom(12)
    return ct + nonce + cipher(secret, ct, context).encrypt(nonce, body, context)


def unseal(private, packet, context):
    require(type(packet) is bytes and len(packet) == 1088 + 12 + 3373 + 16)
    ct = packet[:1088]
    return cipher(private.decapsulate(ct), ct, context).decrypt(
        packet[1088:1100], packet[1100:], context)


def authorize(state, deal, agent, recipient, cap, expiry, checkout_sig, payment_sig,
              encrypted_agent_sig, offer, bid, policy, budget):
    """Verify against trusted keys and a signed, exact job. No signing keys for funds."""
    raw = request(state, deal, agent, recipient.public_key(), cap, expiry)
    require(len({agent.addr, deal.buyer.addr, deal.seller.addr, state.meter.addr}) == 4)
    require(0 < deal.price <= cap <= MAX and state.height < expiry == deal.deadline - 1
            and deal.deadline - state.height <= 32 and deal.job not in state.orders)
    intent = state.intent(state.quote(deal))
    deal.seller.verify(b'sell', intent, offer)
    deal.buyer.verify(b'checkout-v1', raw, checkout_sig)
    approval = raw + H(checkout_sig) + H(offer)
    deal.buyer.verify(b'payment-v1', approval, payment_sig)
    agent.verify(b'execute-v1', approval + H(payment_sig),
                 unseal(recipient, encrypted_agent_sig, raw))
    require(policy(raw) == b'ALLOW' + raw)
    # Ambiguous failures retain the hold. Never retry signing automatically.
    budget.hold(state, deal, agent)
    # Wallet callback receives only the exact approved bytes.
    signature = bid(intent)
    deal.buyer.verify(b'buy', intent, signature)
    return reserve(deal, signature, offer)
