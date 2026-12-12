# Goose policy for a single local HCP reservation

Experimental local test units only. The native Goose program evaluates a fixed-length checkout request. The Python adapter checks the same bounds, verifies the seller offer, separate buyer checkout and payment approvals, and agent execution signature. Only the wallet callback can sign the exact Flock purchase. Real wallet credentials must never be used.

The signed context covers the Flock genesis, encoded reservation, nonce, buyer, seller, job UUID, caller fingerprint, price, height, deadline, cap, agent identity and recipient key. Flock accepts reservations strictly before the settlement deadline, so the last allowable reservation height is deadline minus one. The policy caps a single order at 125 test units and 32 blocks. It has no daily budget or autonomous spending authority.

Ed25519 and ML-DSA-65 signatures use the pinned Flock Python lab. ML-KEM-768, HKDF-SHA256 and AES-256-GCM protect only the agent signature envelope. There is no native Goose crypto backend, confidentiality for public chain data, A2A endpoint, AP2 wire implementation, external settlement or production wallet. The local demo generates all approvals automatically with temporary keys. Validators enforce the Flock reservation signatures. They do not independently enforce this wallet policy. HCP usage is trusted by the test meter.

Use Flock 7f862831f03036e2cb7b50922476a36245c2447d, HCP 2fc724c36403087117b18484ddac310aa493c960 and the HCP binary pinned in pay_hcp.py. Follow the Flock lab requirements for Python and OpenSSL. Run in this directory with absolute paths in FLOCK, HCP, HCP_BIN and GOOSE_BIN.

~~~bash
export PYTHONPATH="$FLOCK:$FLOCK/experiments/hcp_depin"
export GOOSE_POLICY="$(mktemp -d)/policy"
"$GOOSE_BIN" build policy.goose -o "$GOOSE_POLICY"
python3 -B test_payment.py
python3 -B pay_hcp.py "$HCP" "$HCP_BIN"
~~~

Without GOOSE_POLICY, unit tests substitute a policy response and skip the native rejection test. The integration demo requires the native binary. Never treat a local policy decision alone as payment authorization.
