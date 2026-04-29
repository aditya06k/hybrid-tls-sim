# Hybrid TLS 1.3 Simulator (X25519 + ML-KEM-768)

An interactive, academic-grade simulator for a **Post-Quantum Hybrid TLS 1.3 Handshake** combining classical elliptic-curve cryptography (X25519) with post-quantum key encapsulation (ML-KEM-768 / Kyber-768).

## Features

- 🔐 **Real WebCrypto operations** — X25519 ECDH performed natively in the browser
- 🧪 **Simulated ML-KEM-768** — Post-quantum KEM with realistic byte-size outputs
- 🔀 **Hybrid key combination** — Classical + PQ secrets XOR-combined per IETF hybrid TLS drafts
- 📊 **Live benchmarks** — Per-step timing and key-size comparisons
- 🎓 **Academic accuracy** — Aligned with the *SoK: Post-Quantum TLS Handshake* research paper

## How It Works

The simulator walks through 7 steps of a hybrid TLS 1.3 handshake:

1. Client Hello (cipher suite negotiation)
2. Server Hello & certificate exchange
3. Classical key generation (X25519)
4. Post-quantum key generation (ML-KEM-768)
5. Hybrid key exchange & encapsulation
6. Session key derivation (HKDF)
7. Handshake complete — encrypted channel established

## Usage

Simply open `index.html` in any modern browser — no build step or server required.

```bash
# Clone the repo
git clone https://github.com/aditya06k/hybrid-tls-sim.git
cd hybrid-tls-sim

# Open in browser
start index.html   # Windows
open index.html    # macOS
```

## Tech Stack

- Pure HTML5 + Vanilla JavaScript
- [Web Crypto API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API) for real cryptographic operations
- No external dependencies

## Research Reference

This simulator is based on findings from:
> *SoK: Post-Quantum TLS Handshake* — a systematic study of hybrid classical/post-quantum TLS key exchange mechanisms.

## License

MIT
