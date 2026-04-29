# Hybrid Post-Quantum TLS 1.3 Handshake Simulator

**[Live Demo Available Here](https://aditya06k.github.io/hybrid-tls-sim/)**

An interactive, academic-grade simulation environment designed to demonstrate the next evolution of secure internet communications: the Post-Quantum Hybrid TLS 1.3 Handshake. By combining classical elliptic-curve cryptography (X25519) with lattice-based post-quantum key encapsulation (ML-KEM-768, formerly Kyber-768), this simulator provides a tangible, step-by-step visualization of cryptographic resilience against future quantum threats.

## Research Foundation

This simulator is directly inspired by and built upon the foundational research presented in:
**"SoK: Post-Quantum TLS Handshake"**
Read the full paper: [https://cic.iacr.org/p/1/2/6](https://cic.iacr.org/p/1/2/6)

The architecture meticulously follows the paper's insights into hybrid key exchange mechanisms, ensuring an accurate representation of how state-of-the-art post-quantum standards integrate into the existing TLS 1.3 framework without compromising performance or security.

## The Threat of "Store Now, Decrypt Later"

As quantum computing advances towards cryptographically relevant capabilities, classical public-key infrastructure (like RSA and standard ECC) faces an existential threat from Shor's algorithm. Adversaries are currently harvesting encrypted data traffic ("Store Now") with the intent to decrypt it once quantum computers mature ("Decrypt Later"). 

Hybrid TLS is the industry's definitive countermeasure. By fusing a classical algorithm (proven against classical attacks) with a post-quantum algorithm (designed to resist quantum attacks), we secure today's data against tomorrow's quantum adversaries.

## The Seven Stages of the Hybrid Handshake

This simulator allows users to step through the cryptographic progression of a hybrid TLS connection. The process is broken down into seven distinct phases:

### 1. Client Hello (Cipher Suite Negotiation)
The handshake initiates with the client signaling its supported cryptographic algorithms to the server. In a hybrid context, the client expresses support for composite algorithms (e.g., combining X25519 for ECDH and ML-KEM-768 for KEM).

### 2. Server Hello & Certificate Exchange
The server responds, confirming the selected hybrid cipher suite. It then transmits its digital certificate to authenticate its identity to the client, ensuring the connection is established with the legitimate entity.

### 3. Classical Key Generation (X25519)
The first half of the hybrid defense mechanism. Both client and server generate classical ephemeral key pairs using the X25519 elliptic curve. This step relies on the Web Crypto API to perform mathematically rigorous ECDH operations, providing a baseline of proven security.

### 4. Post-Quantum Key Generation (ML-KEM-768)
The second half of the hybrid defense. The simulator generates key pairs for the lattice-based ML-KEM-768 algorithm. This mechanism relies on the hardness of the Module Learning with Errors (MLWE) problem, which is currently believed to be intractable even for large-scale quantum computers.

### 5. Hybrid Key Exchange & Encapsulation
The core of the hybrid protocol. The classical public keys are exchanged, and simultaneously, the post-quantum public key is used to encapsulate a shared secret. The client encapsulates a symmetric secret using the server's ML-KEM public key, ensuring only the server's private key can decapsulate it.

### 6. Session Key Derivation (HKDF)
With both the classical shared secret (from X25519) and the post-quantum shared secret (from ML-KEM-768) securely established, the protocol utilizes an HMAC-based Extract-and-Expand Key Derivation Function (HKDF). The secrets are cryptographically combined (typically via concatenation and hashing) to derive the final, unified master symmetric session key.

### 7. Encrypted Channel Established
The handshake concludes. The derived master session key is now used to initialize symmetric encryption (e.g., AES-GCM or ChaCha20-Poly1305). All subsequent application data transmitted between the client and server is strictly protected by this quantum-resistant secure channel.

## Technical Implementation

- **Architecture**: Single-file, zero-dependency environment.
- **Technologies**: Pure HTML5 and Vanilla JavaScript.
- **Cryptography**: Native Web Crypto API utilized for classical operations; precise, realistic byte-size mockups utilized for post-quantum elements to accurately reflect overhead and timing.
- **Analytics**: Live performance benchmarking, capturing per-step execution timing and cryptographic payload sizes to illustrate the impact of PQ integration.

## Usage

The simulator is designed for immediate execution without the need for complex build pipelines or local servers.

```bash
# Clone the repository
git clone https://github.com/aditya06k/hybrid-tls-sim.git
cd hybrid-tls-sim

# Execute in your preferred browser
start index.html   # Windows
open index.html    # macOS
```

## License

MIT License
