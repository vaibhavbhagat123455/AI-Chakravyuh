# Presentation evidence verification key

The [Ed25519 public key](evidence-public-key.hex) in this repository verifies the signed real-resource run on this laptop. The key file's SHA-256 is `bfbd151db50ff8fba66a818b83c444ff107db05d136992fb5b7af14f295a79c4`.

The eight-check run `3f3d44c97de44895aef93ea473323b3c` was independently verified against this repository key. Its signed bundle SHA-256 is `6748105f9b9a7536a3335a12276ee74631b65af94ff7b97921ea016e7a1f428a`; its signed results SHA-256 is `9347f801210eb48ea2ddbc9be0929c19bae23b165523a57c9cae7687ed9f3839`. The verifier confirmed 111 audit events. The run files stay outside Git because the audit belongs to this laptop and may contain operational metadata.

For a presentation, obtain a reviewed Git commit ID through an independent channel, then compare its `docs/evidence-public-key.hex` with the local copy before verifying the run. The repository owner can change future commits and force-push history; a key committed here is a useful pin, not an immutable transparency log or proof of the owner's identity. [NIST FIPS 186-5](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf) requires verifiers to obtain the public key through a trusted channel and protect it against substitution.
