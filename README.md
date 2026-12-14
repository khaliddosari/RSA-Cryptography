# RSA Cryptography (CS1472 Group Project)

A single Java program that shows RSA-2048 key generation, RSA-OAEP encryption, SHA256withRSA digital signatures, the OAEP message size limit, and five security tests, using Alice and Bob as the two users.

## Requirements

- JDK 17 or 21
- No external libraries (only the built-in `java.security` and `javax.crypto` packages)

## How to run

From the folder that contains `Main.java`:

```
javac Main.java
java Main
```

On JDK 17 or newer you can also skip the compile step:

```
java Main.java
```

## What the program prints

1. Alice's and Bob's public keys (`n` and `e`). The private exponent `d` is explained but never printed.
2. A message from Alice encrypted with Bob's public key, shown in Base64, then decrypted by Bob.
3. A message signed by Alice and verified with her public key.
4. Encryption of 100, 190 and 191 byte messages. The 191 byte message fails because the OAEP limit is 190 bytes.
5. Five security tests, each marked PASS or FAIL.

New keys are generated on every run, so keys, ciphertexts and signatures change each time. The PASS results stay the same. All keys are disposable and are never saved to disk.
