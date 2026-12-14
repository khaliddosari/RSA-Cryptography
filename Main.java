import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

public class Main {

    static final OAEPParameterSpec OAEP = new OAEPParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

    public static void main(String[] args) throws Exception {
        System.out.println("=== 1. Key generation ===");
        KeyPair alice = generateKeyPair();
        KeyPair bob = generateKeyPair();
        printPublicKey("Alice", alice);
        printPublicKey("Bob", bob);
        System.out.println("Private exponent d is not printed. It is the secret number with");
        System.out.println("e * d = 1 (mod lcm(p-1, q-1)), so only the key owner can decrypt and sign.");

        System.out.println();
        System.out.println("=== 2. Encryption (Alice -> Bob) ===");
        String message = "Hello Bob, this is Alice. Meet me at 10 AM.";
        byte[] ciphertext = encrypt(message.getBytes(StandardCharsets.UTF_8), bob.getPublic());
        String recovered = new String(decrypt(ciphertext, bob.getPrivate()), StandardCharsets.UTF_8);
        System.out.println("Plaintext:  " + message);
        System.out.println("Ciphertext (Base64): " + Base64.getEncoder().encodeToString(ciphertext));
        System.out.println("Decrypted by Bob: " + recovered);
        System.out.println("Match: " + message.equals(recovered));

        System.out.println();
        System.out.println("=== 3. Digital signature (Alice signs) ===");
        String contract = "I, Alice, agree to pay Bob 100 SAR.";
        byte[] signature = sign(contract.getBytes(StandardCharsets.UTF_8), alice.getPrivate());
        System.out.println("Message:   " + contract);
        System.out.println("Signature (Base64): " + Base64.getEncoder().encodeToString(signature));
        System.out.println("Verified with Alice's public key: "
                + verify(contract.getBytes(StandardCharsets.UTF_8), signature, alice.getPublic()));

        System.out.println();
        System.out.println("=== 4. RSA-OAEP size limit ===");
        for (int size : new int[] {100, 190, 191}) {
            byte[] data = "A".repeat(size).getBytes(StandardCharsets.US_ASCII);
            try {
                byte[] back = decrypt(encrypt(data, bob.getPublic()), bob.getPrivate());
                System.out.println(size + " bytes: OK, decrypted correctly = " + Arrays.equals(data, back));
            } catch (Exception e) {
                System.out.println(size + " bytes: FAILED (" + e.getClass().getSimpleName() + ": " + e.getMessage() + ")");
            }
        }
        System.out.println("Max = k - 2h - 2 = 256 - 2*32 - 2 = 190 bytes");
        System.out.println("(k = 256-byte modulus, h = 32-byte SHA-256 hash).");

        System.out.println();
        System.out.println("=== 5. Security tests ===");
        String secret = "Top secret for Bob only";
        byte[] secretCt = encrypt(secret.getBytes(StandardCharsets.UTF_8), bob.getPublic());

        boolean test1 = secret.equals(new String(decrypt(secretCt, bob.getPrivate()), StandardCharsets.UTF_8));
        report(1, "Correct private key (Bob) decrypts", test1);

        boolean test2;
        try {
            decrypt(secretCt, alice.getPrivate());
            test2 = false;
        } catch (GeneralSecurityException e) {
            test2 = true;
            System.out.println("   Alice's key was rejected: " + e.getClass().getSimpleName());
        }
        report(2, "Wrong private key (Alice) fails", test2);

        boolean test3 = verify(contract.getBytes(StandardCharsets.UTF_8), signature, alice.getPublic());
        report(3, "Original signature verifies", test3);

        String tampered = "I, Alice, agree to pay Bob 900 SAR.";
        boolean test4 = !verify(tampered.getBytes(StandardCharsets.UTF_8), signature, alice.getPublic());
        System.out.println("   Tampered message: " + tampered);
        report(4, "Modified message fails verification", test4);

        byte[] ct1 = encrypt(secret.getBytes(StandardCharsets.UTF_8), bob.getPublic());
        byte[] ct2 = encrypt(secret.getBytes(StandardCharsets.UTF_8), bob.getPublic());
        boolean different = !Arrays.equals(ct1, ct2);
        boolean bothDecrypt = secret.equals(new String(decrypt(ct1, bob.getPrivate()), StandardCharsets.UTF_8))
                && secret.equals(new String(decrypt(ct2, bob.getPrivate()), StandardCharsets.UTF_8));
        System.out.println("   Ciphertext 1: " + Base64.getEncoder().encodeToString(ct1).substring(0, 40) + "...");
        System.out.println("   Ciphertext 2: " + Base64.getEncoder().encodeToString(ct2).substring(0, 40) + "...");
        report(5, "Repeated encryption differs and both decrypt", different && bothDecrypt);
    }

    static KeyPair generateKeyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    static void printPublicKey(String name, KeyPair pair) {
        RSAPublicKey key = (RSAPublicKey) pair.getPublic();
        System.out.println(name + "'s public key:");
        System.out.println("  n (" + key.getModulus().bitLength() + " bits) = " + key.getModulus());
        System.out.println("  e = " + key.getPublicExponent());
    }

    static byte[] encrypt(byte[] data, PublicKey key) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key, OAEP);
        return cipher.doFinal(data);
    }

    static byte[] decrypt(byte[] data, PrivateKey key) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        cipher.init(Cipher.DECRYPT_MODE, key, OAEP);
        return cipher.doFinal(data);
    }

    static byte[] sign(byte[] data, PrivateKey key) throws Exception {
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(key);
        signer.update(data);
        return signer.sign();
    }

    static boolean verify(byte[] data, byte[] signature, PublicKey key) throws Exception {
        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(key);
        verifier.update(data);
        return verifier.verify(signature);
    }

    static void report(int number, String name, boolean passed) {
        System.out.println("Test " + number + ": " + name + " -> " + (passed ? "PASS" : "FAIL"));
    }
}
