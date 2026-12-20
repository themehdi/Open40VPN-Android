// SPDX-License-Identifier: GPL-3.0-or-later
import com.android.apksig.ApkSigner;
import com.android.apksig.ApkVerifier;
import java.io.Console;
import java.nio.file.*;
import java.security.*;
import java.security.cert.X509Certificate;
import java.util.*;

public class SignRelease {
    static final String ALIAS = "open40vpn";
    static final Path INPUT = Path.of("Open40VPN-unsigned.apk");
    static final Path OUTPUT = Path.of("Open40VPN-0.1.0.apk");

    static String sha256(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    static void check(boolean condition, String message) {
        if (!condition) throw new IllegalStateException(message);
    }

    public static void main(String[] args) throws Exception {
        Console console = System.console();
        check(console != null, "Run from a local terminal.");
        check(!Files.exists(OUTPUT), "A signed APK already exists. Move it before signing again.");
        String expected = Files.readString(Path.of("unsigned.sha256")).trim();
        check(sha256(Files.readAllBytes(INPUT)).equals(expected), "Unexpected input APK. Stop.");
        Path dir = Path.of(System.getProperty("user.home"), "Open40VPN-signing");
        Path key = dir.resolve("Open40VPN-release.p12");
        console.printf("Private key location: %s%n", key);
        if (!Files.exists(key)) {
            console.printf("First release ONLY. Restore the original key if you signed an earlier release.%n");
            check("CREATE".equals(console.readLine("Type CREATE to make your permanent key: ")), "Cancelled.");
            Files.createDirectories(dir);
            boolean windows = System.getProperty("os.name").startsWith("Windows");
            Path keytool = Path.of(System.getProperty("java.home"), "bin", windows ? "keytool.exe" : "keytool");
            console.printf("Use a unique, long password from your password manager. Enter it twice.%n");
            int result = new ProcessBuilder(keytool.toString(), "-genkeypair", "-storetype", "PKCS12",
                "-keystore", key.toString(), "-alias", ALIAS, "-keyalg", "RSA", "-keysize", "4096",
                "-sigalg", "SHA256withRSA", "-validity", "12000", "-dname", "CN=Open40VPN")
                .inheritIO().start().waitFor();
            check(result == 0, "Key generation failed.");
        }
        KeyStore store = KeyStore.getInstance("PKCS12");
        char[] password = console.readPassword("Signing password (same password): ");
        check(password != null, "Cancelled.");
        PrivateKey privateKey;
        try (var in = Files.newInputStream(key)) {
            store.load(in, password);
            privateKey = (PrivateKey)store.getKey(ALIAS, password);
        } finally {
            Arrays.fill(password, '\0');
        }
        var cert = (X509Certificate)store.getCertificate(ALIAS);
        cert.checkValidity();
        check(cert.getPublicKey() instanceof java.security.interfaces.RSAPublicKey rsa &&
            rsa.getModulus().bitLength() >= 2048, "Expected RSA certificate.");
        var signer = new ApkSigner.SignerConfig.Builder(ALIAS, privateKey, List.of(cert)).build();
        Path temp = Files.createTempFile(Path.of("."), "signing-", ".tmp");
        try {
            new ApkSigner.Builder(List.of(signer)).setInputApk(INPUT.toFile()).setOutputApk(temp.toFile())
                .setV1SigningEnabled(false).setV2SigningEnabled(true).setV3SigningEnabled(true)
                .setV4SigningEnabled(false).setDebuggableApkPermitted(false).build().sign();
            var verified = new ApkVerifier.Builder(temp.toFile()).build().verify();
            check(verified.isVerified() && verified.isVerifiedUsingV3Scheme()
                && verified.getSignerCertificates().equals(List.of(cert)), "Signature verification failed.");
            String fingerprint = sha256(cert.getEncoded());
            String hash = sha256(Files.readAllBytes(temp));
            Files.writeString(Path.of("certificate-sha256.txt"), fingerprint + "\n");
            Files.writeString(Path.of(OUTPUT + ".sha256"), hash + "  " + OUTPUT + "\n");
            Files.move(temp, OUTPUT);
            console.printf("VERIFIED %s%nCertificate SHA-256: %s%nAPK SHA-256: %s%n", OUTPUT, fingerprint, hash);
            console.printf("Back up your .p12 offline. Never share the .p12 or its password.%n");
        } finally {
            Files.deleteIfExists(temp);
        }
    }
}
