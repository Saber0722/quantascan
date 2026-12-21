package com.example.payments;

import com.auth0.jwt.algorithms.Algorithm;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.NamedParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.KeyGenerator;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.apache.commons.codec.digest.DigestUtils;
import org.bouncycastle.crypto.agreement.ECDHBasicAgreement;
import org.bouncycastle.crypto.engines.RSAEngine;
import org.bouncycastle.crypto.signers.Ed25519Signer;

/** Fixture. Mentions Cipher.getInstance("RC4") in Javadoc only: not reported. */
public class PaymentCrypto {

    private static final String TRANSFORM = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final String SAFE_TRANSFORM = "AES/GCM/NoPadding";

    void keyPairs() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA"); // expect: rsa-keygen
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC"); // expect: ec-keygen
        KeyPairGenerator dsa = KeyPairGenerator.getInstance("DSA"); // expect: dsa-signature
        KeyPairGenerator xdh = KeyPairGenerator.getInstance("X25519"); // expect: xdh-key-agreement
        KeyPairGenerator ed = KeyPairGenerator.getInstance("Ed25519"); // expect: eddsa-signature
        KeyFactory kf = KeyFactory.getInstance("RSA"); // expect: rsa-keygen
        KeyPairGenerator pq = KeyPairGenerator.getInstance("ML-KEM-768");
        Object spec = NamedParameterSpec.X25519; // expect: xdh-key-agreement
    }

    void signatures() throws Exception {
        Signature a = Signature.getInstance("SHA256withRSA"); // expect: rsa-signature
        Signature b = Signature.getInstance("SHA384withECDSA"); // expect: ecdsa-signature
        Signature c = Signature.getInstance("SHA256withDSA"); // expect: dsa-signature
        Signature d = Signature.getInstance("RSASSA-PSS"); // expect: rsa-signature
        Signature e = Signature.getInstance("ML-DSA-65");
    }

    void ciphersAndAgreement() throws Exception {
        Cipher rsa = Cipher.getInstance(TRANSFORM); // expect: rsa-encryption
        String local = "DESede/CBC/PKCS5Padding";
        Cipher tdes = Cipher.getInstance(local); // expect: weak-symmetric
        Cipher aes = Cipher.getInstance(SAFE_TRANSFORM);
        Cipher rc4 = Cipher.getInstance("RC4"); // expect: weak-symmetric
        KeyAgreement ecdh = KeyAgreement.getInstance("ECDH"); // expect: ecdh-key-agreement
        KeyAgreement dh = KeyAgreement.getInstance("DH"); // expect: dh-key-agreement
        SecretKeySpec des = new SecretKeySpec(new byte[8], "DES"); // expect: weak-symmetric
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(128); // expect: aes-128
    }

    void hashes() throws Exception {
        MessageDigest md5 = MessageDigest.getInstance("MD5"); // expect: weak-hash
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1"); // expect: weak-hash
        MessageDigest ok = MessageDigest.getInstance("SHA-256");
        String hex = DigestUtils.md5Hex("x"); // expect: weak-hash
    }

    void bouncyCastle() {
        RSAEngine engine = new RSAEngine(); // expect: rsa-encryption
        ECDHBasicAgreement agree = new ECDHBasicAgreement(); // expect: ecdh-key-agreement
        Ed25519Signer signer = new Ed25519Signer(); // expect: eddsa-signature
    }

    String tokens(java.security.Key key) {
        Algorithm a = Algorithm.RSA256(null, null); // expect: jwt-classical-alg
        String hs = Jwts.builder().signWith(key, SignatureAlgorithm.HS256).compact();
        return Jwts.builder().signWith(key, SignatureAlgorithm.ES384).compact(); // expect: jwt-classical-alg
    }

    void tls(SSLSocket socket) throws Exception {
        SSLContext old = SSLContext.getInstance("TLSv1.1"); // expect: tls-legacy-version
        SSLContext ok = SSLContext.getInstance("TLSv1.3");
        socket.setEnabledProtocols(new String[] {"TLSv1", "TLSv1.2"}); // expect: tls-legacy-version
    }
}
