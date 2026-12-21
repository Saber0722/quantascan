package com.acme.ledger;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class LedgerController {

    @PostMapping("/ledger/sign")
    public byte[] sign(@RequestBody byte[] entry) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(256);
        KeyPair kp = gen.generateKeyPair();
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(kp.getPrivate());
        s.update(entry);
        return s.sign();
    }

    @PostMapping("/ledger/handshake")
    public byte[] handshake(@RequestBody byte[] peer) throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        return peer;
    }

    private byte[] archive(byte[] data) throws Exception {
        Cipher c = Cipher.getInstance("DES/ECB/PKCS5Padding");
        return data;
    }
}
