package com.shop;

import java.security.KeyPairGenerator;
import java.security.MessageDigest;

class Signer {
    String signPayload(String p) {
        return newKey();
    }

    private String newKey() {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); // expect: rsa-keygen  reach: handler
            return g.getAlgorithm();
        } catch (Exception e) {
            return "";
        }
    }

    private byte[] legacy(byte[] d) throws Exception {
        return MessageDigest.getInstance("MD5").digest(d); // expect: weak-hash  reach: unreachable
    }
}
