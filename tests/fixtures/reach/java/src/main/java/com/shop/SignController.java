package com.shop;

import org.springframework.web.bind.annotation.GetMapping;

public class SignController {
    private final Signer signer = new Signer();

    @GetMapping("/sign")
    public String sign() {
        return signer.signPayload("x");
    }
}
