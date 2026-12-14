package com.chorechallenge.pocketmoney_backend.auth.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record SignInRequest(
        @NotBlank @Email @Size(max = 254) String email,
        @NotBlank @Size(max = 128) String password
) {
    @Override
    public String toString() {
        return "SignInRequest[redacted]";
    }
}
