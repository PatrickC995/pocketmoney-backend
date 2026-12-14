package com.chorechallenge.pocketmoney_backend.auth.dto;

import java.util.UUID;

public record SignInResponse(
        String accessToken,
        String tokenType,
        long expiresIn,
        UserInfo user
) {
    public record UserInfo(UUID userId, UUID familyId, String name, String email) { }

    @Override
    public String toString() {
        return "SignInResponse[redacted]";
    }
}
