package com.chorechallenge.pocketmoney_backend.auth;

import com.chorechallenge.pocketmoney_backend.user.UserRole;

import java.security.Principal;
import java.util.UUID;

public record CurrentUserPrincipal(
        UUID userId,
        UUID sessionId,
        UUID familyId,
        String familyName,
        String name,
        String email,
        UserRole role
) implements Principal {

    @Override
    public String getName() {
        return userId.toString();
    }
}