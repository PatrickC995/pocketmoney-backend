package com.chorechallenge.pocketmoney_backend.auth.dto;

import java.util.UUID;

public record SignUpResponse(
        UUID userId,
        UUID familyId,
        String name,
        String email
) {
}