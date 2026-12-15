package com.chorechallenge.pocketmoney_backend.auth;

import com.chorechallenge.pocketmoney_backend.user.UserRole;

import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.UUID;

@RestController
@RequestMapping("/api/auth")
public class CurrentUserController {

    @GetMapping("/me")
    public ResponseEntity<MeResponse> me(
            @AuthenticationPrincipal CurrentUserPrincipal user
    ) {
        MeResponse response = new MeResponse(
                user.userId(),
                user.name(),
                user.email(),
                user.role(),
                new FamilyInfo(
                        user.familyId(),
                        user.familyName()
                )
        );

        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(response);
    }

    public record MeResponse(
            UUID userId,
            String name,
            String email,
            UserRole role,
            FamilyInfo family
    ) {
    }

    public record FamilyInfo(
            UUID id,
            String name
    ) {
    }
}