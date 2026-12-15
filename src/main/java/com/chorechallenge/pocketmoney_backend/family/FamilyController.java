package com.chorechallenge.pocketmoney_backend.family;

import com.chorechallenge.pocketmoney_backend.auth.CurrentUserPrincipal;

import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.UUID;

@RestController
@RequestMapping("/api/families")
public class FamilyController {

    @GetMapping("/{familyId}")
    public FamilyResponse getFamily(
            @PathVariable UUID familyId,
            @AuthenticationPrincipal CurrentUserPrincipal user
    ) {
        if (!user.familyId().equals(familyId)) {
            throw new AccessDeniedException(
                    "You cannot access this family"
            );
        }

        return new FamilyResponse(
                user.familyId(),
                user.familyName()
        );
    }

    public record FamilyResponse(
            UUID id,
            String name
    ) {
    }
}