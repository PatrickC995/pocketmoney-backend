package com.chorechallenge.pocketmoney_backend.auth;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.web.bind.annotation.*;

import java.time.Clock;
import java.time.Duration;
import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class SessionTokenController {

    private final SessionTokenService sessionTokens;
    private final CookieCsrfTokenRepository csrfTokens;
    private final Clock clock;
    private final boolean secureCookie;

    public SessionTokenController(
            SessionTokenService sessionTokens,
            CookieCsrfTokenRepository csrfTokens,
            Clock clock,
            @Value("${app.auth.cookie-secure:true}")
            boolean secureCookie
    ) {
        this.sessionTokens = sessionTokens;
        this.csrfTokens = csrfTokens;
        this.clock = clock;
        this.secureCookie = secureCookie;
    }

    @PostMapping("/refresh")
    public ResponseEntity<?> refresh(
            @CookieValue(
                    name = "refresh_token",
                    required = false
            )
            String refreshSecret,
            HttpServletRequest request,
            HttpServletResponse response
    ) {
        // The transaction finishes before this call returns.
        var result = sessionTokens.refresh(refreshSecret);

        if (result.isEmpty()) {
            csrfTokens.saveToken(null, request, response);

            return ResponseEntity
                    .status(HttpStatus.UNAUTHORIZED)
                    .cacheControl(CacheControl.noStore())
                    .header(
                            HttpHeaders.SET_COOKIE,
                            refreshCookie("", 0).toString()
                    )
                    .body(new AuthExceptionHandler.ApiError(
                            "INVALID_REFRESH_TOKEN",
                            "Your session is no longer valid. Sign in again",
                            Map.of()
                    ));
        }

        SignInService.Result refreshed = result.get();

        long remainingSeconds = Math.max(
                0,
                Duration.between(
                        clock.instant(),
                        refreshed.sessionExpiresAt()
                ).getSeconds()
        );

        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .header(
                        HttpHeaders.SET_COOKIE,
                        refreshCookie(
                                refreshed.refreshSecret(),
                                remainingSeconds
                        ).toString()
                )
                .body(refreshed.response());
    }

    @PostMapping("/sign-out")
    public ResponseEntity<Void> signOut(
            @CookieValue(
                    name = "refresh_token",
                    required = false
            )
            String refreshSecret,
            HttpServletRequest request,
            HttpServletResponse response
    ) {
        sessionTokens.signOut(refreshSecret);

        csrfTokens.saveToken(null, request, response);

        return ResponseEntity.noContent()
                .cacheControl(CacheControl.noStore())
                .header(
                        HttpHeaders.SET_COOKIE,
                        refreshCookie("", 0).toString()
                )
                .build();
    }

    private ResponseCookie refreshCookie(
            String value,
            long maxAge
    ) {
        return ResponseCookie
                .from("refresh_token", value)
                .httpOnly(true)
                .secure(secureCookie)
                .path("/api/auth")
                .sameSite("Strict")
                .maxAge(maxAge)
                .build();
    }
}