package com.chorechallenge.pocketmoney_backend.auth;

import com.chorechallenge.pocketmoney_backend.auth.dto.SignInRequest;
import com.chorechallenge.pocketmoney_backend.auth.dto.SignInResponse;
import com.chorechallenge.pocketmoney_backend.auth.dto.SignUpRequest;
import com.chorechallenge.pocketmoney_backend.auth.dto.SignUpResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.*;
import com.chorechallenge.pocketmoney_backend.config.SpaCsrfTokenRequestHandler;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;

import java.time.Clock;
import java.time.Duration;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthService authService;

    private final SignInService signInService;
    private final FailedSignInLimiter signInLimiter;
    private final Clock clock;
    private final boolean secureRefreshCookie;
    private final CookieCsrfTokenRepository csrfTokenRepository;

    public AuthController(
            AuthService authService,
            SignInService signInService,
            FailedSignInLimiter signInLimiter,
            Clock clock,
            @Value("${app.auth.cookie-secure:true}")
            boolean secureRefreshCookie,
            CookieCsrfTokenRepository csrfTokenRepository
    ) {
        this.authService = authService;
        this.signInService = signInService;
        this.signInLimiter = signInLimiter;
        this.clock = clock;
        this.secureRefreshCookie = secureRefreshCookie;
        this.csrfTokenRepository = csrfTokenRepository;
    }
    @PostMapping("/sign-in")
    public ResponseEntity<SignInResponse> signIn(
            @Valid @RequestBody SignInRequest request,
            HttpServletRequest servletRequest,
            HttpServletResponse servletResponse
    ) {
        SignInService.Result result = signInLimiter.attempt(
                servletRequest.getRemoteAddr(),
                () -> signInService.signIn(request)
        );

        long remainingSeconds = Math.max(
                0,
                Duration.between(
                        clock.instant(),
                        result.sessionExpiresAt()
                ).getSeconds()
        );

        ResponseCookie cookie = ResponseCookie
                .from("refresh_token", result.refreshSecret())
                .httpOnly(true)
                .secure(secureRefreshCookie)
                .path("/api/auth")
                .sameSite("Strict")
                .maxAge(remainingSeconds)
                .build();

        // Our custom controller must explicitly clear the old CSRF token.
        csrfTokenRepository.saveToken(
                null,
                servletRequest,
                servletResponse
        );

        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .header(HttpHeaders.SET_COOKIE, cookie.toString())
                .body(result.response());
    }

    @GetMapping("/csrf")
    public ResponseEntity<CsrfResponse> csrf(
            @RequestAttribute(
                    SpaCsrfTokenRequestHandler.RAW_TOKEN_ATTRIBUTE
            )
            CsrfToken csrfToken
    ) {
        CsrfResponse response = new CsrfResponse(
                csrfToken.getHeaderName(),
                csrfToken.getToken()
        );

        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(response);
    }
    @PostMapping("/sign-up")
    public ResponseEntity<SignUpResponse> signUp(
            @Valid @RequestBody SignUpRequest request
    ) {
        SignUpResponse response = authService.signUp(request);

        return ResponseEntity
                .status(HttpStatus.CREATED)
                .body(response);
    }

    public record CsrfResponse(
            String headerName,
            String token
    ) {
    }
}
