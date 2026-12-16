package com.chorechallenge.pocketmoney_backend.auth;

import com.chorechallenge.pocketmoney_backend.auth.dto.SignInResponse;
import com.chorechallenge.pocketmoney_backend.user.User;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;

@Service
public class SessionTokenService {

    private final AuthSessionRepository sessions;
    private final RefreshTokenRepository refreshTokens;
    private final AuthTokenService tokens;
    private final Clock clock;

    public SessionTokenService(
            AuthSessionRepository sessions,
            RefreshTokenRepository refreshTokens,
            AuthTokenService tokens,
            Clock clock
    ) {
        this.sessions = sessions;
        this.refreshTokens = refreshTokens;
        this.tokens = tokens;
        this.clock = clock;
    }

    @Transactional
    public Optional<SignInService.Result> refresh(
            String refreshSecret
    ) {
        if (!hasValidFormat(refreshSecret)) {
            return Optional.empty();
        }

        String hash = tokens.hashRefreshSecret(refreshSecret);

        var sessionId = refreshTokens.findSessionIdByTokenHash(hash);

        if (sessionId.isEmpty()) {
            return Optional.empty();
        }

        AuthSession session = sessions
                .findForUpdate(sessionId.get())
                .orElse(null);

        if (session == null) {
            return Optional.empty();
        }

        // Read after acquiring the session lock.
        RefreshToken currentToken = refreshTokens
                .findByTokenHash(hash)
                .orElse(null);

        if (currentToken == null) {
            return Optional.empty();
        }

        Instant now = clock.instant();

        // A previously consumed token has been presented again.
        if (currentToken.getUsedAt() != null) {
            revokeSession(session, now);

            // Return normally so the revocation transaction commits.
            return Optional.empty();
        }

        User user = session.getUser();

        if (!currentToken.isUsableAt(now)
                || !session.isValidAt(now)
                || !user.isActive()) {
            return Optional.empty();
        }

        Instant issuedAt = now.truncatedTo(ChronoUnit.SECONDS);

        Instant accessExpiresAt = issuedAt.plus(
                Duration.ofMinutes(10)
        );

        // Neither token may extend the session's absolute expiry.
        if (accessExpiresAt.isAfter(session.getExpiresAt())) {
            accessExpiresAt = session.getExpiresAt();
        }

        String replacementSecret = tokens.newRefreshSecret();

        currentToken.markUsed(now);

        refreshTokens.saveAndFlush(
                new RefreshToken(
                        session,
                        tokens.hashRefreshSecret(replacementSecret),
                        session.getExpiresAt()
                )
        );

        String accessToken = tokens.accessToken(
                user.getId(),
                session.getId(),
                issuedAt,
                accessExpiresAt
        );

        long expiresIn = Duration.between(
                issuedAt,
                accessExpiresAt
        ).getSeconds();

        SignInResponse response = new SignInResponse(
                accessToken,
                "Bearer",
                expiresIn,
                new SignInResponse.UserInfo(
                        user.getId(),
                        user.getFamily().getId(),
                        user.getName(),
                        user.getEmail()
                )
        );

        return Optional.of(
                new SignInService.Result(
                        response,
                        replacementSecret,
                        session.getExpiresAt()
                )
        );
    }

    @Transactional
    public void signOut(String refreshSecret) {
        if (!hasValidFormat(refreshSecret)) {
            return;
        }

        String hash = tokens.hashRefreshSecret(refreshSecret);

        var sessionId = refreshTokens.findSessionIdByTokenHash(hash);

        if (sessionId.isEmpty()) {
            return;
        }

        AuthSession session = sessions
                .findForUpdate(sessionId.get())
                .orElse(null);

        if (session == null) {
            return;
        }

        RefreshToken currentToken = refreshTokens
                .findByTokenHash(hash)
                .orElse(null);

        if (currentToken == null) {
            return;
        }

        Instant now = clock.instant();

        // Treat a known used token as replay here too.
        if (currentToken.getUsedAt() != null) {
            revokeSession(session, now);
            return;
        }

        if (currentToken.isUsableAt(now)
                && session.isValidAt(now)) {
            revokeSession(session, now);
        }
    }

    private void revokeSession(
            AuthSession session,
            Instant now
    ) {
        session.revoke(now);

        refreshTokens.revokeForSession(
                session.getId(),
                now
        );
    }

    private boolean hasValidFormat(String secret) {
        // Your existing generator produces 32 random bytes encoded
        // as 43 Base64URL characters without padding.
        return secret != null
                && secret.matches("[A-Za-z0-9_-]{43}");
    }
}