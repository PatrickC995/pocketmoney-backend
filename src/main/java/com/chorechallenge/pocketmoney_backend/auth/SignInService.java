package com.chorechallenge.pocketmoney_backend.auth;

import com.chorechallenge.pocketmoney_backend.auth.dto.SignInRequest;
import com.chorechallenge.pocketmoney_backend.auth.dto.SignInResponse;
import com.chorechallenge.pocketmoney_backend.user.User;
import com.chorechallenge.pocketmoney_backend.user.UserRepository;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Locale;
import java.util.UUID;

@Service
public class SignInService {
    private final UserRepository users;
    private final AuthSessionRepository sessions;
    private final RefreshTokenRepository refreshTokens;
    private final PasswordEncoder passwords;
    private final AuthTokenService tokens;
    private final Clock clock;
    private final String dummyPasswordHash;

    public SignInService(UserRepository users, AuthSessionRepository sessions,
                         RefreshTokenRepository refreshTokens, PasswordEncoder passwords,
                         AuthTokenService tokens, Clock clock) {
        this.users = users;
        this.sessions = sessions;
        this.refreshTokens = refreshTokens;
        this.passwords = passwords;
        this.tokens = tokens;
        this.clock = clock;
        // Unknown accounts still perform an expensive password verification.
        this.dummyPasswordHash = passwords.encode(UUID.randomUUID().toString());
    }

    @Transactional
    public Result signIn(SignInRequest request) {
        String email = request.email().strip().toLowerCase(Locale.ROOT);
        User user = users.findByEmailIgnoreCase(email).orElse(null);
        boolean passwordMatches = passwords.matches(request.password(),
                user == null ? dummyPasswordHash : user.getPasswordHash());

        if (user == null || !passwordMatches || !user.isActive()) {
            throw new InvalidCredentialsException();
        }

        Instant now = clock.instant().truncatedTo(ChronoUnit.SECONDS);
        Instant sessionExpiresAt = now.plus(Duration.ofDays(7));
        AuthSession session = sessions.save(new AuthSession(user, sessionExpiresAt));
        String refreshSecret = tokens.newRefreshSecret();
        refreshTokens.saveAndFlush(new RefreshToken(
                session, tokens.hashRefreshSecret(refreshSecret), sessionExpiresAt));

        Instant accessExpiresAt = now.plus(Duration.ofMinutes(10));
        String accessToken = tokens.accessToken(user.getId(), session.getId(), now, accessExpiresAt);
        SignInResponse response = new SignInResponse(accessToken, "Bearer", 600,
                new SignInResponse.UserInfo(user.getId(), user.getFamily().getId(),
                        user.getName(), user.getEmail()));
        return new Result(response, refreshSecret, sessionExpiresAt);
    }

    // Internal result: the controller returns only response() as JSON.
    public record Result(SignInResponse response, String refreshSecret, Instant sessionExpiresAt) {
        @Override
        public String toString() {
            return "SignInResult[redacted]";
        }
    }
}
