package com.chorechallenge.pocketmoney_backend.auth;

import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Supplier;

/** Single-instance limiter. Use a shared/edge limiter for a public deployment. */
@Component
public class FailedSignInLimiter {
    private static final int MAX_FAILURES = 5;
    private static final int MAX_CLIENTS = 10_000;
    private static final Duration WINDOW = Duration.ofMinutes(15);
    private final Map<String, AttemptWindow> windows = new HashMap<>();
    private final Clock clock;

    public FailedSignInLimiter(Clock clock) {
        this.clock = clock;
    }

    // Reserve before expensive password verification, also bounding concurrent attempts.
    private synchronized AttemptWindow reserve(String clientAddress) {
        Instant now = clock.instant();
        windows.values().removeIf(window -> !now.isBefore(window.expiresAt));
        AttemptWindow window = windows.get(clientAddress);
        if (window == null) {
            if (windows.size() >= MAX_CLIENTS) {
                throw new SignInRateLimitException(WINDOW.toSeconds());
            }
            window = new AttemptWindow(now.plus(WINDOW));
            windows.put(clientAddress, window);
        }
        if (window.failures + window.inFlight >= MAX_FAILURES) {
            throw new SignInRateLimitException(
                    Math.max(1, Duration.between(now, window.expiresAt).toSeconds() + 1));
        }
        window.inFlight++;
        return window;
    }

    private synchronized void finish(AttemptWindow window, boolean invalidCredentials) {
        window.inFlight--;
        if (invalidCredentials) {
            window.failures++;
        }
    }

    public <T> T attempt(String clientAddress, Supplier<T> action) {
        AttemptWindow window = reserve(clientAddress);
        boolean invalidCredentials = false;
        try {
            return action.get();
        } catch (InvalidCredentialsException exception) {
            invalidCredentials = true;
            throw exception;
        } finally {
            finish(window, invalidCredentials);
        }
    }

    private static final class AttemptWindow {
        private final Instant expiresAt;
        private int failures;
        private int inFlight;

        private AttemptWindow(Instant expiresAt) {
            this.expiresAt = expiresAt;
        }
    }
}
