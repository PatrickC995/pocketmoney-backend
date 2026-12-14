package com.chorechallenge.pocketmoney_backend.auth;

import org.junit.jupiter.api.Test;
import java.time.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class FailedSignInLimiterTest {
    @Test
    void fiveFailuresBlockEvenCorrectCredentialsUntilWindowExpires() {
        Clock clock = mock(Clock.class);
        Instant now = Instant.parse("2030-01-01T00:00:00Z");
        when(clock.instant()).thenReturn(now);
        FailedSignInLimiter limiter = new FailedSignInLimiter(clock);
        for (int i = 0; i < 5; i++) {
            assertThrows(InvalidCredentialsException.class,
                    () -> limiter.attempt("client-a", () -> { throw new InvalidCredentialsException(); }));
        }
        assertThrows(SignInRateLimitException.class, () -> limiter.attempt("client-a", () -> "ok"));
        assertEquals("ok", limiter.attempt("client-b", () -> "ok"));
        when(clock.instant()).thenReturn(now.plus(Duration.ofMinutes(15)));
        assertEquals("ok", limiter.attempt("client-a", () -> "ok"));
    }

    @Test
    void successfulRequestsDoNotConsumeTheFailedAttemptBudget() {
        FailedSignInLimiter limiter = new FailedSignInLimiter(Clock.systemUTC());
        for (int i = 0; i < 10; i++) {
            assertEquals("ok", limiter.attempt("client", () -> "ok"));
        }
    }
}
