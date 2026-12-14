package com.chorechallenge.pocketmoney_backend.auth;

public class SignInRateLimitException extends RuntimeException {
    private final long retryAfterSeconds;

    public SignInRateLimitException(long retryAfterSeconds) {
        super("Too many failed sign-in attempts. Try again later");
        this.retryAfterSeconds = Math.max(1, retryAfterSeconds);
    }

    public long getRetryAfterSeconds() {
        return retryAfterSeconds;
    }
}
