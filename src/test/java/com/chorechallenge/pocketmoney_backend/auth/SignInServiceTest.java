package com.chorechallenge.pocketmoney_backend.auth;

import com.chorechallenge.pocketmoney_backend.auth.dto.SignInRequest;
import com.chorechallenge.pocketmoney_backend.family.Family;
import com.chorechallenge.pocketmoney_backend.user.*;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.*;
import java.util.Optional;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class SignInServiceTest {
    private final UserRepository users = mock(UserRepository.class);
    private final AuthSessionRepository sessions = mock(AuthSessionRepository.class);
    private final RefreshTokenRepository refreshTokens = mock(RefreshTokenRepository.class);
    private final PasswordEncoder passwords = mock(PasswordEncoder.class);
    private final AuthTokenService tokens = mock(AuthTokenService.class);
    private final Instant now = Instant.parse("2030-01-01T12:00:00Z");
    private SignInService service;
    private User user;

    @BeforeEach
    void setup() {
        when(passwords.encode(anyString())).thenReturn("dummy-hash");
        service = new SignInService(users, sessions, refreshTokens, passwords, tokens,
                Clock.fixed(now, ZoneOffset.UTC));
        user = new User(new Family("Test Family"), "Patrick", "patrick@example.com",
                "stored-password-hash", UserRole.FAMILY_OWNER);
        when(users.findByEmailIgnoreCase("patrick@example.com")).thenReturn(Optional.of(user));
    }

    @Test
    void correctPasswordCreatesSessionAndStoresOnlyTheRefreshHash() {
        String password = "  password spaces must remain  ";
        when(passwords.matches(password, "stored-password-hash")).thenReturn(true);
        when(sessions.save(any(AuthSession.class))).thenAnswer(invocation -> invocation.getArgument(0));
        when(tokens.newRefreshSecret()).thenReturn("raw-refresh-secret");
        when(tokens.hashRefreshSecret("raw-refresh-secret")).thenReturn("a".repeat(64));
        when(tokens.accessToken(any(), any(), eq(now), eq(now.plusSeconds(600))))
                .thenReturn("signed-jwt");

        SignInService.Result result = service.signIn(new SignInRequest(" PATRICK@example.com ", password));

        var session = ArgumentCaptor.forClass(AuthSession.class);
        verify(sessions).save(session.capture());
        assertEquals(now.plus(Duration.ofDays(7)), session.getValue().getExpiresAt());
        var refresh = ArgumentCaptor.forClass(RefreshToken.class);
        verify(refreshTokens).saveAndFlush(refresh.capture());
        assertEquals("a".repeat(64), refresh.getValue().getTokenHash());
        assertEquals(session.getValue().getId(), refresh.getValue().getSession().getId());
        assertEquals(session.getValue().getExpiresAt(), refresh.getValue().getExpiresAt());
        assertEquals("signed-jwt", result.response().accessToken());
        assertEquals(600, result.response().expiresIn());
        assertEquals(user.getId(), result.response().user().userId());
        assertEquals("raw-refresh-secret", result.refreshSecret());
        verify(passwords).matches(password, "stored-password-hash");
    }

    @Test
    void unknownEmailVerifiesDummyHashAndCreatesNoSession() {
        when(users.findByEmailIgnoreCase("unknown@example.com")).thenReturn(Optional.empty());
        var exception = assertThrows(InvalidCredentialsException.class,
                () -> service.signIn(new SignInRequest("unknown@example.com", "incorrect password")));
        assertEquals("Email or password is incorrect", exception.getMessage());
        verify(passwords).matches("incorrect password", "dummy-hash");
        verifyNoInteractions(sessions, refreshTokens, tokens);
    }

    @Test
    void incorrectPasswordCreatesNoSession() {
        assertThrows(InvalidCredentialsException.class,
                () -> service.signIn(new SignInRequest("patrick@example.com", "incorrect password")));
        verifyNoInteractions(sessions, refreshTokens, tokens);
    }

    @Test
    void inactiveAccountUsesSameErrorAndCreatesNoSession() {
        user.setActive(false);
        when(passwords.matches("correct password", "stored-password-hash")).thenReturn(true);
        var exception = assertThrows(InvalidCredentialsException.class,
                () -> service.signIn(new SignInRequest("patrick@example.com", "correct password")));
        assertEquals("Email or password is incorrect", exception.getMessage());
        verifyNoInteractions(sessions, refreshTokens, tokens);
    }
}
