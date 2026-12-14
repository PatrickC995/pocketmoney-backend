package com.chorechallenge.pocketmoney_backend.auth;

import com.chorechallenge.pocketmoney_backend.auth.dto.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;

import java.util.UUID;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;

/** Opt-in: uses the PostgreSQL database supplied by DB_* environment variables. */
@SpringBootTest(properties = {
        "app.auth.jwt-secret-base64=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
})
@EnabledIfEnvironmentVariable(named = "RUN_AUTH_DB_TESTS", matches = "true")
class SignInDatabaseTest {
    @Autowired AuthService signup;
    @Autowired SignInService signin;
    @Autowired JdbcTemplate jdbc;
    @MockitoSpyBean AuthTokenService tokens;
    private UUID userId;
    private UUID familyId;
    private String email;
    private static final String PASSWORD = "a long database test passphrase";

    @BeforeEach
    void createUser() {
        email = "step6-" + UUID.randomUUID() + "@example.com";
        SignUpResponse response = signup.signUp(
                new SignUpRequest("Step 6 test", "Test Adult", email, PASSWORD));
        userId = response.userId();
        familyId = response.familyId();
    }

    @AfterEach
    void deleteOnlyThisTestsRecords() {
        if (userId != null) {
            jdbc.update("DELETE FROM refresh_tokens WHERE session_id IN "
                    + "(SELECT id FROM auth_sessions WHERE user_id = ?)", userId);
            jdbc.update("DELETE FROM auth_sessions WHERE user_id = ?", userId);
            jdbc.update("DELETE FROM users WHERE id = ?", userId);
            jdbc.update("DELETE FROM families WHERE id = ?", familyId);
        }
    }

    @Test
    void successfulSignInCommitsSessionAndHashTogether() {
        var result = signin.signIn(new SignInRequest(email, PASSWORD));
        String storedHash = jdbc.queryForObject("SELECT r.token_hash FROM refresh_tokens r "
                + "JOIN auth_sessions s ON s.id = r.session_id WHERE s.user_id = ?",
                String.class, userId);
        assertEquals(tokens.hashRefreshSecret(result.refreshSecret()), storedHash);
        assertNotEquals(result.refreshSecret(), storedHash);
        assertEquals(1L, sessionCount());
        double lifetime = jdbc.queryForObject("SELECT EXTRACT(EPOCH FROM "
                + "(expires_at - created_at)) FROM auth_sessions WHERE user_id = ?",
                Double.class, userId);
        assertTrue(lifetime > 604790 && lifetime <= 604800);
    }

    @Test
    void allInvalidCredentialCasesCreateNoSessions() {
        assertThrows(InvalidCredentialsException.class,
                () -> signin.signIn(new SignInRequest(email, "incorrect password")));
        assertThrows(InvalidCredentialsException.class,
                () -> signin.signIn(new SignInRequest(UUID.randomUUID() + "@example.com", PASSWORD)));
        jdbc.update("UPDATE users SET is_active = false WHERE id = ?", userId);
        assertThrows(InvalidCredentialsException.class,
                () -> signin.signIn(new SignInRequest(email, PASSWORD)));
        assertEquals(0L, sessionCount());
    }

    @Test
    void signingFailureRollsBackTheSessionAndRefreshInsert() {
        doThrow(new IllegalStateException("Simulated signing failure"))
                .when(tokens).accessToken(any(), any(), any(), any());
        assertThrows(IllegalStateException.class,
                () -> signin.signIn(new SignInRequest(email, PASSWORD)));
        assertEquals(0L, sessionCount());
        assertEquals(0L, jdbc.queryForObject("SELECT count(*) FROM refresh_tokens r "
                + "JOIN auth_sessions s ON s.id = r.session_id WHERE s.user_id = ?",
                Long.class, userId));
    }

    private long sessionCount() {
        return jdbc.queryForObject("SELECT count(*) FROM auth_sessions WHERE user_id = ?",
                Long.class, userId);
    }
}
