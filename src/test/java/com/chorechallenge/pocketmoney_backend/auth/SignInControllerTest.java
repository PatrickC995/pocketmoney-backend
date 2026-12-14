package com.chorechallenge.pocketmoney_backend.auth;

import com.chorechallenge.pocketmoney_backend.auth.dto.SignInResponse;
import com.chorechallenge.pocketmoney_backend.config.*;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import java.time.Instant;
import java.util.UUID;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;
import static org.hamcrest.Matchers.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@WebMvcTest(controllers = AuthController.class, properties = {
        "app.auth.jwt-secret-base64=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "app.auth.issuer=pocketmoney-backend",
        "app.auth.audience=pocketmoney-api",
        "app.auth.cookie-secure=true"
})
@Import({SecurityConfig.class, JwtConfig.class, AuthExceptionHandler.class, FailedSignInLimiter.class})
class SignInControllerTest {
    @Autowired MockMvc mvc;
    @MockitoBean AuthService signup;
    @MockitoBean SignInService signin;
    private static final String BODY = """
            {"email":"patrick@example.com","password":"a long test password"}
            """;

    @BeforeEach
    void setup() {
        var response = new SignInResponse("signed-jwt", "Bearer", 600,
                new SignInResponse.UserInfo(UUID.randomUUID(), UUID.randomUUID(),
                        "Patrick", "patrick@example.com"));
        when(signin.signIn(any())).thenReturn(new SignInService.Result(
                response, "raw-refresh-secret", Instant.now().plusSeconds(604800)));
    }

    @Test
    void returnsAccessTokenAndHostOnlySecureHttpOnlyRefreshCookie() throws Exception {
        mvc.perform(post("/api/auth/sign-in").with(csrf())
                        .contentType("application/json").content(BODY))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.accessToken").value("signed-jwt"))
                .andExpect(jsonPath("$.expiresIn").value(600))
                .andExpect(jsonPath("$.user.passwordHash").doesNotExist())
                .andExpect(jsonPath("$.refreshSecret").doesNotExist())
                .andExpect(cookie().value("refresh_token", "raw-refresh-secret"))
                .andExpect(cookie().httpOnly("refresh_token", true))
                .andExpect(cookie().secure("refresh_token", true))
                .andExpect(cookie().path("refresh_token", "/api/auth"))
                .andExpect(header().string("Set-Cookie", containsString("SameSite=Strict")))
                .andExpect(header().string("Set-Cookie", not(containsString("Domain="))));
    }

    @Test
    void issuedCsrfTokenWorksWithItsOriginalSession() throws Exception {
        var csrfResult = mvc.perform(get("/api/auth/csrf"))
                .andExpect(status().isOk()).andReturn();
        String token = com.jayway.jsonpath.JsonPath.read(
                csrfResult.getResponse().getContentAsString(), "$.token");
        var session = (org.springframework.mock.web.MockHttpSession)
                csrfResult.getRequest().getSession(false);
        mvc.perform(post("/api/auth/sign-in").session(session)
                        .header("X-CSRF-TOKEN", token)
                        .contentType("application/json").content(BODY))
                .andExpect(status().isOk());
    }

    @Test
    void localCookieIsNotSecureAndCannotOutliveItsSession() {
        var clock = java.time.Clock.fixed(Instant.parse("2030-01-01T00:00:00Z"),
                java.time.ZoneOffset.UTC);
        var response = new SignInResponse("jwt", "Bearer", 600,
                new SignInResponse.UserInfo(UUID.randomUUID(), UUID.randomUUID(), "Test", "test@example.com"));
        when(signin.signIn(any())).thenReturn(new SignInService.Result(
                response, "secret", clock.instant().plusSeconds(42)));
        var controller = new AuthController(signup, signin, new FailedSignInLimiter(clock), clock, false);
        var request = new org.springframework.mock.web.MockHttpServletRequest();
        request.setRemoteAddr("127.0.0.1");
        var result = controller.signIn(
                new com.chorechallenge.pocketmoney_backend.auth.dto.SignInRequest("test@example.com", "password"),
                request);
        String cookieHeader = result.getHeaders().getFirst("Set-Cookie");
        org.junit.jupiter.api.Assertions.assertTrue(cookieHeader.contains("Max-Age=42"));
        org.junit.jupiter.api.Assertions.assertFalse(cookieHeader.contains("Secure"));
        org.junit.jupiter.api.Assertions.assertFalse(cookieHeader.contains("Domain="));
    }

    @Test
    void missingCsrfIsRejectedBeforeSignIn() throws Exception {
        mvc.perform(post("/api/auth/sign-in").contentType("application/json").content(BODY))
                .andExpect(status().isForbidden());
        verifyNoInteractions(signin);
    }

    @Test
    void invalidCredentialsReturnGeneric401WithoutCookie() throws Exception {
        when(signin.signIn(any())).thenThrow(new InvalidCredentialsException());
        mvc.perform(post("/api/auth/sign-in").with(csrf())
                        .contentType("application/json").content(BODY))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Email or password is incorrect"))
                .andExpect(header().doesNotExist("Set-Cookie"));
    }

    @Test
    void invalidInputReturns400WithoutCallingService() throws Exception {
        mvc.perform(post("/api/auth/sign-in").with(csrf())
                        .contentType("application/json")
                        .content("{\"email\":\"not-an-email\",\"password\":\"\"}"))
                .andExpect(status().isBadRequest());
        verifyNoInteractions(signin);
    }

    @Test
    void protectedRoutesRequireAuthentication() throws Exception {
        mvc.perform(get("/private-example")).andExpect(status().isUnauthorized());
        mvc.perform(get("/private-example").header("Authorization", "Bearer invalid-token"))
                .andExpect(status().isUnauthorized());
    }
}
