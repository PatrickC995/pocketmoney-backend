package com.chorechallenge.pocketmoney_backend.auth;

import com.chorechallenge.pocketmoney_backend.auth.dto.SignInRequest;
import com.chorechallenge.pocketmoney_backend.auth.dto.SignInResponse;
import com.chorechallenge.pocketmoney_backend.config.JwtConfig;
import com.chorechallenge.pocketmoney_backend.config.SecurityConfig;

import com.jayway.jsonpath.JsonPath;
import jakarta.servlet.http.Cookie;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@WebMvcTest(
        controllers = AuthController.class,
        properties = {
                "app.auth.jwt-secret-base64=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "app.auth.issuer=pocketmoney-backend",
                "app.auth.audience=pocketmoney-api",
                "app.auth.cookie-secure=true",
                "app.frontend-origin=http://localhost:5173"
        }
)
@Import({
        SecurityConfig.class,
        JwtConfig.class,
        AuthExceptionHandler.class,
        FailedSignInLimiter.class
})
class SignInControllerTest {

    @Autowired
    private MockMvc mvc;

    @MockitoBean
    private AuthService signup;

    @MockitoBean
    private SignInService signin;

    // Required by the protected security chain.
    // This controller test does not access the database.
    @MockitoBean
    private SessionJwtAuthenticationConverter sessionConverter;

    private static final String BODY = """
            {
              "email": "patrick@example.com",
              "password": "a long test password"
            }
            """;

    @BeforeEach
    void setup() {
        SignInResponse response = new SignInResponse(
                "signed-jwt",
                "Bearer",
                600,
                new SignInResponse.UserInfo(
                        UUID.randomUUID(),
                        UUID.randomUUID(),
                        "Patrick",
                        "patrick@example.com"
                )
        );

        when(signin.signIn(any()))
                .thenReturn(new SignInService.Result(
                        response,
                        "raw-refresh-secret",
                        Instant.now().plusSeconds(604800)
                ));
    }

    @Test
    void returnsAccessTokenAndSecureRefreshCookie() throws Exception {
        var result = mvc.perform(signInRequest(BODY))
                .andExpect(status().isOk())
                .andExpect(header().string(
                        "Cache-Control",
                        "no-store"
                ))
                .andExpect(jsonPath("$.accessToken")
                        .value("signed-jwt"))
                .andExpect(jsonPath("$.expiresIn")
                        .value(600))
                .andExpect(jsonPath("$.user.passwordHash")
                        .doesNotExist())
                .andExpect(jsonPath("$.refreshSecret")
                        .doesNotExist())
                .andExpect(cookie().value(
                        "refresh_token",
                        "raw-refresh-secret"
                ))
                .andExpect(cookie().httpOnly(
                        "refresh_token",
                        true
                ))
                .andExpect(cookie().secure(
                        "refresh_token",
                        true
                ))
                .andExpect(cookie().path(
                        "refresh_token",
                        "/api/auth"
                ))
                .andReturn();

        Cookie refreshCookie = result.getResponse()
                .getCookie("refresh_token");

        assertNotNull(refreshCookie);
        assertNull(refreshCookie.getDomain());
        assertEquals(
                "Strict",
                refreshCookie.getAttribute("SameSite")
        );

        assertTrue(refreshCookie.getMaxAge() > 0);
        assertTrue(refreshCookie.getMaxAge() <= 604800);
    }

    @Test
    void issuedCsrfTokenWorksWithItsCookie() throws Exception {
        CsrfDetails csrf = getCsrf();

        mvc.perform(post("/api/auth/sign-in")
                        .secure(true)
                        .cookie(csrf.cookie())
                        .header(csrf.headerName(), csrf.token())
                        .contentType("application/json")
                        .content(BODY))
                .andExpect(status().isOk());

        verify(signin).signIn(any(SignInRequest.class));
    }

    @Test
    void successfulSignInClearsTheOldCsrfCookie() throws Exception {
        mvc.perform(signInRequest(BODY))
                .andExpect(status().isOk())
                .andExpect(cookie().maxAge("XSRF-TOKEN", 0));

        // The client can now obtain a replacement token.
        CsrfDetails replacement = getCsrf();

        assertNotNull(replacement.cookie());
        assertFalse(replacement.token().isBlank());
    }

    @Test
    void localCookieIsNotSecureAndCannotOutliveItsSession() {
        Clock clock = Clock.fixed(
                Instant.parse("2030-01-01T00:00:00Z"),
                ZoneOffset.UTC
        );

        SignInResponse response = new SignInResponse(
                "jwt",
                "Bearer",
                600,
                new SignInResponse.UserInfo(
                        UUID.randomUUID(),
                        UUID.randomUUID(),
                        "Test",
                        "test@example.com"
                )
        );

        when(signin.signIn(any()))
                .thenReturn(new SignInService.Result(
                        response,
                        "secret",
                        clock.instant().plusSeconds(42)
                ));

        CookieCsrfTokenRepository csrfRepository =
                new CookieCsrfTokenRepository();

        AuthController controller = new AuthController(
                signup,
                signin,
                new FailedSignInLimiter(clock),
                clock,
                false,
                csrfRepository
        );

        MockHttpServletRequest request =
                new MockHttpServletRequest();

        request.setRemoteAddr("127.0.0.1");

        MockHttpServletResponse servletResponse =
                new MockHttpServletResponse();

        var result = controller.signIn(
                new SignInRequest(
                        "test@example.com",
                        "password"
                ),
                request,
                servletResponse
        );

        String refreshHeader = result.getHeaders()
                .getFirst("Set-Cookie");

        assertNotNull(refreshHeader);
        assertTrue(refreshHeader.contains("refresh_token=secret"));
        assertTrue(refreshHeader.contains("Max-Age=42"));
        assertFalse(refreshHeader.contains("Secure"));
        assertFalse(refreshHeader.contains("Domain="));
    }

    @Test
    void missingCsrfIsRejectedBeforeSignIn() throws Exception {
        mvc.perform(post("/api/auth/sign-in")
                        .secure(true)
                        .contentType("application/json")
                        .content(BODY))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("FORBIDDEN"));

        verifyNoInteractions(signin);
    }

    @Test
    void bearerHeaderDoesNotBypassCsrfOnSignIn() throws Exception {
        mvc.perform(post("/api/auth/sign-in")
                        .secure(true)
                        .header(
                                "Authorization",
                                "Bearer example-access-token"
                        )
                        .contentType("application/json")
                        .content(BODY))
                .andExpect(status().isForbidden());

        verifyNoInteractions(signin);
    }

    @Test
    void invalidCsrfIsRejectedBeforeSignIn() throws Exception {
        CsrfDetails csrf = getCsrf();

        mvc.perform(post("/api/auth/sign-in")
                        .secure(true)
                        .cookie(csrf.cookie())
                        .header(csrf.headerName(), "incorrect-token")
                        .contentType("application/json")
                        .content(BODY))
                .andExpect(status().isForbidden());

        verifyNoInteractions(signin);
    }

    @Test
    void invalidCredentialsReturn401WithoutRefreshCookie()
            throws Exception {

        when(signin.signIn(any()))
                .thenThrow(new InvalidCredentialsException());

        mvc.perform(signInRequest(BODY))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value(
                        "Email or password is incorrect"
                ))
                .andExpect(cookie().doesNotExist("refresh_token"));
    }

    @Test
    void invalidInputReturns400WithoutCallingService()
            throws Exception {

        String invalidBody = """
                {
                  "email": "not-an-email",
                  "password": ""
                }
                """;

        mvc.perform(signInRequest(invalidBody))
                .andExpect(status().isBadRequest());

        verifyNoInteractions(signin);
    }

    @Test
    void protectedRoutesRequireAuthentication() throws Exception {
        mvc.perform(get("/private-example")
                        .secure(true))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("UNAUTHORIZED"));

        mvc.perform(get("/private-example")
                        .secure(true)
                        .header(
                                "Authorization",
                                "Bearer invalid-token"
                        ))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("UNAUTHORIZED"));
    }

    @Test
    void browserPreflightDoesNotRequireAuthentication()
            throws Exception {

        mvc.perform(options("/api/auth/me")
                        .header(
                                "Origin",
                                "http://localhost:5173"
                        )
                        .header(
                                "Access-Control-Request-Method",
                                "GET"
                        )
                        .header(
                                "Access-Control-Request-Headers",
                                "Authorization"
                        ))
                .andExpect(status().isOk())
                .andExpect(header().string(
                        "Access-Control-Allow-Origin",
                        "http://localhost:5173"
                ))
                .andExpect(header().string(
                        "Access-Control-Allow-Credentials",
                        "true"
                ));
    }

    private MockHttpServletRequestBuilder signInRequest(
            String body
    ) throws Exception {

        CsrfDetails csrf = getCsrf();

        return post("/api/auth/sign-in")
                .secure(true)
                .cookie(csrf.cookie())
                .header(csrf.headerName(), csrf.token())
                .contentType("application/json")
                .content(body);
    }

    private CsrfDetails getCsrf() throws Exception {
        var result = mvc.perform(get("/api/auth/csrf")
                        .secure(true))
                .andExpect(status().isOk())
                .andReturn();

        String json = result.getResponse().getContentAsString();

        String token = JsonPath.read(json, "$.token");
        String headerName = JsonPath.read(json, "$.headerName");

        Cookie csrfCookie = result.getResponse()
                .getCookie("XSRF-TOKEN");

        assertNotNull(
                csrfCookie,
                "GET /api/auth/csrf should issue an XSRF-TOKEN cookie"
        );

        assertEquals(csrfCookie.getValue(), token);

        return new CsrfDetails(
                csrfCookie,
                headerName,
                token
        );
    }

    private record CsrfDetails(
            Cookie cookie,
            String headerName,
            String token
    ) {
    }
}