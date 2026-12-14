package com.chorechallenge.pocketmoney_backend.auth;

import com.chorechallenge.pocketmoney_backend.config.JwtConfig;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.*;

import java.time.*;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class AuthTokenServiceTest {
    private final JwtConfig config = new JwtConfig();
    // Test-only key. Production must use a separately generated random key.
    private final String testKey = Base64.getEncoder().encodeToString(new byte[32]);
    private final Instant now = Instant.parse("2030-01-01T00:00:00Z");
    private final Clock clock = Clock.fixed(now, ZoneOffset.UTC);
    private final JwtEncoder encoder = config.jwtEncoder(config.jwtSigningKey(testKey));
    private final JwtDecoder decoder = config.jwtDecoder(config.jwtSigningKey(testKey), clock,
            "pocketmoney-backend", "pocketmoney-api");
    private final AuthTokenService service = new AuthTokenService(encoder,
            "pocketmoney-backend", "pocketmoney-api");

    @Test
    void tokensHaveRequiredClaimsAndAValidSignature() {
        UUID user = UUID.randomUUID();
        UUID session = UUID.randomUUID();
        Jwt jwt = decoder.decode(service.accessToken(user, session, now, now.plusSeconds(600)));
        assertEquals(user.toString(), jwt.getSubject());
        assertEquals(session.toString(), jwt.getClaimAsString("sid"));
        assertEquals("pocketmoney-backend", jwt.getClaimAsString("iss"));
        assertEquals(List.of("pocketmoney-api"), jwt.getAudience());
        assertEquals(now, jwt.getIssuedAt());
        assertEquals(now.plusSeconds(600), jwt.getExpiresAt());
        assertEquals("HS256", jwt.getHeaders().get("alg"));
        assertFalse(jwt.getClaims().containsKey("email"));
        assertFalse(jwt.getClaims().containsKey("password"));
    }

    @Test
    void rejectsWrongIssuerAudienceExpiryKeyAndAlgorithm() {
        UUID user = UUID.randomUUID();
        UUID session = UUID.randomUUID();
        assertThrows(JwtException.class, () -> decoder.decode(
                new AuthTokenService(encoder, "wrong-issuer", "pocketmoney-api")
                        .accessToken(user, session, now, now.plusSeconds(600))));
        assertThrows(JwtException.class, () -> decoder.decode(
                new AuthTokenService(encoder, "pocketmoney-backend", "wrong-audience")
                        .accessToken(user, session, now, now.plusSeconds(600))));
        assertThrows(JwtException.class, () -> decoder.decode(
                service.accessToken(user, session, now.minusSeconds(700), now.minusSeconds(1))));
        byte[] otherKey = new byte[32];
        Arrays.fill(otherKey, (byte) 42);
        JwtDecoder otherDecoder = config.jwtDecoder(config.jwtSigningKey(
                Base64.getEncoder().encodeToString(otherKey)), clock,
                "pocketmoney-backend", "pocketmoney-api");
        String valid = service.accessToken(user, session, now, now.plusSeconds(600));
        assertThrows(JwtException.class, () -> otherDecoder.decode(valid));
        String[] parts = valid.split("\\.");
        parts[0] = Base64.getUrlEncoder().withoutPadding().encodeToString(
                "{\"alg\":\"none\"}".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        assertThrows(JwtException.class, () -> decoder.decode(String.join(".", parts)));
    }

    @Test
    void rejectsMissingRequiredClaims() {
        var claims = JwtClaimsSet.builder().issuer("pocketmoney-backend")
                .audience(List.of("pocketmoney-api")).issuedAt(now).expiresAt(now.plusSeconds(600)).build();
        String token = encoder.encode(JwtEncoderParameters.from(
                JwsHeader.with(MacAlgorithm.HS256).build(), claims)).getTokenValue();
        assertThrows(JwtException.class, () -> decoder.decode(token));
    }

    @Test
    void refreshSecretsAreRandom32ByteValuesAndHashesAreSha256Hex() {
        String first = service.newRefreshSecret();
        String second = service.newRefreshSecret();
        assertEquals(32, Base64.getUrlDecoder().decode(first).length);
        assertNotEquals(first, second);
        assertTrue(service.hashRefreshSecret(first).matches("[0-9a-f]{64}"));
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                service.hashRefreshSecret("abc"));
    }

    @Test
    void rejectsMissingMalformedOrShortSigningKeys() {
        assertThrows(IllegalStateException.class, () -> config.jwtSigningKey("invalid-base64"));
        assertThrows(IllegalStateException.class, () -> config.jwtSigningKey(""));
        assertThrows(IllegalStateException.class, () -> config.jwtSigningKey(
                Base64.getEncoder().encodeToString(new byte[31])));
    }
}
