package com.chorechallenge.pocketmoney_backend.auth;

import com.chorechallenge.pocketmoney_backend.user.User;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.util.List;
import java.util.UUID;

@Component
public class SessionJwtAuthenticationConverter
        implements Converter<Jwt, AbstractAuthenticationToken> {

    private final AuthSessionRepository sessions;
    private final Clock clock;

    public SessionJwtAuthenticationConverter(
            AuthSessionRepository sessions,
            Clock clock
    ) {
        this.sessions = sessions;
        this.clock = clock;
    }

    @Override
    @Transactional(readOnly = true)
    public AbstractAuthenticationToken convert(Jwt jwt) {

        UUID userId;
        UUID sessionId;

        try {
            userId = UUID.fromString(jwt.getSubject());
            sessionId = UUID.fromString(
                    jwt.getClaimAsString("sid")
            );
        } catch (IllegalArgumentException | NullPointerException exception) {
            throw invalidToken();
        }

        AuthSession session = sessions
                .findForAuthentication(sessionId)
                .orElseThrow(this::invalidToken);

        User user = session.getUser();

        if (!user.getId().equals(userId)
                || !session.isValidAt(clock.instant())
                || !user.isActive()) {
            throw invalidToken();
        }

        CurrentUserPrincipal principal = new CurrentUserPrincipal(
                user.getId(),
                session.getId(),
                user.getFamily().getId(),
                user.getFamily().getName(),
                user.getName(),
                user.getEmail(),
                user.getRole()
        );

        var authorities = List.of(
                new SimpleGrantedAuthority(
                        "ROLE_" + user.getRole().name()
                )
        );

        return UsernamePasswordAuthenticationToken.authenticated(
                principal,
                null,
                authorities
        );
    }

    private OAuth2AuthenticationException invalidToken() {
        return new OAuth2AuthenticationException(
                new OAuth2Error("invalid_token"),
                "Invalid or expired authentication"
        );
    }
}