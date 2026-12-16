package com.chorechallenge.pocketmoney_backend.auth;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

public interface RefreshTokenRepository
        extends JpaRepository<RefreshToken, UUID> {

    Optional<RefreshToken> findByTokenHash(String tokenHash);

    @Query("""
            SELECT r.session.id
            FROM RefreshToken r
            WHERE r.tokenHash = :tokenHash
            """)
    Optional<UUID> findSessionIdByTokenHash(
            @Param("tokenHash") String tokenHash
    );

    @Modifying(flushAutomatically = true)
    @Query("""
            UPDATE RefreshToken r
            SET r.revokedAt = :now
            WHERE r.session.id = :sessionId
              AND r.revokedAt IS NULL
            """)
    int revokeForSession(
            @Param("sessionId") UUID sessionId,
            @Param("now") Instant now
    );
}