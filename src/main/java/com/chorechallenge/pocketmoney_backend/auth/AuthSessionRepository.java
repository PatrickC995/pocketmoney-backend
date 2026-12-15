package com.chorechallenge.pocketmoney_backend.auth;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;
import java.util.UUID;

public interface AuthSessionRepository
        extends JpaRepository<AuthSession, UUID> {

    @Query("""
            SELECT s
            FROM AuthSession s
            JOIN FETCH s.user u
            JOIN FETCH u.family
            WHERE s.id = :sessionId
            """)
    Optional<AuthSession> findForAuthentication(
            @Param("sessionId") UUID sessionId
    );
}