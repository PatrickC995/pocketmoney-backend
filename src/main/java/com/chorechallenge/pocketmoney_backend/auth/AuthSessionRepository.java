package com.chorechallenge.pocketmoney_backend.auth;

import jakarta.persistence.LockModeType;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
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

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
            SELECT s
            FROM AuthSession s
            WHERE s.id = :sessionId
            """)
    Optional<AuthSession> findForUpdate(
            @Param("sessionId") UUID sessionId
    );
}