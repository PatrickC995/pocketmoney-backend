package com.chorechallenge.pocketmoney_backend.auth;

import org.hibernate.exception.ConstraintViolationException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.LinkedHashMap;
import java.util.Map;

@RestControllerAdvice
public class AuthExceptionHandler {

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ApiError> handleValidation(
            MethodArgumentNotValidException exception
    ) {
        Map<String, String> fields = new LinkedHashMap<>();

        exception.getBindingResult()
                .getFieldErrors()
                .forEach(error -> fields.putIfAbsent(
                        error.getField(),
                        error.getDefaultMessage()
                ));

        return ResponseEntity.badRequest().body(
                new ApiError(
                        "VALIDATION_FAILED",
                        "Check the submitted fields",
                        fields
                )
        );
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<ApiError> handleInvalidJson(
            HttpMessageNotReadableException exception
    ) {
        return ResponseEntity.badRequest().body(
                new ApiError(
                        "INVALID_REQUEST",
                        "The request must contain valid JSON",
                        Map.of()
                )
        );
    }

    @ExceptionHandler(EmailAlreadyRegisteredException.class)
    public ResponseEntity<ApiError> handleDuplicateEmail(
            EmailAlreadyRegisteredException exception
    ) {
        return duplicateEmailResponse();
    }

    @ExceptionHandler(DataIntegrityViolationException.class)
    public ResponseEntity<ApiError> handleDatabaseConflict(
            DataIntegrityViolationException exception
    ) {
        Throwable cause = exception;

        while (cause != null) {
            if (cause instanceof ConstraintViolationException violation
                    && "uq_users_email_lower".equals(
                    violation.getConstraintName()
            )) {
                return duplicateEmailResponse();
            }

            cause = cause.getCause();
        }

        // Do not expose SQL statements or database error details.
        return ResponseEntity
                .status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(new ApiError(
                        "DATABASE_ERROR",
                        "The request could not be completed",
                        Map.of()
                ));
    }

    @ExceptionHandler(InvalidCredentialsException.class)
    public ResponseEntity<ApiError> handleInvalidCredentials(InvalidCredentialsException exception) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .cacheControl(org.springframework.http.CacheControl.noStore())
                .body(new ApiError("INVALID_CREDENTIALS", exception.getMessage(), Map.of()));
    }

    @ExceptionHandler(SignInRateLimitException.class)
    public ResponseEntity<ApiError> handleSignInLimit(SignInRateLimitException exception) {
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                .cacheControl(org.springframework.http.CacheControl.noStore())
                .header("Retry-After", Long.toString(exception.getRetryAfterSeconds()))
                .body(new ApiError("SIGN_IN_RATE_LIMITED", exception.getMessage(), Map.of()));
    }

    @ExceptionHandler(
            org.springframework.security.access.AccessDeniedException.class
    )
    public ResponseEntity<ApiError> handleAccessDenied(
            org.springframework.security.access.AccessDeniedException exception
    ) {
        return ResponseEntity.status(HttpStatus.FORBIDDEN)
                .cacheControl(org.springframework.http.CacheControl.noStore())
                .body(new ApiError(
                        "FORBIDDEN",
                        "You do not have permission to access this resource",
                        Map.of()
                ));
    }

    private ResponseEntity<ApiError> duplicateEmailResponse() {
        return ResponseEntity
                .status(HttpStatus.CONFLICT)
                .body(new ApiError(
                        "EMAIL_ALREADY_REGISTERED",
                        "An account with this email already exists",
                        Map.of("email", "Email is already registered")
                ));
    }

    public record ApiError(
            String code,
            String message,
            Map<String, String> fieldErrors
    ) {
    }
}