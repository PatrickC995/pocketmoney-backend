package com.chorechallenge.pocketmoney_backend.auth.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record SignUpRequest(

        @NotBlank(message = "Family name is required")
        @Size(max = 100, message = "Family name must be at most 100 characters")
        String familyName,

        @NotBlank(message = "Name is required")
        @Size(max = 100, message = "Name must be at most 100 characters")
        String name,

        @NotBlank(message = "Email is required")
        @Email(message = "Enter a valid email address")
        @Size(max = 254, message = "Email must be at most 254 characters")
        String email,

        @NotBlank(message = "Password is required")
        @Size(
                min = 15,
                max = 128,
                message = "Password must be between 15 and 128 characters"
        )
        String password
) {
    // Prevent accidental password exposure when this object is logged.
    @Override
    public String toString() {
        return "SignUpRequest[redacted]";
    }
}