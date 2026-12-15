package com.chorechallenge.pocketmoney_backend.config;

import com.chorechallenge.pocketmoney_backend.auth.SessionJwtAuthenticationConverter;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.util.List;

@Configuration
@EnableMethodSecurity
public class SecurityConfig {

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new Argon2PasswordEncoder(
                16,
                32,
                1,
                19456,
                2
        );
    }

    @Bean
    public ApiSecurityErrorHandler apiSecurityErrorHandler() {
        return new ApiSecurityErrorHandler();
    }

    @Bean
    public CookieCsrfTokenRepository csrfTokenRepository(
            @Value("${app.auth.cookie-secure:true}") boolean secure
    ) {
        CookieCsrfTokenRepository repository =
                CookieCsrfTokenRepository.withHttpOnlyFalse();

        // Keep your existing header name for Postman and React.
        repository.setHeaderName("X-CSRF-TOKEN");

        repository.setCookieCustomizer(cookie -> cookie
                .path("/")
                .sameSite("Strict")
                .secure(secure)
        );

        return repository;
    }

    @Bean
    public UrlBasedCorsConfigurationSource corsConfigurationSource(
            @Value("${app.frontend-origin:http://localhost:5173}")
            String frontendOrigin
    ) {
        CorsConfiguration configuration = new CorsConfiguration();

        configuration.setAllowedOrigins(
                List.of(frontendOrigin)
        );

        configuration.setAllowCredentials(true);

        configuration.setAllowedMethods(
                List.of("GET", "POST", "OPTIONS")
        );

        configuration.setAllowedHeaders(
                List.of(
                        "Content-Type",
                        "Authorization",
                        "X-CSRF-TOKEN"
                )
        );

        configuration.setMaxAge(3600L);

        UrlBasedCorsConfigurationSource source =
                new UrlBasedCorsConfigurationSource();

        source.registerCorsConfiguration("/**", configuration);

        return source;
    }

    @Bean
    @Order(1)
    public SecurityFilterChain authenticationEndpoints(
            HttpSecurity http,
            CookieCsrfTokenRepository csrfTokenRepository,
            UrlBasedCorsConfigurationSource corsConfigurationSource,
            ApiSecurityErrorHandler errors
    ) throws Exception {

        http.securityMatcher(
                "/api/health",
                "/api/auth/csrf",
                "/api/auth/sign-up",
                "/api/auth/sign-in",
                "/api/auth/refresh",
                "/api/auth/sign-out"
        );

        configureCommon(
                http,
                csrfTokenRepository,
                corsConfigurationSource,
                errors
        );

        http.authorizeHttpRequests(auth -> auth
                .requestMatchers(HttpMethod.OPTIONS, "/**").permitAll()
                .requestMatchers(
                        HttpMethod.GET,
                        "/api/health",
                        "/api/auth/csrf"
                ).permitAll()
                .requestMatchers(
                        HttpMethod.POST,
                        "/api/auth/sign-up",
                        "/api/auth/sign-in",
                        "/api/auth/refresh",
                        "/api/auth/sign-out"
                ).permitAll()
                .anyRequest().denyAll()
        );

        return http.build();
    }

    @Bean
    @Order(2)
    public SecurityFilterChain protectedEndpoints(
            HttpSecurity http,
            CookieCsrfTokenRepository csrfTokenRepository,
            UrlBasedCorsConfigurationSource corsConfigurationSource,
            ApiSecurityErrorHandler errors,
            SessionJwtAuthenticationConverter sessionConverter
    ) throws Exception {

        configureCommon(
                http,
                csrfTokenRepository,
                corsConfigurationSource,
                errors
        );

        http
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(
                                HttpMethod.OPTIONS,
                                "/**"
                        ).permitAll()
                        .anyRequest().authenticated()
                )
                .oauth2ResourceServer(resource -> resource
                        .jwt(jwt -> jwt
                                .jwtAuthenticationConverter(
                                        sessionConverter
                                )
                        )
                        .authenticationEntryPoint(errors)
                        .accessDeniedHandler(errors)
                );

        return http.build();
    }

    private void configureCommon(
            HttpSecurity http,
            CookieCsrfTokenRepository csrfTokenRepository,
            UrlBasedCorsConfigurationSource corsConfigurationSource,
            ApiSecurityErrorHandler errors
    ) throws Exception {

        http
                .cors(cors -> cors
                        .configurationSource(corsConfigurationSource)
                )
                .csrf(csrf -> csrf
                        .csrfTokenRepository(csrfTokenRepository)
                        .csrfTokenRequestHandler(
                                new SpaCsrfTokenRequestHandler()
                        )
                )
                .sessionManagement(session -> session
                        .sessionCreationPolicy(
                                SessionCreationPolicy.STATELESS
                        )
                )
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .requestCache(AbstractHttpConfigurer::disable)
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint(errors)
                        .accessDeniedHandler(errors)
                );
    }
}