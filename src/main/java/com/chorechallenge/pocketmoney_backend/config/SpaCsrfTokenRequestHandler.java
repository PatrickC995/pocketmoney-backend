package com.chorechallenge.pocketmoney_backend.config;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;
import org.springframework.security.web.csrf.CsrfTokenRequestHandler;
import org.springframework.security.web.csrf.XorCsrfTokenRequestAttributeHandler;
import org.springframework.util.StringUtils;

import java.util.function.Supplier;

public class SpaCsrfTokenRequestHandler
        implements CsrfTokenRequestHandler {

    public static final String RAW_TOKEN_ATTRIBUTE =
            "APP_RAW_CSRF_TOKEN";

    private final CsrfTokenRequestAttributeHandler plainHandler =
            new CsrfTokenRequestAttributeHandler();

    private final XorCsrfTokenRequestAttributeHandler maskedHandler =
            new XorCsrfTokenRequestAttributeHandler();

    @Override
    public void handle(
            HttpServletRequest request,
            HttpServletResponse response,
            Supplier<CsrfToken> deferredToken
    ) {
        CsrfToken rawToken = deferredToken.get();

        request.setAttribute(RAW_TOKEN_ATTRIBUTE, rawToken);

        maskedHandler.handle(
                request,
                response,
                () -> rawToken
        );
    }

    @Override
    public String resolveCsrfTokenValue(
            HttpServletRequest request,
            CsrfToken csrfToken
    ) {
        String headerValue = request.getHeader(
                csrfToken.getHeaderName()
        );

        if (StringUtils.hasText(headerValue)) {
            return plainHandler.resolveCsrfTokenValue(
                    request,
                    csrfToken
            );
        }

        return maskedHandler.resolveCsrfTokenValue(
                request,
                csrfToken
        );
    }
}