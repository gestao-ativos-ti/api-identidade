package br.com.kyndryl.api_identidade.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import lombok.RequiredArgsConstructor;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.AuthenticationException;

import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.server.resource.BearerTokenError;
import org.springframework.security.oauth2.server.resource.web.BearerTokenAuthenticationEntryPoint;

import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.stereotype.Component;

import java.io.IOException;

@Component
@RequiredArgsConstructor
public class CustomAuthenticationEntryPoint
        implements AuthenticationEntryPoint {

    private final SecurityErrorWriter securityErrorWriter;

    private final AuditoriaSeguranca auditoriaSeguranca;

    private final BearerTokenAuthenticationEntryPoint delegate =
            new BearerTokenAuthenticationEntryPoint();

    @Override
    public void commence(
            HttpServletRequest request,
            HttpServletResponse response,
            AuthenticationException authException
    ) throws IOException {

        AuthenticationException excecaoSegura = authException;

        if (authException instanceof OAuth2AuthenticationException oauth) {

            OAuth2Error erro = oauth.getError();

            if (erro instanceof BearerTokenError bearer) {

                erro = new BearerTokenError(
                        bearer.getErrorCode(),
                        bearer.getHttpStatus(),
                        null,
                        null
                );

            } else {

                erro = new OAuth2Error(
                        erro.getErrorCode()
                );
            }

            excecaoSegura =
                    new OAuth2AuthenticationException(erro);
        }

        delegate.commence(
                request,
                response,
                excecaoSegura
        );

        HttpStatus status = HttpStatus.valueOf(
                response.getStatus()
        );

        // Registrar tokens rejeitados pelo Spring Security
        if (status == HttpStatus.UNAUTHORIZED
                && authException instanceof OAuth2AuthenticationException oauth
                && "invalid_token".equals(
                oauth.getError().getErrorCode()
        )) {

            auditoriaSeguranca.registrarTokenRejeitado(request);
        }

        String mensagem = status == HttpStatus.BAD_REQUEST
                ? "Requisição de autenticação inválida."
                : "Token ausente, inválido, expirado ou revogado.";

        securityErrorWriter.escrever(
                request,
                response,
                status,
                mensagem
        );
    }
}