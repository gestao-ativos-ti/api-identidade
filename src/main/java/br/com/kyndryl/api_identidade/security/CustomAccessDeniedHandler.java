package br.com.kyndryl.api_identidade.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import lombok.RequiredArgsConstructor;

import org.springframework.http.HttpStatus;

import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.web.access.AccessDeniedHandler;

import org.springframework.security.oauth2.server.resource.web.access.BearerTokenAccessDeniedHandler;

import org.springframework.stereotype.Component;

import java.io.IOException;

@Component
@RequiredArgsConstructor
public class CustomAccessDeniedHandler
        implements AccessDeniedHandler {

    private final SecurityErrorWriter securityErrorWriter;

    private final AuditoriaSeguranca auditoriaSeguranca;

    private final BearerTokenAccessDeniedHandler delegate =
            new BearerTokenAccessDeniedHandler();

    @Override
    public void handle(
            HttpServletRequest request,
            HttpServletResponse response,
            AccessDeniedException accessDeniedException
    ) throws IOException {

        // Registrar tentativa de acesso sem autorização
        auditoriaSeguranca.registrarAcessoNegado(request);

        // Preservar o comportamento padrão do Spring Security
        delegate.handle(
                request,
                response,
                accessDeniedException
        );

        // Retornar a resposta JSON personalizada
        securityErrorWriter.escrever(
                request,
                response,
                HttpStatus.FORBIDDEN,
                "Você não possui permissão para acessar este recurso."
        );
    }
}