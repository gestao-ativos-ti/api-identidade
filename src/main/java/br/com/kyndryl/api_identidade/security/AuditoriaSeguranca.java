package br.com.kyndryl.api_identidade.security;

import br.com.kyndryl.api_identidade.services.AuditoriaService;

import jakarta.servlet.http.HttpServletRequest;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;

import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerMapping;

import java.util.UUID;

@Slf4j
@Component
@RequiredArgsConstructor
public class AuditoriaSeguranca {

    private final AuditoriaService auditoriaService;

    // Identificador utilizado para evitar auditorias duplicadas
    private static final String AUDITORIA_REGISTRADA =
            AuditoriaSeguranca.class.getName() + ".REGISTRADA";

    // 1. Registrar token rejeitado
    public void registrarTokenRejeitado(
            HttpServletRequest request
    ) {

        if (auditoriaJaRegistrada(request)) {
            return;
        }

        try {

            String metodoHttp = recuperarMetodo(request);

            String recurso = recuperarRecurso(request);

            auditoriaService.registrarTokenRejeitado(
                    metodoHttp,
                    recurso
            );

            marcarAuditoriaRegistrada(request);

        } catch (RuntimeException exception) {

            log.error(
                    "Falha ao registrar auditoria de token rejeitado. Tipo: {}",
                    exception.getClass().getSimpleName()
            );
        }
    }

    // 2. Registrar acesso negado
    public void registrarAcessoNegado(
            HttpServletRequest request
    ) {

        if (auditoriaJaRegistrada(request)) {
            return;
        }

        try {

            Authentication authentication =
                    SecurityContextHolder
                            .getContext()
                            .getAuthentication();

            UUID usuarioId = null;
            String usuarioLogin = null;

            // Recuperar dados de um JWT autenticado
            if (authentication != null
                    && authentication.isAuthenticated()
                    && authentication.getPrincipal() instanceof Jwt jwt) {

                String id = jwt.getClaimAsString("usuario_id");

                if (id != null) {

                    try {
                        usuarioId = UUID.fromString(id);
                    } catch (IllegalArgumentException exception) {
                        usuarioId = null;
                    }
                }

                usuarioLogin = jwt.getSubject();
            }

            String metodoHttp = recuperarMetodo(request);

            String recurso = recuperarRecurso(request);

            auditoriaService.registrarAcessoNegado(
                    usuarioId,
                    usuarioLogin,
                    metodoHttp,
                    recurso
            );

            marcarAuditoriaRegistrada(request);

        } catch (RuntimeException exception) {

            log.error(
                    "Falha ao registrar auditoria de acesso negado. Tipo: {}",
                    exception.getClass().getSimpleName()
            );
        }
    }

    // 3. Verificar se a requisição já foi auditada
    private boolean auditoriaJaRegistrada(
            HttpServletRequest request
    ) {

        return Boolean.TRUE.equals(
                request.getAttribute(AUDITORIA_REGISTRADA)
        );
    }

    // 4. Marcar a requisição como auditada
    private void marcarAuditoriaRegistrada(
            HttpServletRequest request
    ) {

        request.setAttribute(
                AUDITORIA_REGISTRADA,
                Boolean.TRUE
        );
    }

    // 5. Recuperar o método HTTP
    private String recuperarMetodo(
            HttpServletRequest request
    ) {

        return switch (request.getMethod()) {

            case "GET", "POST", "PUT", "PATCH",
                 "DELETE", "OPTIONS", "HEAD" ->
                    request.getMethod();

            default -> "OUTRO";
        };
    }

    // 6. Recuperar o recurso sem armazenar dados sensíveis
    private String recuperarRecurso(
            HttpServletRequest request
    ) {

        Object padrao = request.getAttribute(
                HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE
        );

        if (padrao instanceof String rota
                && rota.length() <= 300) {

            return rota;
        }

        // Nos filtros, o Controller pode ainda não ter sido identificado
        String caminho = request.getRequestURI();

        if (caminho.equals("/api/usuarios")
                || caminho.startsWith("/api/usuarios/")) {
            return "/api/usuarios";
        }

        if (caminho.equals("/api/perfis")
                || caminho.startsWith("/api/perfis/")) {
            return "/api/perfis";
        }

        if (caminho.equals("/api/permissoes")
                || caminho.startsWith("/api/permissoes/")) {
            return "/api/permissoes";
        }

        if (caminho.startsWith("/api/auth/")) {
            return "/api/auth/**";
        }

        if (caminho.equals("/api/auditoria")
                || caminho.startsWith("/api/auditoria/")) {
            return "/api/auditoria";
        }

        return "RECURSO_NAO_IDENTIFICADO";
    }
}