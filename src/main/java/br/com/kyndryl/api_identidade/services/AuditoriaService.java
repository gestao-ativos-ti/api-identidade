package br.com.kyndryl.api_identidade.services;

import br.com.kyndryl.api_identidade.entities.EventoAuditoria;
import br.com.kyndryl.api_identidade.enums.TipoEventoAuditoria;
import br.com.kyndryl.api_identidade.enums.ResultadoAuditoria;
import br.com.kyndryl.api_identidade.repositories.EventoAuditoriaRepository;

import lombok.RequiredArgsConstructor;

import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import org.springframework.stereotype.Service;

import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.util.Objects;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class AuditoriaService {

    private final EventoAuditoriaRepository eventoAuditoriaRepository;

    // 1. Registrar uma operação realizada por usuário autenticado

    @Transactional(propagation = Propagation.MANDATORY)
    public void registrarOperacao(
            TipoEventoAuditoria tipoEvento,
            String tipoRecurso,
            UUID recursoId,
            String descricao
    ) {

        Jwt jwt = recuperarJwt();

        UUID usuarioId = recuperarUsuarioId(jwt);

        String usuarioLogin = jwt.getSubject();

        persistirEvento(
                tipoEvento,
                ResultadoAuditoria.SUCESSO,
                usuarioId,
                usuarioLogin,
                null,
                tipoRecurso,
                recursoId,
                descricao
        );
    }

    // 2. Registrar autenticação bem-sucedida

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void registrarLoginSucesso(
            UUID usuarioId,
            String usuarioLogin
    ) {

        Objects.requireNonNull(usuarioId);
        Objects.requireNonNull(usuarioLogin);

        persistirEvento(
                TipoEventoAuditoria.LOGIN,
                ResultadoAuditoria.SUCESSO,
                usuarioId,
                usuarioLogin,
                null,
                "USUARIO",
                usuarioId,
                "Autenticação realizada com sucesso."
        );
    }

    // 3. Registrar tentativa de autenticação malsucedida

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void registrarFalhaLogin(String loginInformado) {

        persistirEvento(
                TipoEventoAuditoria.LOGIN,
                ResultadoAuditoria.FALHA,
                null,
                null,
                sanitizarLogin(loginInformado),
                "AUTENTICACAO",
                null,
                "Não foi possível autenticar o usuário."
        );
    }

    // 4. Recuperar o JWT do usuário autenticado

    private Jwt recuperarJwt() {

        Authentication authentication =
                SecurityContextHolder
                        .getContext()
                        .getAuthentication();

        if (authentication instanceof JwtAuthenticationToken jwtAuthentication
                && authentication.isAuthenticated()) {

            return jwtAuthentication.getToken();
        }

        throw new AccessDeniedException(
                "Não foi possível identificar o responsável pela operação."
        );
    }

    // 5. Sanitizar o login informado em tentativas de autenticação

    private String sanitizarLogin(String login) {

        if (login == null) {
            return null;
        }

        String loginSanitizado = login
                .replaceAll("[\\p{Cc}\\p{Cf}]", "")
                .strip();

        int quantidadeCaracteres = loginSanitizado.codePointCount(
                0,
                loginSanitizado.length()
        );

        if (quantidadeCaracteres > 150) {

            int limite = loginSanitizado.offsetByCodePoints(
                    0,
                    150
            );

            return loginSanitizado.substring(0, limite);
        }

        return loginSanitizado;
    }

    // 6. Construir e persistir o evento de auditoria

    private void persistirEvento(
            TipoEventoAuditoria tipoEvento,
            ResultadoAuditoria resultado,
            UUID usuarioId,
            String usuarioLogin,
            String loginInformado,
            String tipoRecurso,
            UUID recursoId,
            String descricao
    ) {

        EventoAuditoria evento = new EventoAuditoria(
                tipoEvento,
                resultado,
                usuarioId,
                usuarioLogin,
                loginInformado,
                tipoRecurso,
                recursoId,
                descricao
        );

        eventoAuditoriaRepository.save(evento);
    }

    // 7. Registrar tentativa de utilização de token rejeitado
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void registrarTokenRejeitado(
            String metodoHttp,
            String recurso
    ) {

        persistirEvento(
                TipoEventoAuditoria.TOKEN_REJEITADO,
                ResultadoAuditoria.FALHA,
                null,
                null,
                null,
                "ENDPOINT",
                null,
                "Token rejeitado ao acessar: "
                        + metodoHttp + " " + recurso
        );
    }

    // 8. Registrar tentativa de acesso sem autorização
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void registrarAcessoNegado(
            UUID usuarioId,
            String usuarioLogin,
            String metodoHttp,
            String recurso
    ) {

        persistirEvento(
                TipoEventoAuditoria.ACESSO_NEGADO,
                ResultadoAuditoria.NEGADO,
                usuarioId,
                usuarioLogin,
                null,
                "ENDPOINT",
                null,
                "Acesso negado ao recurso: "
                        + metodoHttp + " " + recurso
        );
    }

    // 9. Recuperar o UUID do usuário autenticado
    private UUID recuperarUsuarioId(Jwt jwt) {

        String usuarioId = jwt.getClaimAsString("usuario_id");

        if (usuarioId == null || usuarioId.isBlank()) {

            throw new AccessDeniedException(
                    "Identificador do usuário não encontrado no token."
            );
        }

        try {

            return UUID.fromString(usuarioId);

        } catch (IllegalArgumentException exception) {

            throw new AccessDeniedException(
                    "Identificador do usuário inválido."
            );
        }
    }

    // Registrar bloqueio temporário da conta
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void registrarBloqueioTemporario(
            String loginInformado
    ) {

        persistirEvento(
                TipoEventoAuditoria.BLOQUEIO_TEMPORARIO,
                ResultadoAuditoria.SUCESSO,
                null,
                null,
                sanitizarLogin(loginInformado),
                "AUTENTICACAO",
                null,
                "Bloqueio temporário aplicado por excesso "
                        + "de tentativas de autenticação."
        );
    }

    // Registrar tentativa de login em conta bloqueada
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void registrarTentativaLoginBloqueado(
            String loginInformado
    ) {

        persistirEvento(
                TipoEventoAuditoria.TENTATIVA_LOGIN_BLOQUEADO,
                ResultadoAuditoria.NEGADO,
                null,
                null,
                sanitizarLogin(loginInformado),
                "AUTENTICACAO",
                null,
                "Tentativa de autenticação durante "
                        + "bloqueio temporário."
        );
    }


}