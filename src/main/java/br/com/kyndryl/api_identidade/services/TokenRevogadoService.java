package br.com.kyndryl.api_identidade.services;

import br.com.kyndryl.api_identidade.entities.TokenRevogado;
import br.com.kyndryl.api_identidade.enums.TipoEventoAuditoria;
import br.com.kyndryl.api_identidade.repositories.TokenRevogadoRepository;

import lombok.RequiredArgsConstructor;

import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class TokenRevogadoService {

    private final TokenRevogadoRepository tokenRevogadoRepository;
    private final AuditoriaService auditoriaService;

    // Margem de segurança após a expiração do JWT
    private static final Duration MARGEM_SEGURANCA =
            Duration.ofMinutes(2);

    // 1. Revogar um token
    @Transactional
    public void revogar(Jwt jwt) {

        // Recuperar o identificador único do token
        String jti = jwt.getId();

        // Validar os dados obrigatórios do token
        if (jti == null || jti.isBlank()
                || jwt.getExpiresAt() == null) {

            throw new IllegalStateException(
                    "Token sem identificador ou data de expiração."
            );
        }

        // Evitar revogações sequenciais duplicadas
        if (estaRevogado(jti)) {
            return;
        }

        // Recuperar o identificador do usuário autenticado
        UUID usuarioId = UUID.fromString(
                jwt.getClaimAsString("usuario_id")
        );

        // Construir a entidade TokenRevogado
        TokenRevogado tokenRevogado = new TokenRevogado();

        tokenRevogado.setJti(jti);

        tokenRevogado.setRevogadoEm(Instant.now());

        tokenRevogado.setExpiraEm(jwt.getExpiresAt());

        // Persistir o token revogado
        tokenRevogadoRepository.save(tokenRevogado);

        // Registrar o evento de logout
        auditoriaService.registrarOperacao(
                TipoEventoAuditoria.LOGOUT,
                "USUARIO",
                usuarioId,
                "Logout realizado com sucesso."
        );
    }

    // 2. Verificar se um token foi revogado
    public boolean estaRevogado(String jti) {

        return tokenRevogadoRepository.existsById(jti);
    }

    // 3. Excluir registros de tokens expirados
    @Transactional
    public int limparTokensExpirados() {

        Instant limite = Instant.now()
                .minus(MARGEM_SEGURANCA);

        return tokenRevogadoRepository
                .excluirTokensExpirados(limite);
    }
}