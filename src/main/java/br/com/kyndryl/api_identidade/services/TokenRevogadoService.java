package br.com.kyndryl.api_identidade.services;

import br.com.kyndryl.api_identidade.entities.TokenRevogado;
import br.com.kyndryl.api_identidade.repositories.TokenRevogadoRepository;

import lombok.RequiredArgsConstructor;

import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.Duration;

@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class TokenRevogadoService {

    private final TokenRevogadoRepository
            tokenRevogadoRepository;

    // Margem de segurança após a expiração do JWT
    private static final Duration MARGEM_SEGURANCA =
            Duration.ofMinutes(2);

    // 1. Revogar um token
    @Transactional
    public void revogar(Jwt jwt) {

        TokenRevogado tokenRevogado = new TokenRevogado();

        tokenRevogado.setJti(jwt.getId());

        tokenRevogado.setRevogadoEm(Instant.now());

        tokenRevogado.setExpiraEm(jwt.getExpiresAt());

        tokenRevogadoRepository.save(tokenRevogado);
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