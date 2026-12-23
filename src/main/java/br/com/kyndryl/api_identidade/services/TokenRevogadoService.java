package br.com.kyndryl.api_identidade.services;

import br.com.kyndryl.api_identidade.entities.TokenRevogado;
import br.com.kyndryl.api_identidade.repositories.TokenRevogadoRepository;

import lombok.RequiredArgsConstructor;

import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;

@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class TokenRevogadoService {

    private final TokenRevogadoRepository
            tokenRevogadoRepository;

    // Revogar um token
    @Transactional
    public void revogar(Jwt jwt) {

        TokenRevogado tokenRevogado = new TokenRevogado();

        tokenRevogado.setJti(jwt.getId());

        tokenRevogado.setRevogadoEm(Instant.now());

        tokenRevogado.setExpiraEm(jwt.getExpiresAt());

        tokenRevogadoRepository.save(tokenRevogado);
    }

    // Verificar se o token foi revogado
    public boolean estaRevogado(String jti) {

        return tokenRevogadoRepository.existsById(jti);
    }
}