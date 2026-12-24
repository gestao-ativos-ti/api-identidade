package br.com.kyndryl.api_identidade.security;

import br.com.kyndryl.api_identidade.entities.Usuario;
import br.com.kyndryl.api_identidade.repositories.UsuarioRepository;

import lombok.RequiredArgsConstructor;

import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;

import java.util.Objects;
import java.util.UUID;

@Component
@RequiredArgsConstructor
public class SessaoValidator
        implements OAuth2TokenValidator<Jwt> {

    private final UsuarioRepository usuarioRepository;

    @Override
    public OAuth2TokenValidatorResult validate(Jwt jwt) {

        // 1. Recuperar as informações do token
        Object usuarioIdClaim = jwt.getClaim("usuario_id");

        Object versaoSessaoClaim = jwt.getClaim("versao_sessao");

        // 2. Verificar se o identificador está presente
        if (!(usuarioIdClaim instanceof String usuarioId)) {
            return tokenInvalido();
        }

        // 3. Verificar se a versão é um número inteiro
        if (!(versaoSessaoClaim instanceof Integer)
                && !(versaoSessaoClaim instanceof Long)) {

            return tokenInvalido();
        }

        Long versaoToken =
                ((Number) versaoSessaoClaim).longValue();

        // 4. Converter o identificador para UUID
        UUID id;

        try {

            id = UUID.fromString(usuarioId);

        } catch (IllegalArgumentException e) {

            return tokenInvalido();
        }

        // 5. Buscar o usuário no banco de dados
        Usuario usuario = usuarioRepository
                .findById(id)
                .orElse(null);

        // 6. Verificar se o usuário existe
        if (usuario == null) {

            return tokenInvalido();
        }

        // 7. Verificar se o usuário está ativo
        if (!Boolean.TRUE.equals(usuario.getAtivo())) {

            return tokenInvalido();
        }

        // 8. Verificar se o login corresponde ao usuário
        if (!Objects.equals(
                usuario.getLogin(),
                jwt.getSubject())) {

            return tokenInvalido();
        }

        // 9. Comparar as versões da sessão
        if (!Objects.equals(
                usuario.getVersaoSessao(),
                versaoToken)) {

            return tokenInvalido();
        }

        // 10. Sessão válida
        return OAuth2TokenValidatorResult.success();
    }

    // Retornar uma falha de validação
    private OAuth2TokenValidatorResult tokenInvalido() {

        return OAuth2TokenValidatorResult.failure(
                new OAuth2Error(
                        "invalid_token",
                        "Sessão inválida ou encerrada.",
                        null
                )
        );
    }
}