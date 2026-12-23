package br.com.kyndryl.api_identidade.security;

import br.com.kyndryl.api_identidade.services.TokenRevogadoService;

import lombok.RequiredArgsConstructor;

import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;

@Component
@RequiredArgsConstructor
public class TokenRevogadoValidator
        implements OAuth2TokenValidator<Jwt> {

    private final TokenRevogadoService
            tokenRevogadoService;

    @Override
    public OAuth2TokenValidatorResult validate(Jwt jwt) {

        String jti = jwt.getId();

        // Verificar se o token possui identificador e expiração
        if (jti == null || jti.isBlank()
                || jwt.getExpiresAt() == null) {

            return OAuth2TokenValidatorResult.failure(
                    new OAuth2Error(
                            "invalid_token",
                            "Token sem identificador ou expiração.",
                            null
                    )
            );
        }

        // Verificar se o token foi revogado
        if (tokenRevogadoService.estaRevogado(jti)) {

            return OAuth2TokenValidatorResult.failure(
                    new OAuth2Error(
                            "invalid_token",
                            "Token revogado.",
                            null
                    )
            );
        }

        return OAuth2TokenValidatorResult.success();
    }
}