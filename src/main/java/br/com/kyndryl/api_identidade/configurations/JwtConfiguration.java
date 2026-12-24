package br.com.kyndryl.api_identidade.configurations;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.Resource;
import org.springframework.security.converter.RsaKeyConverters;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import java.io.IOException;
import java.io.InputStream;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import br.com.kyndryl.api_identidade.security.TokenRevogadoValidator;

import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import br.com.kyndryl.api_identidade.security.SessaoValidator;

@Configuration
public class JwtConfiguration {

    @Value("${app.jwt.private-key}")
    private Resource privateKeyResource;

    @Value("${app.jwt.public-key}")
    private Resource publicKeyResource;

    @Value("${app.jwt.issuer}")
    private String issuer;

    // Carregar a chave privada
    @Bean
    public RSAPrivateKey rsaPrivateKey() throws IOException {

        try (InputStream inputStream =
                     privateKeyResource.getInputStream()) {

            return RsaKeyConverters.pkcs8()
                    .convert(inputStream);
        }
    }

    // Carregar a chave pública
    @Bean
    public RSAPublicKey rsaPublicKey() throws IOException {

        try (InputStream inputStream =
                     publicKeyResource.getInputStream()) {

            return RsaKeyConverters.x509()
                    .convert(inputStream);
        }
    }

    // Configurar a geração dos tokens JWT
    @Bean
    public JwtEncoder jwtEncoder(
            RSAPublicKey publicKey,
            RSAPrivateKey privateKey,
            RSAKey jwkPublica) {

        if (!publicKey.getModulus()
                .equals(privateKey.getModulus())) {

            throw new IllegalStateException(
                    "As chaves RSA não pertencem ao mesmo par."
            );
        }

        return NimbusJwtEncoder
                .withKeyPair(publicKey, privateKey)
                .jwkPostProcessor(builder ->
                        builder.keyID(jwkPublica.getKeyID())
                )
                .build();
    }

    // Configurar a validação dos tokens JWT
    @Bean
    public JwtDecoder jwtDecoder(
            RSAPublicKey publicKey,
            TokenRevogadoValidator tokenRevogadoValidator,
            SessaoValidator sessaoValidator) {

        NimbusJwtDecoder decoder = NimbusJwtDecoder
                .withPublicKey(publicKey)
                .build();

        decoder.setJwtValidator(
                new DelegatingOAuth2TokenValidator<>(
                        JwtValidators.createDefaultWithIssuer(issuer),
                        tokenRevogadoValidator,
                        sessaoValidator
                )
        );

        return decoder;
    }

    // Construir a representação pública da chave RSA
    @Bean
    public RSAKey jwkPublica(RSAPublicKey publicKey)
            throws JOSEException {

        return new RSAKey.Builder(publicKey)
                .keyUse(KeyUse.SIGNATURE)
                .algorithm(JWSAlgorithm.RS256)
                .keyIDFromThumbprint()
                .build();
    }
}