
package br.com.kyndryl.api_identidade.configurations;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.jwt.*;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;

@Configuration
public class JwtConfiguration {

    // Gerar o par de chaves RSA
    @Bean
    public KeyPair keyPair() throws NoSuchAlgorithmException {

        KeyPairGenerator generator =
                KeyPairGenerator.getInstance("RSA");

        generator.initialize(2048);

        return generator.generateKeyPair();
    }

    // Gerar e assinar o token JWT
    @Bean
    public JwtEncoder jwtEncoder(KeyPair keyPair) {

        RSAKey rsaKey = new RSAKey.Builder(
                (RSAPublicKey) keyPair.getPublic()
        )
                .privateKey(
                        (RSAPrivateKey) keyPair.getPrivate()
                )
                .build();

        JWKSet jwkSet = new JWKSet(rsaKey);

        return new NimbusJwtEncoder(
                new ImmutableJWKSet<>(jwkSet)
        );
    }

    // Validar o token JWT
    @Bean
    public JwtDecoder jwtDecoder(KeyPair keyPair) {

        NimbusJwtDecoder decoder = NimbusJwtDecoder
                .withPublicKey(
                        (RSAPublicKey) keyPair.getPublic()
                )
                .build();

        decoder.setJwtValidator(
                JwtValidators.createDefaultWithIssuer(
                        "api-identidade"
                )
        );

        return decoder;
    }
}
