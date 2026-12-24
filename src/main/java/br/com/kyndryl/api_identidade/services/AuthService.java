package br.com.kyndryl.api_identidade.services;

import br.com.kyndryl.api_identidade.dtos.LoginRequest;
import br.com.kyndryl.api_identidade.dtos.LoginResponse;
import br.com.kyndryl.api_identidade.security.UsuarioDetails;

import com.nimbusds.jose.jwk.RSAKey;

import lombok.RequiredArgsConstructor;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class AuthService {

    private final AuthenticationManager authenticationManager;
    private final JwtEncoder jwtEncoder;
    private final RSAKey jwkPublica;

    @Value("${app.jwt.issuer}")
    private String issuer;

    @Value("${app.jwt.expiration-seconds}")
    private long expirationSeconds;

    public LoginResponse autenticar(LoginRequest request) {

        // 1. Autenticar as credenciais do usuário
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        request.login(),
                        request.senha()
                )
        );

        // 2. Recuperar os dados personalizados do usuário
        UsuarioDetails usuarioDetails =
                (UsuarioDetails) authentication.getPrincipal();

        // 3. Definir o horário e a validade do token
        Instant agora = Instant.now();

        long expiresIn = expirationSeconds;

        // 4. Recuperar os perfis e permissões do usuário
        List<String> authorities = authentication
                .getAuthorities()
                .stream()
                .map(GrantedAuthority::getAuthority)
                .toList();

        // 5. Definir as informações do token JWT
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .id(UUID.randomUUID().toString())
                .issuer(issuer)
                .subject(authentication.getName())
                .issuedAt(agora)
                .expiresAt(agora.plusSeconds(expiresIn))
                .claim("authorities", authorities)
                .claim("usuario_id", usuarioDetails.getId().toString())
                .claim("versao_sessao", usuarioDetails.getVersaoSessao())
                .build();

        // 6. Definir o cabeçalho do token JWT
        JwsHeader header = JwsHeader
                .with(SignatureAlgorithm.RS256)
                .type("JWT")
                .keyId(jwkPublica.getKeyID())
                .build();

        // 7. Gerar o token JWT
        String token = jwtEncoder.encode(
                JwtEncoderParameters.from(header, claims)
        ).getTokenValue();

        // 8. Retornar o DTO de resposta
        return new LoginResponse(
                token,
                "Bearer",
                expiresIn
        );
    }
}