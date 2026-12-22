package br.com.kyndryl.api_identidade.services;

import br.com.kyndryl.api_identidade.dtos.LoginRequest;
import br.com.kyndryl.api_identidade.dtos.LoginResponse;
import lombok.RequiredArgsConstructor;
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

@Service
@RequiredArgsConstructor
public class AuthService {

    private final AuthenticationManager authenticationManager;
    private final JwtEncoder jwtEncoder;

    public LoginResponse autenticar(LoginRequest request) {

        //Autenticar as credenciais do usuário
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        request.login(),
                        request.senha()
                )
        );

        //Definir o horário e a validade do token
        Instant agora = Instant.now();

        long expiresIn = 3600L;

        //Recuperar os perfis e permissões do usuário
        List<String> authorities = authentication
                .getAuthorities()
                .stream()
                .map(GrantedAuthority::getAuthority)
                .toList();

        //Definir as informações do token jwt
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer("api-identidade")
                .subject(authentication.getName())
                .issuedAt(agora)
                .expiresAt(agora.plusSeconds(expiresIn))
                .claim("authorities", authorities)
                .build();

        //Definir o algoritmo de assinatura
        JwsHeader header = JwsHeader
                .with(SignatureAlgorithm.RS256)
                .build();

        //Gerar o token JWT
        String token = jwtEncoder.encode(
            JwtEncoderParameters.from(header, claims)
        ).getTokenValue();

        //Retornar o DTO de resposta
        return new LoginResponse(
            token,
            "Bearer",
                expiresIn
        );
    }
}
