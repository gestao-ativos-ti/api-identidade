package br.com.kyndryl.api_identidade.services;

import br.com.kyndryl.api_identidade.dtos.LoginRequest;
import br.com.kyndryl.api_identidade.dtos.LoginResponse;
import br.com.kyndryl.api_identidade.enums.ResultadoControleLogin;
import br.com.kyndryl.api_identidade.security.UsuarioDetails;
import com.nimbusds.jose.jwk.RSAKey;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.AccountStatusException;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Slf4j
@Service
@RequiredArgsConstructor
public class AuthService {

    private final AuthenticationManager authenticationManager;
    private final JwtEncoder jwtEncoder;
    private final RSAKey jwkPublica;
    private final AuditoriaService auditoriaService;
    private final ControleLoginService controleLoginService;

    @Value("${app.jwt.issuer}")
    private String issuer;

    @Value("${app.jwt.expiration-seconds}")
    private long expirationSeconds;

    public LoginResponse autenticar(LoginRequest request) {
        String login = request.login();

        // Uma tentativa durante o bloqueio não altera o contador nem o prazo.
        if (controleLoginService.estaBloqueado(login)) {
            auditarTentativaBloqueada(login);
            throw credenciaisInvalidas();
        }

        Authentication authentication;
        try {
            authentication = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(login, request.senha())
            );
        } catch (BadCredentialsException | UsernameNotFoundException exception) {
            registrarFalhaCredenciais(login);
            throw credenciaisInvalidas();
        } catch (AccountStatusException exception) {
            // Conta desativada ou expirada não conta como erro de senha.
            auditarFalhaLogin(login);
            throw credenciaisInvalidas();
        }

        if (!(authentication.getPrincipal() instanceof UsuarioDetails usuario)) {
            throw new AuthenticationServiceException(
                    "O provedor de autenticação não retornou UsuarioDetails."
            );
        }

        // Confere novamente o bloqueio, o estado da conta e a versão da sessão.
        // O controle só limpa as tentativas quando a confirmação é positiva.
        if (!controleLoginService.confirmarLogin(
                usuario.getId(), usuario.getVersaoSessao())) {
            if (controleLoginService.estaBloqueado(login)) {
                auditarTentativaBloqueada(login);
            } else {
                auditarFalhaLogin(login);
            }
            throw credenciaisInvalidas();
        }

        String token = gerarToken(authentication, usuario);
        auditarLoginSucesso(usuario);
        return new LoginResponse(token, "Bearer", expirationSeconds);
    }

    private void registrarFalhaCredenciais(String login) {
        ResultadoControleLogin resultado = controleLoginService.registrarFalha(login);

        // Outra requisição pode ter bloqueado a conta durante a autenticação.
        if (resultado == ResultadoControleLogin.CONTA_BLOQUEADA) {
            auditarTentativaBloqueada(login);
            return;
        }

        auditarFalhaLogin(login);
        if (resultado == ResultadoControleLogin.BLOQUEIO_APLICADO) {
            auditarBloqueioTemporario(login);
        }
    }

    private BadCredentialsException credenciaisInvalidas() {
        return new BadCredentialsException("Credenciais inválidas.");
    }

    private String gerarToken(Authentication authentication, UsuarioDetails usuario) {
        Instant agora = Instant.now();
        List<String> authorities = authentication.getAuthorities()
                .stream()
                .map(GrantedAuthority::getAuthority)
                .toList();

        JwtClaimsSet claims = JwtClaimsSet.builder()
                .id(UUID.randomUUID().toString())
                .issuer(issuer)
                .subject(authentication.getName())
                .issuedAt(agora)
                .expiresAt(agora.plusSeconds(expirationSeconds))
                .claim("authorities", authorities)
                .claim("usuario_id", usuario.getId().toString())
                .claim("versao_sessao", usuario.getVersaoSessao())
                .build();

        JwsHeader header = JwsHeader.with(SignatureAlgorithm.RS256)
                .type("JWT")
                .keyId(jwkPublica.getKeyID())
                .build();

        return jwtEncoder.encode(JwtEncoderParameters.from(header, claims))
                .getTokenValue();
    }

    private void auditarLoginSucesso(UsuarioDetails usuario) {
        auditar("LOGIN_SUCESSO", () -> auditoriaService.registrarLoginSucesso(
                usuario.getId(), usuario.getUsername()
        ));
    }

    private void auditarFalhaLogin(String login) {
        auditar("LOGIN_FALHA", () -> auditoriaService.registrarFalhaLogin(login));
    }

    private void auditarBloqueioTemporario(String login) {
        auditar("BLOQUEIO_TEMPORARIO",
                () -> auditoriaService.registrarBloqueioTemporario(login));
    }

    private void auditarTentativaBloqueada(String login) {
        auditar("TENTATIVA_LOGIN_BLOQUEADO",
                () -> auditoriaService.registrarTentativaLoginBloqueado(login));
    }

    // Somente falhas de auditoria são toleradas. O controle de bloqueio é obrigatório.
    private void auditar(String evento, Runnable gravacao) {
        try {
            gravacao.run();
        } catch (RuntimeException exception) {
            log.error("Falha de auditoria no evento {}. Tipo: {}",
                    evento, exception.getClass().getSimpleName());
        }
    }
}
