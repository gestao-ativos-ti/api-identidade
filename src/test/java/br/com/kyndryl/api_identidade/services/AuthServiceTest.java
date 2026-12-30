package br.com.kyndryl.api_identidade.services;

import br.com.kyndryl.api_identidade.dtos.LoginRequest;
import br.com.kyndryl.api_identidade.dtos.LoginResponse;
import br.com.kyndryl.api_identidade.security.UsuarioDetails;
import com.nimbusds.jose.jwk.RSAKey;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.*;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static br.com.kyndryl.api_identidade.enums.ResultadoControleLogin.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuthServiceTest {

    private static final String LOGIN = "tecnico.teste";
    private static final LoginRequest PEDIDO = new LoginRequest(LOGIN, "SenhaTeste9!");
    private static final UUID ID = UUID.randomUUID();
    private static final Long VERSAO = 3L;
    private static final String EMISSOR = "api-identidade-teste";
    private static final long VALIDADE = 900L;
    private static final String KID = "chave-teste";
    private static final String TOKEN = "jwt-simulado";

    @Mock private AuthenticationManager autenticador;
    @Mock private JwtEncoder encoder;
    @Mock private RSAKey chave;
    @Mock private AuditoriaService auditoria;
    @Mock private ControleLoginService controle;
    @Mock private UsuarioDetails usuario;

    private AuthService service;

    @BeforeEach
    void preparar() {
        service = new AuthService(autenticador, encoder, chave, auditoria, controle);
        // Sem contexto Spring, os campos @Value precisam de valores de teste.
        ReflectionTestUtils.setField(service, "issuer", EMISSOR);
        ReflectionTestUtils.setField(service, "expirationSeconds", VALIDADE);
    }

    // 1. Login válido e parâmetros entregues ao assinador

    @Test
    void encaminhaCredenciaisConfirmaSessaoEEmiteTokenAntesDeAuditar() {
        prepararSucesso();

        LoginResponse resposta = service.autenticar(PEDIDO);

        assertEquals(new LoginResponse(TOKEN, "Bearer", VALIDADE), resposta);
        var entrada = ArgumentCaptor.forClass(Authentication.class);
        var ordem = inOrder(controle, autenticador, encoder, auditoria);
        ordem.verify(controle).estaBloqueado(LOGIN);
        ordem.verify(autenticador).authenticate(entrada.capture());
        assertEquals(LOGIN, entrada.getValue().getPrincipal());
        assertEquals(PEDIDO.senha(), entrada.getValue().getCredentials());
        assertFalse(entrada.getValue().isAuthenticated());
        ordem.verify(controle).confirmarLogin(ID, VERSAO);
        ordem.verify(encoder).encode(any(JwtEncoderParameters.class));
        ordem.verify(auditoria).registrarLoginSucesso(ID, LOGIN);
        verify(controle, never()).registrarFalha(anyString());
        verifyNoMoreInteractions(auditoria);
    }

    @Test
    void enviaIdentidadePermissoesEValidadeAoEncoder() {
        prepararSucesso();
        Instant inicio = Instant.now();
        service.autenticar(PEDIDO);
        Instant fim = Instant.now();

        var parametros = ArgumentCaptor.forClass(JwtEncoderParameters.class);
        verify(encoder).encode(parametros.capture());
        var claims = parametros.getValue().getClaims();
        assertEquals(EMISSOR, claims.getClaims().get("iss"));
        assertEquals(LOGIN, claims.getSubject());
        assertEquals(ID.toString(), claims.getClaims().get("usuario_id"));
        assertEquals(VERSAO, claims.getClaims().get("versao_sessao"));
        assertEquals(List.of("ROLE_TECNICO", "CRIAR_SOLICITACAO"),
                claims.getClaims().get("authorities"));
        assertFalse(claims.getIssuedAt().isBefore(inicio));
        assertFalse(claims.getIssuedAt().isAfter(fim));
        assertEquals(claims.getIssuedAt().plusSeconds(VALIDADE), claims.getExpiresAt());
        assertFalse(claims.getClaims().containsKey("senha"));
    }

    @Test
    void solicitaAssinaturaRs256ComIdentificadorDaChavePublica() {
        prepararSucesso();
        service.autenticar(PEDIDO);

        var parametros = ArgumentCaptor.forClass(JwtEncoderParameters.class);
        verify(encoder).encode(parametros.capture());
        var header = parametros.getValue().getJwsHeader();
        assertNotNull(header);
        assertEquals(SignatureAlgorithm.RS256, header.getAlgorithm());
        assertEquals("JWT", header.getType());
        assertEquals(KID, header.getKeyId());
    }

    @Test
    void doisLoginsGeramIdentificadoresDeTokenDistintos() {
        prepararSucesso();
        service.autenticar(PEDIDO);
        service.autenticar(PEDIDO);

        var parametros = ArgumentCaptor.forClass(JwtEncoderParameters.class);
        verify(encoder, times(2)).encode(parametros.capture());
        var valores = parametros.getAllValues();
        UUID primeiro = UUID.fromString(valores.get(0).getClaims().getId());
        UUID segundo = UUID.fromString(valores.get(1).getClaims().getId());
        assertNotEquals(primeiro, segundo);
    }

    // 2. Credenciais inválidas, bloqueio e mudanças durante o login

    @Test
    void bloqueioInicialImpedeAutenticacaoSemContabilizarNovaFalha() {
        when(controle.estaBloqueado(LOGIN)).thenReturn(true);

        verificarRecusa();

        verifyNoInteractions(autenticador);
        verify(controle).estaBloqueado(LOGIN);
        verifyNoMoreInteractions(controle);
        verify(auditoria).registrarTentativaLoginBloqueado(LOGIN);
        verifyNoMoreInteractions(auditoria);
    }

    @Test
    void senhaErradaRegistraFalhaSemBloquearAntesDoLimite() {
        simularSenhaErrada();
        when(controle.registrarFalha(LOGIN)).thenReturn(FALHA_REGISTRADA);

        verificarRecusa();

        verify(controle).registrarFalha(LOGIN);
        verify(auditoria).registrarFalhaLogin(LOGIN);
        verifyNoMoreInteractions(auditoria);
    }

    @Test
    void usuarioInexistenteRecebeMesmaMensagemDeSenhaErrada() {
        when(autenticador.authenticate(any(Authentication.class)))
                .thenThrow(new UsernameNotFoundException("Usuário ausente"));
        when(controle.registrarFalha(LOGIN)).thenReturn(USUARIO_NAO_ENCONTRADO);

        verificarRecusa();

        verify(auditoria).registrarFalhaLogin(LOGIN);
        verifyNoMoreInteractions(auditoria);
    }

    @Test
    void usuarioDesativadoNaoAcumulaErrosDeSenha() {
        when(autenticador.authenticate(any(Authentication.class)))
                .thenThrow(new DisabledException("Conta inativa"));

        verificarRecusa();

        verify(controle, never()).registrarFalha(anyString());
        verify(auditoria).registrarFalhaLogin(LOGIN);
        verifyNoMoreInteractions(auditoria);
    }

    @Test
    void atingirLimiteRegistraFalhaEBloqueioTemporario() {
        simularSenhaErrada();
        when(controle.registrarFalha(LOGIN)).thenReturn(BLOQUEIO_APLICADO);

        verificarRecusa();

        verify(auditoria).registrarFalhaLogin(LOGIN);
        verify(auditoria).registrarBloqueioTemporario(LOGIN);
        verifyNoMoreInteractions(auditoria);
    }

    @Test
    void bloqueioPorOutraTentativaNaoDuplicaEventoDeBloqueio() {
        simularSenhaErrada();
        when(controle.registrarFalha(LOGIN)).thenReturn(CONTA_BLOQUEADA);

        verificarRecusa();

        verify(auditoria).registrarTentativaLoginBloqueado(LOGIN);
        verifyNoMoreInteractions(auditoria);
    }

    @Test
    void sessaoNaoConfirmadaImpedeEmissaoMesmoComSenhaCorreta() {
        autenticarCredenciais();
        when(controle.confirmarLogin(ID, VERSAO)).thenReturn(false);

        verificarRecusa();

        verify(controle).confirmarLogin(ID, VERSAO);
        verify(auditoria).registrarFalhaLogin(LOGIN);
        verifyNoMoreInteractions(auditoria);
    }

    @Test
    void bloqueioEntreAutenticacaoEConfirmacaoImpedeEmissao() {
        autenticarCredenciais();
        when(controle.estaBloqueado(LOGIN)).thenReturn(false, true);
        when(controle.confirmarLogin(ID, VERSAO)).thenReturn(false);

        verificarRecusa();

        verify(controle, times(2)).estaBloqueado(LOGIN);
        verify(auditoria).registrarTentativaLoginBloqueado(LOGIN);
        verifyNoMoreInteractions(auditoria);
    }

    // 3. Falhas técnicas e indisponibilidade da auditoria

    @Test
    void principalIncompativelInterrompeLogin() {
        var inesperado = new UsernamePasswordAuthenticationToken(LOGIN, null, List.of());
        when(autenticador.authenticate(any(Authentication.class))).thenReturn(inesperado);

        assertThrows(AuthenticationServiceException.class, () -> service.autenticar(PEDIDO));

        verifyNoInteractions(encoder, auditoria);
    }

    @Test
    void indisponibilidadeDoControleDeLoginImpedeEmissao() {
        autenticarCredenciais();
        when(controle.confirmarLogin(ID, VERSAO))
                .thenThrow(new IllegalStateException("Controle indisponível"));

        assertThrows(IllegalStateException.class, () -> service.autenticar(PEDIDO));

        verifyNoInteractions(encoder, auditoria);
    }

    @Test
    void falhaNaEmissaoNaoRegistraLoginBemSucedido() {
        prepararAssinatura();
        when(encoder.encode(any(JwtEncoderParameters.class)))
                .thenThrow(new JwtEncodingException("Falha simulada"));

        assertThrows(JwtEncodingException.class, () -> service.autenticar(PEDIDO));

        verifyNoInteractions(auditoria);
    }

    @Test
    void falhaDeAuditoriaPreservaLoginBemSucedido() {
        prepararSucesso();
        doThrow(new IllegalStateException("Auditoria indisponível"))
                .when(auditoria).registrarLoginSucesso(ID, LOGIN);

        assertEquals(new LoginResponse(TOKEN, "Bearer", VALIDADE), service.autenticar(PEDIDO));
        verify(auditoria).registrarLoginSucesso(ID, LOGIN);
    }

    @Test
    void falhaDeAuditoriaPreservaRecusaEPermiteAuditarBloqueio() {
        simularSenhaErrada();
        when(controle.registrarFalha(LOGIN)).thenReturn(BLOQUEIO_APLICADO);
        doThrow(new IllegalStateException("Auditoria indisponível"))
                .when(auditoria).registrarFalhaLogin(LOGIN);

        verificarRecusa();

        verify(auditoria).registrarFalhaLogin(LOGIN);
        verify(auditoria).registrarBloqueioTemporario(LOGIN);
    }

    // Auxiliares: somente os cenários que usam cada simulação a configuram.
    private void autenticarCredenciais() {
        when(usuario.getId()).thenReturn(ID);
        when(usuario.getVersaoSessao()).thenReturn(VERSAO);
        var autenticado = new UsernamePasswordAuthenticationToken(usuario, null, List.of(
                new SimpleGrantedAuthority("ROLE_TECNICO"),
                new SimpleGrantedAuthority("CRIAR_SOLICITACAO")
        ));
        when(autenticador.authenticate(any(Authentication.class))).thenReturn(autenticado);
    }

    private void prepararAssinatura() {
        autenticarCredenciais();
        when(usuario.getUsername()).thenReturn(LOGIN);
        when(controle.confirmarLogin(ID, VERSAO)).thenReturn(true);
        when(chave.getKeyID()).thenReturn(KID);
    }

    private void prepararSucesso() {
        prepararAssinatura();
        Jwt jwt = Jwt.withTokenValue(TOKEN).header("alg", "RS256").subject(LOGIN).build();
        when(encoder.encode(any(JwtEncoderParameters.class))).thenReturn(jwt);
    }

    private void simularSenhaErrada() {
        when(autenticador.authenticate(any(Authentication.class)))
                .thenThrow(new BadCredentialsException("Senha incorreta"));
    }

    private void verificarRecusa() {
        var erro = assertThrows(BadCredentialsException.class, () -> service.autenticar(PEDIDO));
        assertEquals("Credenciais inválidas.", erro.getMessage());
        verifyNoInteractions(encoder);
    }
}
