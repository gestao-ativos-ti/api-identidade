package br.com.kyndryl.api_identidade.services;

import br.com.kyndryl.api_identidade.configurations.LoginSecurityProperties;
import br.com.kyndryl.api_identidade.entities.ControleLogin;
import br.com.kyndryl.api_identidade.entities.Usuario;
import br.com.kyndryl.api_identidade.repositories.ControleLoginRepository;
import br.com.kyndryl.api_identidade.repositories.UsuarioRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import static br.com.kyndryl.api_identidade.enums.ResultadoControleLogin.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class ControleLoginServiceTest {

    // Valores exclusivos dos testes. O application.yaml não é carregado.
    private static final String LOGIN = "tecnico.teste";
    private static final UUID ID = UUID.randomUUID();
    private static final Long VERSAO = 2L;
    private static final int LIMITE = 3;
    private static final Duration JANELA = Duration.ofMinutes(10);
    private static final Duration DURACAO = Duration.ofMinutes(15);

    @Mock private ControleLoginRepository controles;
    @Mock private UsuarioRepository usuarios;
    @Mock private LoginSecurityProperties propriedades;
    @Mock private Usuario usuario;

    @InjectMocks private ControleLoginService service;

    // 1. Consulta de bloqueio

    @Test
    void loginInexistenteNaoConsultaControles() {
        when(usuarios.buscarIdPorLogin(LOGIN)).thenReturn(Optional.empty());

        assertFalse(service.estaBloqueado(LOGIN));
        verifyNoInteractions(controles);
    }

    @Test
    void usuarioSemHistoricoNaoEstaBloqueado() {
        localizarLogin();
        when(controles.findById(ID)).thenReturn(Optional.empty());

        assertFalse(service.estaBloqueado(LOGIN));
        verify(controles).findById(ID);
    }

    @Test
    void reconheceBloqueioVigente() {
        localizarLogin();
        when(controles.findById(ID)).thenReturn(Optional.of(bloquearEm(Instant.now())));

        assertTrue(service.estaBloqueado(LOGIN));
    }

    @Test
    void bloqueioExpiradoPermiteNovaTentativa() {
        localizarLogin();
        // Simula falhas antigas sem pausar a execução com Thread.sleep.
        Instant passado = Instant.now().minus(Duration.ofDays(1));
        ControleLogin controle = bloquearEm(passado);
        when(controles.findById(ID)).thenReturn(Optional.of(controle));

        assertFalse(service.estaBloqueado(LOGIN));
    }

    // 2. Registro de falhas

    @Test
    void naoCriaControleParaLoginInexistente() {
        when(usuarios.buscarIdPorLogin(LOGIN)).thenReturn(Optional.empty());

        assertEquals(USUARIO_NAO_ENCONTRADO, service.registrarFalha(LOGIN));
        verifyNoInteractions(controles);
    }

    @Test
    void usuarioRemovidoEntreConsultasNaoGeraControle() {
        localizarLogin();
        when(usuarios.buscarPorIdParaControleLogin(ID)).thenReturn(Optional.empty());

        assertEquals(USUARIO_NAO_ENCONTRADO, service.registrarFalha(LOGIN));
        verifyNoInteractions(controles);
    }

    @Test
    void primeiraFalhaCriaControleETerceiraAplicaBloqueio() {
        localizarLogin();
        localizarUsuarioParaAtualizacao();
        configurarLimites();
        when(controles.buscarParaAtualizacao(ID)).thenReturn(Optional.empty());

        assertEquals(FALHA_REGISTRADA, service.registrarFalha(LOGIN));

        // Reutiliza o objeto salvo, simulando a leitura nas tentativas seguintes.
        var captor = ArgumentCaptor.forClass(ControleLogin.class);
        verify(controles).save(captor.capture());
        ControleLogin controle = captor.getValue();
        assertFalse(controle.estaBloqueado(Instant.now()));
        when(controles.buscarParaAtualizacao(ID)).thenReturn(Optional.of(controle));

        assertEquals(FALHA_REGISTRADA, service.registrarFalha(LOGIN));
        assertEquals(BLOQUEIO_APLICADO, service.registrarFalha(LOGIN));
        assertTrue(controle.estaBloqueado(Instant.now()));
        verify(controles, times(3)).save(same(controle));
    }

    @Test
    void novaFalhaDuranteBloqueioNaoReiniciaPrazo() {
        localizarLogin();
        localizarUsuarioParaAtualizacao();
        Instant inicio = Instant.now().minusSeconds(60);
        ControleLogin controle = bloquearEm(inicio);
        when(controles.buscarParaAtualizacao(ID)).thenReturn(Optional.of(controle));

        assertEquals(CONTA_BLOQUEADA, service.registrarFalha(LOGIN));
        assertTrue(controle.estaBloqueado(Instant.now()));
        assertFalse(controle.estaBloqueado(inicio.plus(DURACAO).plusSeconds(1)));
        verify(controles, never()).save(any(ControleLogin.class));
        verifyNoInteractions(propriedades);
    }

    // 3. Confirmação após a autenticação

    @Test
    void recusaConfirmacaoParaUsuarioInexistente() {
        when(usuarios.buscarPorIdParaControleLogin(ID)).thenReturn(Optional.empty());

        assertFalse(service.confirmarLogin(ID, VERSAO));
        verifyNoInteractions(controles);
    }

    @Test
    void recusaUsuarioDesativado() {
        localizarUsuarioParaAtualizacao();
        when(usuario.getAtivo()).thenReturn(false);

        assertFalse(service.confirmarLogin(ID, VERSAO));
        verifyNoInteractions(controles);
    }

    @Test
    void recusaVersaoDeSessaoAntiga() {
        prepararUsuarioAtivo();

        assertFalse(service.confirmarLogin(ID, VERSAO - 1));
        verifyNoInteractions(controles);
    }

    @Test
    void confirmaUsuarioAtivoSemCriarHistorico() {
        prepararUsuarioAtivo();
        when(controles.buscarParaAtualizacao(ID)).thenReturn(Optional.empty());

        assertTrue(service.confirmarLogin(ID, VERSAO));
        verify(controles, never()).save(any(ControleLogin.class));
    }

    @Test
    void recusaBloqueioDetectadoNaConfirmacao() {
        prepararUsuarioAtivo();
        ControleLogin controle = bloquearEm(Instant.now());
        when(controles.buscarParaAtualizacao(ID)).thenReturn(Optional.of(controle));

        assertFalse(service.confirmarLogin(ID, VERSAO));
        assertTrue(controle.estaBloqueado(Instant.now()));
        verify(controles, never()).save(any(ControleLogin.class));
    }

    @Test
    void sucessoLimpaFalhasEReiniciaContagem() {
        prepararUsuarioAtivo();
        ControleLogin controle = new ControleLogin(ID);
        Instant agora = Instant.now();
        controle.registrarFalha(agora, JANELA, LIMITE, DURACAO);
        controle.registrarFalha(agora, JANELA, LIMITE, DURACAO);
        when(controles.buscarParaAtualizacao(ID)).thenReturn(Optional.of(controle));

        assertTrue(service.confirmarLogin(ID, VERSAO));
        verify(controles).save(same(controle));

        // Se as duas falhas anteriores ainda contassem, a próxima já bloquearia.
        localizarLogin();
        configurarLimites();
        assertEquals(FALHA_REGISTRADA, service.registrarFalha(LOGIN));
        assertEquals(FALHA_REGISTRADA, service.registrarFalha(LOGIN));
        assertEquals(BLOQUEIO_APLICADO, service.registrarFalha(LOGIN));
    }

    private void localizarLogin() {
        when(usuarios.buscarIdPorLogin(LOGIN)).thenReturn(Optional.of(ID));
    }

    private void localizarUsuarioParaAtualizacao() {
        when(usuarios.buscarPorIdParaControleLogin(ID)).thenReturn(Optional.of(usuario));
    }

    private void prepararUsuarioAtivo() {
        localizarUsuarioParaAtualizacao();
        when(usuario.getAtivo()).thenReturn(true);
        when(usuario.getVersaoSessao()).thenReturn(VERSAO);
    }

    private void configurarLimites() {
        when(propriedades.getMaxTentativas()).thenReturn(LIMITE);
        when(propriedades.getJanelaObservacao()).thenReturn(JANELA);
        when(propriedades.getDuracaoBloqueio()).thenReturn(DURACAO);
    }

    private ControleLogin bloquearEm(Instant instante) {
        ControleLogin controle = new ControleLogin(ID);
        for (int i = 0; i < LIMITE; i++) {
            controle.registrarFalha(instante, JANELA, LIMITE, DURACAO);
        }
        assertTrue(controle.estaBloqueado(instante), "O cenário exige bloqueio inicial");
        return controle;
    }
}
