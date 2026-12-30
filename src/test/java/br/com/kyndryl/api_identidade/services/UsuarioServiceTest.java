package br.com.kyndryl.api_identidade.services;

import br.com.kyndryl.api_identidade.dtos.*;
import br.com.kyndryl.api_identidade.entities.Perfil;
import br.com.kyndryl.api_identidade.entities.Usuario;
import br.com.kyndryl.api_identidade.enums.TipoEventoAuditoria;
import br.com.kyndryl.api_identidade.enums.TipoPerfil;
import br.com.kyndryl.api_identidade.exceptions.*;
import br.com.kyndryl.api_identidade.repositories.UsuarioRepository;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.util.*;

import static br.com.kyndryl.api_identidade.enums.TipoPerfil.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class UsuarioServiceTest {
    private static final UUID ID = UUID.randomUUID();
    private static final String LOGIN = "tecnico.teste";
    private static final String ATUAL = "Atual!92";
    private static final String NOVA = "Nova!123";

    @Mock private UsuarioRepository usuarios;
    @Mock private PerfilService perfis;
    @Mock private AuditoriaService auditoria;

    // Custo reduzido exclusivamente para acelerar os testes locais.
    private final BCryptPasswordEncoder bcrypt = new BCryptPasswordEncoder(4);
    private UsuarioService service;
    private Usuario alvo;

    @BeforeEach
    void preparar() {
        service = new UsuarioService(usuarios, perfis, bcrypt, auditoria);
        alvo = new Usuario();
        alvo.setId(ID);
        alvo.setLogin(LOGIN);
        alvo.setNome("Técnico Teste");
        alvo.setAtivo(true);
        alvo.setPerfis(new HashSet<>(Set.of(perfil(TECNICO))));
        autenticar(MASTER, 0L);
    }

    @AfterEach
    void limparContexto() {
        SecurityContextHolder.clearContext();
    }

    // Cadastro, proteção de privilégios e consultas
    @Test
    void administradorCadastraTecnicoComHashEAuditoria() {
        autenticar(ADMINISTRADOR, 0L);
        UsuarioRequest pedido = pedido(TECNICO);
        when(pedido.nome()).thenReturn("Técnico Teste");
        when(pedido.matricula()).thenReturn("T001");
        when(pedido.email()).thenReturn("teste@example.org");
        when(pedido.senha()).thenReturn(ATUAL);
        disponibilizarPerfil(TECNICO);
        when(usuarios.save(any(Usuario.class))).thenAnswer(inv -> {
            Usuario novo = inv.getArgument(0);
            novo.setId(ID);
            assertTrue(bcrypt.matches(ATUAL, novo.getSenhaHash()));
            assertNotEquals(ATUAL, novo.getSenhaHash());
            return novo;
        });

        UsuarioResponse resposta = service.cadastrar(pedido);

        assertEquals(ID, resposta.id());
        assertEquals(LOGIN, resposta.login());
        assertTrue(resposta.ativo());
        assertEquals(Set.of(TECNICO), resposta.perfis());
        verify(usuarios).save(any(Usuario.class));
        verificarEvento(TipoEventoAuditoria.CADASTRO_USUARIO);
    }

    @Test
    void rejeitaLoginDuplicado() {
        UsuarioRequest pedido = mock(UsuarioRequest.class);
        when(pedido.login()).thenReturn(LOGIN);
        when(usuarios.existsByLogin(LOGIN)).thenReturn(true);
        assertThrows(ConflitoException.class, () -> service.cadastrar(pedido));
        semGravacao();
    }

    @Test void administradorNaoCriaMaster() { negarCadastro(MASTER); }
    @Test void administradorNaoCriaAdministrador() { negarCadastro(ADMINISTRADOR); }

    @Test
    void listaUsuariosComPerfis() {
        when(usuarios.findAll()).thenReturn(List.of(alvo));
        var lista = service.listarTodos();
        assertEquals(1, lista.size());
        assertEquals(ID, lista.get(0).id());
        assertEquals(Set.of(TECNICO), lista.get(0).perfis());
    }

    @Test
    void consultaPorId() {
        localizar();
        assertEquals(LOGIN, service.buscarPorId(ID).login());
    }

    @Test
    void consultaPorLogin() {
        when(usuarios.findByLogin(LOGIN)).thenReturn(Optional.of(alvo));
        assertEquals(ID, service.buscarPorLogin(LOGIN).id());
    }

    @Test
    void rejeitaIdInexistente() {
        when(usuarios.findById(ID)).thenReturn(Optional.empty());
        assertThrows(RecursoNaoEncontradoException.class, () -> service.buscarPorId(ID));
    }

    @Test
    void rejeitaLoginInexistente() {
        when(usuarios.findByLogin(LOGIN)).thenReturn(Optional.empty());
        assertThrows(RecursoNaoEncontradoException.class, () -> service.buscarPorLogin(LOGIN));
    }

    // Atualização, status e perfis
    @Test
    void atualizarDadosPreservaLoginESessao() {
        localizar();
        long antes = alvo.getVersaoSessao();
        var dados = mock(UsuarioUpdateRequest.class);
        when(dados.nome()).thenReturn("Nome atualizado");
        when(dados.matricula()).thenReturn("T002");
        when(dados.email()).thenReturn("novo@example.org");
        when(usuarios.save(alvo)).thenReturn(alvo);
        var resposta = service.atualizar(ID, dados);
        assertEquals("Nome atualizado", resposta.nome());
        assertEquals("T002", resposta.matricula());
        assertEquals("novo@example.org", resposta.email());
        assertEquals(LOGIN, resposta.login());
        assertEquals(antes, (long) alvo.getVersaoSessao());
    }

    @Test
    void administradorNaoEditaMaster() {
        autenticar(ADMINISTRADOR, 0L);
        alvo.getPerfis().add(perfil(MASTER));
        localizar();
        assertThrows(AccessDeniedException.class,
                () -> service.atualizar(ID, mock(UsuarioUpdateRequest.class)));
        semGravacao();
    }

    @Test
    void ativarInvalidaSessoesEAudita() {
        alvo.setAtivo(false);
        localizar();
        long antes = alvo.getVersaoSessao();
        assertTrue(service.ativar(ID).ativo());
        verificarInvalidacao(antes);
        verificarEvento(TipoEventoAuditoria.ATIVACAO_USUARIO);
    }

    @Test
    void desativarInvalidaSessoesEAudita() {
        localizar();
        long antes = alvo.getVersaoSessao();
        assertFalse(service.desativar(ID).ativo());
        verificarInvalidacao(antes);
        verificarEvento(TipoEventoAuditoria.DESATIVACAO_USUARIO);
    }

    @Test
    void naoDesativaMaster() {
        alvo.getPerfis().add(perfil(MASTER));
        localizar();
        assertThrows(RegraNegocioException.class, () -> service.desativar(ID));
        assertTrue(alvo.getAtivo());
        semGravacao();
    }

    @Test
    void ativarContaAtivaNaoAlteraSessao() {
        localizar();
        var antes = alvo.getVersaoSessao();
        assertTrue(service.ativar(ID).ativo());
        assertEquals(antes, alvo.getVersaoSessao());
        semGravacao();
    }

    @Test
    void desativarContaInativaNaoAlteraSessao() {
        alvo.setAtivo(false);
        localizar();
        var antes = alvo.getVersaoSessao();
        assertFalse(service.desativar(ID).ativo());
        assertEquals(antes, alvo.getVersaoSessao());
        semGravacao();
    }

    @Test
    void atribuirPerfilInvalidaSessoesEAudita() {
        localizar();
        disponibilizarPerfil(GESTOR_ATIVOS);
        long antes = alvo.getVersaoSessao();
        var resposta = service.atribuirPerfil(ID, GESTOR_ATIVOS);
        assertEquals(Set.of(TECNICO, GESTOR_ATIVOS), resposta.perfis());
        verificarInvalidacao(antes);
        verificarEvento(TipoEventoAuditoria.ATRIBUICAO_PERFIL);
    }

    @Test
    void repetirPerfilNaoInvalidaSessoes() {
        localizar();
        disponibilizarPerfil(TECNICO);
        var antes = alvo.getVersaoSessao();
        assertEquals(Set.of(TECNICO), service.atribuirPerfil(ID, TECNICO).perfis());
        assertEquals(antes, alvo.getVersaoSessao());
        semGravacao();
    }

    @Test
    void removerPerfilInvalidaSessoes() {
        alvo.getPerfis().add(perfil(GESTOR_ATIVOS));
        localizar();
        when(usuarios.save(alvo)).thenReturn(alvo);
        long antes = alvo.getVersaoSessao();
        assertEquals(Set.of(TECNICO), service.removerPerfil(ID, GESTOR_ATIVOS).perfis());
        verificarInvalidacao(antes);
    }

    @Test void naoRemoveUltimoPerfil() { negarRemocao(TECNICO); }
    @Test void naoRemovePerfilAusente() { negarRemocao(GESTOR_ATIVOS); }
    @Test void naoRemoveMasterMesmoComOutroPerfil() {
        alvo.getPerfis().add(perfil(MASTER));
        negarRemocao(MASTER);
    }

    // Troca de senha com JWT simulado e BCrypt real
    @Test
    void trocaSenhaComOitoCaracteresEInvalidaSessoes() {
        prepararSenha();
        long antes = alvo.getVersaoSessao();
        service.alterarMinhaSenha(senhas(ATUAL, NOVA, NOVA));
        assertTrue(bcrypt.matches(NOVA, alvo.getSenhaHash()));
        assertFalse(bcrypt.matches(ATUAL, alvo.getSenhaHash()));
        verificarInvalidacao(antes);
    }

    @ParameterizedTest(name = "Nova senha inválida, cenário {index}")
    @ValueSource(strings = {"Ab1!xyz", "minuscula1!", "MAIUSCULA1!", "SemNumero!", "SemSimbolo1"})
    void rejeitaSenhaCurtaOuSemComplexidade(String nova) {
        negarSenha(ATUAL, nova, nova);
    }

    @Test
    void rejeitaMaisDe72BytesMesmoComMenosDe72Caracteres() {
        String longa = "Ab1!" + "á".repeat(35);
        negarSenha(ATUAL, longa, longa);
    }

    @Test void rejeitaConfirmacaoDiferente() { negarSenha(ATUAL, NOVA, "Outra!92"); }
    @Test void rejeitaSenhaAtualIncorreta() { negarSenha("Incorreta!2", NOVA, NOVA); }
    @Test void impedeReusoDaSenhaAtual() { negarSenha(ATUAL, ATUAL, ATUAL); }

    @Test
    void impedeTrocaComSessaoDesatualizada() {
        prepararSenha();
        autenticar(TECNICO, alvo.getVersaoSessao() + 1);
        assertThrows(AccessDeniedException.class,
                () -> service.alterarMinhaSenha(senhas(ATUAL, NOVA, NOVA)));
        semGravacao();
    }

    @Test
    void impedeTrocaComUsuarioInativo() {
        prepararSenha();
        alvo.setAtivo(false);
        assertThrows(AccessDeniedException.class,
                () -> service.alterarMinhaSenha(senhas(ATUAL, NOVA, NOVA)));
        semGravacao();
    }

    @Test
    void impedeTrocaSemAutenticacao() {
        SecurityContextHolder.clearContext();
        assertThrows(AccessDeniedException.class,
                () -> service.alterarMinhaSenha(mock(AlterarSenhaRequest.class)));
        verifyNoInteractions(usuarios, auditoria);
    }

    // Auxiliares
    private void localizar() {
        when(usuarios.findById(ID)).thenReturn(Optional.of(alvo));
    }

    private Perfil perfil(TipoPerfil tipo) {
        Perfil p = new Perfil();
        p.setId(UUID.randomUUID());
        p.setNome(tipo);
        return p;
    }

    private void disponibilizarPerfil(TipoPerfil tipo) {
        Perfil p = perfil(tipo);
        // As versões do serviço podem consultar o perfil com ou sem bloqueio.
        lenient().when(perfis.buscarPorNome(tipo)).thenReturn(p);
        lenient().when(perfis.buscarPorNomeParaAtualizacao(tipo)).thenReturn(p);
    }

    private UsuarioRequest pedido(TipoPerfil tipo) {
        UsuarioRequest dados = mock(UsuarioRequest.class);
        when(dados.login()).thenReturn(LOGIN);
        when(dados.perfis()).thenReturn(Set.of(tipo));
        return dados;
    }

    private void negarCadastro(TipoPerfil tipo) {
        autenticar(ADMINISTRADOR, 0L);
        var dados = pedido(tipo);
        assertThrows(AccessDeniedException.class, () -> service.cadastrar(dados));
        semGravacao();
    }

    private void negarRemocao(TipoPerfil tipo) {
        localizar();
        var antes = alvo.getVersaoSessao();
        var originais = Set.copyOf(alvo.getPerfis());
        assertThrows(RegraNegocioException.class, () -> service.removerPerfil(ID, tipo));
        assertEquals(originais, alvo.getPerfis());
        assertEquals(antes, alvo.getVersaoSessao());
        semGravacao();
    }

    private void prepararSenha() {
        localizar();
        alvo.setSenhaHash(bcrypt.encode(ATUAL));
        autenticar(TECNICO, alvo.getVersaoSessao());
    }

    private AlterarSenhaRequest senhas(String atual, String nova, String confirmacao) {
        var dados = mock(AlterarSenhaRequest.class);
        // Algumas validações encerram a operação antes da leitura dos campos.
        lenient().when(dados.senhaAtual()).thenReturn(atual);
        lenient().when(dados.novaSenha()).thenReturn(nova);
        lenient().when(dados.confirmarSenha()).thenReturn(confirmacao);
        return dados;
    }

    private void negarSenha(String atual, String nova, String confirmacao) {
        prepararSenha();
        var antes = alvo.getVersaoSessao();
        String hash = alvo.getSenhaHash();
        var dados = senhas(atual, nova, confirmacao);
        assertThrows(RegraNegocioException.class, () -> service.alterarMinhaSenha(dados));
        assertEquals(hash, alvo.getSenhaHash());
        assertEquals(antes, alvo.getVersaoSessao());
        semGravacao();
    }

    private void verificarInvalidacao(long antes) {
        assertEquals(antes + 1, (long) alvo.getVersaoSessao());
        verify(usuarios).save(same(alvo));
    }

    private void verificarEvento(TipoEventoAuditoria tipo) {
        verify(auditoria).registrarOperacao(eq(tipo), eq("USUARIO"), eq(ID), anyString());
    }

    private void semGravacao() {
        verify(usuarios, never()).save(any(Usuario.class));
        verifyNoInteractions(auditoria);
    }

    // Apenas as verificações explícitas do serviço usam este contexto.
    // As anotações @PreAuthorize exigem o proxy de segurança do Spring.
    private void autenticar(TipoPerfil papel, long versao) {
        UUID ator = papel == TECNICO ? ID : UUID.randomUUID();
        Jwt jwt = Jwt.withTokenValue("token-de-teste")
                .header("alg", "RS256")
                .subject(papel.name())
                .claim("usuario_id", ator.toString())
                .claim("versao_sessao", versao)
                .build();
        var autoridade = new SimpleGrantedAuthority("ROLE_" + papel.name());
        var contexto = SecurityContextHolder.createEmptyContext();
        contexto.setAuthentication(new JwtAuthenticationToken(jwt, List.of(autoridade)));
        SecurityContextHolder.setContext(contexto);
    }
}
