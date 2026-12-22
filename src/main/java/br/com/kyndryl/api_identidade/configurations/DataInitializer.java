
package br.com.kyndryl.api_identidade.configurations;

import br.com.kyndryl.api_identidade.entities.Perfil;
import br.com.kyndryl.api_identidade.entities.Permissao;
import br.com.kyndryl.api_identidade.entities.Usuario;
import br.com.kyndryl.api_identidade.enums.TipoPerfil;
import br.com.kyndryl.api_identidade.repositories.PerfilRepository;
import br.com.kyndryl.api_identidade.repositories.PermissaoRepository;
import br.com.kyndryl.api_identidade.repositories.UsuarioRepository;

import lombok.RequiredArgsConstructor;

import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.annotation.Transactional;

import java.util.HashSet;
import java.util.Set;

@Configuration
@org.springframework.context.annotation.Profile("dev")
@RequiredArgsConstructor
public class DataInitializer implements CommandLineRunner {

    private final PermissaoRepository permissaoRepository;
    private final PerfilRepository perfilRepository;
    private final UsuarioRepository usuarioRepository;
    private final PasswordEncoder passwordEncoder;

    @Override
    @Transactional
    public void run(String... args) {

        inicializarPermissoes();
        inicializarPerfis();
        inicializarUsuarioMaster();
    }

    // 1. Cadastrar permissões
    private void inicializarPermissoes() {

        criarPermissao("CRIAR_SOLICITACAO");
        criarPermissao("CONSULTAR_PROPRIAS_SOLICITACOES");
        criarPermissao("CONSULTAR_SOLICITACOES");
        criarPermissao("APROVAR_SOLICITACAO");
        criarPermissao("REJEITAR_SOLICITACAO");
        criarPermissao("ATENDER_SOLICITACAO");

        criarPermissao("CADASTRAR_ATIVO");
        criarPermissao("CONSULTAR_ATIVO");
        criarPermissao("ATUALIZAR_ATIVO");
        criarPermissao("MOVIMENTAR_ATIVO");
        criarPermissao("GERENCIAR_PATRIMONIO");

        criarPermissao("CADASTRAR_USUARIO");
        criarPermissao("CONSULTAR_USUARIO");
        criarPermissao("ATRIBUIR_PERFIL");
        criarPermissao("GERENCIAR_PERMISSOES");
        criarPermissao("CONSULTAR_AUDITORIA");
    }

    // 2. Criar uma permissão caso não exista
    private void criarPermissao(String nome) {

        if (permissaoRepository.findByNome(nome).isEmpty()) {

            Permissao permissao = new Permissao();

            permissao.setNome(nome);
            permissao.setDescricao(nome.replace("_", " "));

            permissaoRepository.save(permissao);
        }
    }

    // 3. Inicializar os perfis

    private void inicializarPerfis() {

        criarPerfil(
                TipoPerfil.TECNICO,
                "Responsável por solicitar equipamentos",
                Set.of(
                        "CRIAR_SOLICITACAO",
                        "CONSULTAR_PROPRIAS_SOLICITACOES"
                )
        );

        criarPerfil(
                TipoPerfil.LIDER_TECNICO,
                "Responsável pela aprovação de solicitações",
                Set.of(
                        "CRIAR_SOLICITACAO",
                        "CONSULTAR_PROPRIAS_SOLICITACOES",
                        "CONSULTAR_SOLICITACOES",
                        "APROVAR_SOLICITACAO",
                        "REJEITAR_SOLICITACAO"
                )
        );

        criarPerfil(
                TipoPerfil.GESTOR_ATIVOS,
                "Responsável pela gestão de ativos",
                Set.of(
                        "CRIAR_SOLICITACAO",
                        "CONSULTAR_PROPRIAS_SOLICITACOES",
                        "CONSULTAR_SOLICITACOES",
                        "ATENDER_SOLICITACAO",
                        "CADASTRAR_ATIVO",
                        "CONSULTAR_ATIVO",
                        "ATUALIZAR_ATIVO",
                        "MOVIMENTAR_ATIVO",
                        "GERENCIAR_PATRIMONIO"
                )
        );

        criarPerfil(
                TipoPerfil.ADMINISTRADOR,
                "Responsável pelo gerenciamento de usuários",
                Set.of(
                        "CRIAR_SOLICITACAO",
                        "CONSULTAR_PROPRIAS_SOLICITACOES",
                        "CADASTRAR_USUARIO",
                        "CONSULTAR_USUARIO",
                        "ATRIBUIR_PERFIL"
                )
        );

        inicializarPerfilMaster();
    }


    // 4. Criar perfil e associar permissões
    private void criarPerfil(
            TipoPerfil nome,
            String descricao,
            Set<String> nomesPermissoes
    ) {

        if (perfilRepository.findByNome(nome).isPresent()) {
            return;
        }

        Perfil perfil = new Perfil();

        perfil.setNome(nome);
        perfil.setDescricao(descricao);

        Set<Permissao> permissoes = new HashSet<>();

        for (String nomePermissao : nomesPermissoes) {

            Permissao permissao = permissaoRepository
                    .findByNome(nomePermissao)
                    .orElseThrow(() -> new IllegalStateException(
                            "Permissão não encontrada: " + nomePermissao
                    ));

            permissoes.add(permissao);
        }

        perfil.setPermissoes(permissoes);

        perfilRepository.save(perfil);
    }

    // 5. Inicializar o perfil MASTER
    private void inicializarPerfilMaster() {

        if (perfilRepository.findByNome(TipoPerfil.MASTER).isPresent()) {
            return;
        }

        Perfil perfil = new Perfil();

        perfil.setNome(TipoPerfil.MASTER);
        perfil.setDescricao("Controle completo do sistema");

        perfil.setPermissoes(
                new HashSet<>(permissaoRepository.findAll())
        );

        perfilRepository.save(perfil);
    }

    // 6. Inicializar o usuário MASTER
    private void inicializarUsuarioMaster() {

        if (usuarioRepository.existsByLogin("admin")) {
            return;
        }

        Perfil perfilMaster = perfilRepository
                .findByNome(TipoPerfil.MASTER)
                .orElseThrow(() -> new IllegalStateException(
                        "Perfil MASTER não encontrado"
                ));

        Usuario usuario = new Usuario();

        usuario.setNome("Administrador Master");
        usuario.setLogin("admin");
        usuario.setSenhaHash(passwordEncoder.encode("admin"));
        usuario.setAtivo(true);

        usuario.setPerfis(
                new HashSet<>(Set.of(perfilMaster))
        );

        usuarioRepository.save(usuario);
    }
}
