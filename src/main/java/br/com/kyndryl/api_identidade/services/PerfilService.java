package br.com.kyndryl.api_identidade.services;

import br.com.kyndryl.api_identidade.dtos.PerfilResponse;

import br.com.kyndryl.api_identidade.entities.Perfil;
import br.com.kyndryl.api_identidade.entities.Permissao;
import br.com.kyndryl.api_identidade.entities.Usuario;

import br.com.kyndryl.api_identidade.enums.TipoPerfil;

import br.com.kyndryl.api_identidade.exceptions.RecursoNaoEncontradoException;

import br.com.kyndryl.api_identidade.repositories.PerfilRepository;
import br.com.kyndryl.api_identidade.repositories.UsuarioRepository;

import lombok.RequiredArgsConstructor;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;

import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.UUID;
import java.util.stream.Collectors;
import br.com.kyndryl.api_identidade.enums.TipoEventoAuditoria;

@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class PerfilService {

    private final PerfilRepository perfilRepository;
    private final PermissaoService permissaoService;
    private final UsuarioRepository usuarioRepository;
    private final AuditoriaService auditoriaService;

    // 1. Listar todos os perfis
    public List<Perfil> listarTodos() {

        return perfilRepository.findAll();
    }

    // 2. Buscar perfil pelo ID
    public Perfil buscarPorId(UUID id) {

        return perfilRepository.findById(id)
                .orElseThrow(() ->
                        new RecursoNaoEncontradoException(
                                "Perfil não encontrado."
                        )
                );
    }

    // 3. Buscar perfil pelo nome
    public Perfil buscarPorNome(TipoPerfil nome) {

        return perfilRepository.findByNome(nome)
                .orElseThrow(() ->
                        new RecursoNaoEncontradoException(
                                "Perfil não encontrado."
                        )
                );
    }

    // 4. Buscar perfil pelo ID para alteração
    private Perfil buscarPorIdParaAtualizacao(UUID id) {

        return perfilRepository
                .buscarPorIdParaAtualizacao(id)
                .orElseThrow(() ->
                        new RecursoNaoEncontradoException(
                                "Perfil não encontrado."
                        )
                );
    }

    // 5. Buscar perfil pelo nome para associação
    @Transactional(propagation = Propagation.MANDATORY)
    public Perfil buscarPorNomeParaAtualizacao(TipoPerfil nome) {

        return perfilRepository
                .buscarPorNomeParaAtualizacao(nome)
                .orElseThrow(() ->
                        new RecursoNaoEncontradoException(
                                "Perfil não encontrado."
                        )
                );
    }

    // 6. Atribuir permissão ao perfil
    // 6. Atribuir permissão ao perfil
    @Transactional
    @PreAuthorize("hasRole('MASTER')")
    public void atribuirPermissao(
            UUID perfilId,
            UUID permissaoId) {

        // Recuperar o perfil com bloqueio pessimista
        Perfil perfil =
                buscarPorIdParaAtualizacao(perfilId);

        // Recuperar a permissão
        Permissao permissao =
                permissaoService.buscarPorId(permissaoId);

        // Verificar se o perfil já possui a permissão
        boolean possuiPermissao = perfil.getPermissoes()
                .stream()
                .anyMatch(p ->
                        p.getId().equals(permissaoId)
                );

        // Alterar somente se a permissão ainda não existir
        if (!possuiPermissao) {

            // Associar permissão ao perfil
            perfil.getPermissoes().add(permissao);

            // Persistir a alteração
            perfilRepository.save(perfil);

            // Invalidar sessões dos usuários afetados
            int usuariosAfetados =
                    invalidarSessoesDoPerfil(perfil);

            // Registrar a operação na auditoria
            auditoriaService.registrarOperacao(
                    TipoEventoAuditoria.ATRIBUICAO_PERMISSAO,
                    "PERFIL",
                    perfil.getId(),
                    "Permissão " + permissao.getNome()
                            + " atribuída ao perfil "
                            + perfil.getNome().name()
                            + ". Usuários afetados: "
                            + usuariosAfetados + "."
            );
        }
    }

    // 7. Remover permissão do perfil
    // 7. Remover permissão do perfil
    @Transactional
    @PreAuthorize("hasRole('MASTER')")
    public void removerPermissao(
            UUID perfilId,
            UUID permissaoId) {

        // Recuperar o perfil com bloqueio pessimista
        Perfil perfil =
                buscarPorIdParaAtualizacao(perfilId);

        // Recuperar a permissão associada
        Permissao permissao = perfil.getPermissoes()
                .stream()
                .filter(p ->
                        p.getId().equals(permissaoId)
                )
                .findFirst()
                .orElse(null);

        // Evitar alterações e auditorias desnecessárias
        if (permissao == null) {
            return;
        }

        // Remover a permissão
        boolean permissaoRemovida =
                perfil.getPermissoes().removeIf(
                        p -> p.getId().equals(permissaoId)
                );

        if (permissaoRemovida) {

            // Persistir a alteração
            perfilRepository.save(perfil);

            // Invalidar sessões dos usuários afetados
            int usuariosAfetados =
                    invalidarSessoesDoPerfil(perfil);

            // Registrar a operação na auditoria
            auditoriaService.registrarOperacao(
                    TipoEventoAuditoria.REMOCAO_PERMISSAO,
                    "PERFIL",
                    perfil.getId(),
                    "Permissão " + permissao.getNome()
                            + " removida do perfil "
                            + perfil.getNome().name()
                            + ". Usuários afetados: "
                            + usuariosAfetados + "."
            );
        }
    }

    // 8. Invalidar sessões dos usuários associados ao perfil
    private int invalidarSessoesDoPerfil(Perfil perfil) {

        // Recuperar usuários associados ao perfil
        List<Usuario> usuarios = usuarioRepository
                .buscarUsuariosPorPerfil(perfil.getId());

        // Invalidar as sessões de cada usuário
        for (Usuario usuario : usuarios) {

            usuario.invalidarSessoes();
        }

        // Persistir as alterações
        usuarioRepository.saveAll(usuarios);

        // Retornar a quantidade de usuários afetados
        return usuarios.size();
    }

    // 9. Listar perfis no formato DTO
    @PreAuthorize("hasAnyRole('ADMINISTRADOR','MASTER')")
    public List<PerfilResponse> listarRespostas() {

        return listarTodos()
                .stream()
                .map(this::converterResponse)
                .toList();
    }

    // 10. Buscar resposta pelo ID
    @PreAuthorize("hasAnyRole('ADMINISTRADOR','MASTER')")
    public PerfilResponse buscarRespostaPorId(UUID id) {

        Perfil perfil = buscarPorId(id);

        return converterResponse(perfil);
    }

    // 11. Buscar resposta pelo nome
    @PreAuthorize("hasAnyRole('ADMINISTRADOR','MASTER')")
    public PerfilResponse buscarRespostaPorNome(
            TipoPerfil nome) {

        Perfil perfil = buscarPorNome(nome);

        return converterResponse(perfil);
    }

    // 12. Converter Entity para DTO
    private PerfilResponse converterResponse(Perfil perfil) {

        return new PerfilResponse(
                perfil.getId(),
                perfil.getNome(),
                perfil.getDescricao(),
                perfil.getPermissoes()
                        .stream()
                        .map(Permissao::getNome)
                        .collect(Collectors.toSet())
        );
    }
}