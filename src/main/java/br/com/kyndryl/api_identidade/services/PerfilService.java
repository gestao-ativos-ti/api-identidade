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

@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class PerfilService {

    private final PerfilRepository perfilRepository;
    private final PermissaoService permissaoService;
    private final UsuarioRepository usuarioRepository;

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
    @Transactional
    @PreAuthorize("hasRole('MASTER')")
    public void atribuirPermissao(
            UUID perfilId,
            UUID permissaoId) {

        Perfil perfil =
                buscarPorIdParaAtualizacao(perfilId);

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

            perfil.getPermissoes().add(permissao);

            perfilRepository.save(perfil);

            // Invalidar sessões dos usuários afetados
            invalidarSessoesDoPerfil(perfil);
        }
    }

    // 7. Remover permissão do perfil
    @Transactional
    @PreAuthorize("hasRole('MASTER')")
    public void removerPermissao(
            UUID perfilId,
            UUID permissaoId) {

        Perfil perfil =
                buscarPorIdParaAtualizacao(perfilId);

        // Verificar se ocorreu uma remoção efetiva
        boolean permissaoRemovida =
                perfil.getPermissoes().removeIf(
                        permissao -> permissao.getId()
                                .equals(permissaoId)
                );

        // Persistir somente se houve alteração
        if (permissaoRemovida) {

            perfilRepository.save(perfil);

            // Invalidar sessões dos usuários afetados
            invalidarSessoesDoPerfil(perfil);
        }
    }

    // 8. Invalidar sessões dos usuários associados ao perfil
    private void invalidarSessoesDoPerfil(Perfil perfil) {

        List<Usuario> usuarios = usuarioRepository
                .buscarUsuariosPorPerfil(perfil.getId());

        for (Usuario usuario : usuarios) {

            usuario.invalidarSessoes();
        }

        usuarioRepository.saveAll(usuarios);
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