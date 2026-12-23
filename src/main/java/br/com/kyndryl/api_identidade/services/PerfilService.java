package br.com.kyndryl.api_identidade.services;

import br.com.kyndryl.api_identidade.dtos.PerfilResponse;
import br.com.kyndryl.api_identidade.entities.Perfil;
import br.com.kyndryl.api_identidade.entities.Permissao;
import br.com.kyndryl.api_identidade.enums.TipoPerfil;
import br.com.kyndryl.api_identidade.exceptions.RecursoNaoEncontradoException;
import br.com.kyndryl.api_identidade.repositories.PerfilRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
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

    public List<Perfil> listarTodos(){
        return perfilRepository.findAll();
    }

    public Perfil buscarPorId(UUID id){
        return perfilRepository.findById(id)
                .orElseThrow(() ->
                        new RecursoNaoEncontradoException(
                                "Perfil não encontrado."
                        ));
    }

    public Perfil buscarPorNome(TipoPerfil nome){
        return perfilRepository.findByNome(nome)
                .orElseThrow(() ->
                        new RecursoNaoEncontradoException(
                                "Perfil não encontrado."
                        ));
    }

    @Transactional
    @PreAuthorize("hasRole('MASTER')")
    public void atribuirPermissao(
            UUID perfilId, UUID permissaoId){

        Perfil perfil = buscarPorId(perfilId);

        Permissao permissao = permissaoService.buscarPorId(permissaoId);

        perfil.getPermissoes().add(permissao);

        perfilRepository.save(perfil);
    }

    @Transactional
    @PreAuthorize("hasRole('MASTER')")
    /*
    A anotação @PreAuthorize("hasRole('MASTER')") restringirá a alteração das permissões ao perfil Master, assim que habilitarmos a segurança em nível de método com @EnableMethodSecurity.
     */
    public void removerPermissao(
            UUID perfilId, UUID permissaoId
    ) {

        Perfil perfil = buscarPorId(perfilId);

        perfil.getPermissoes().removeIf(
                permissao -> permissao.getId()
                        .equals(permissaoId)
        );

        perfilRepository.save(perfil);
    }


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


    @PreAuthorize("hasAnyRole('ADMINISTRADOR', 'MASTER')")
    public List<PerfilResponse> listarRespostas() {

        return listarTodos()
                .stream()
                .map(this::converterResponse)
                .toList();
    }


    @PreAuthorize("hasAnyRole('ADMINISTRADOR', 'MASTER')")
    public PerfilResponse buscarRespostaPorId(UUID id) {

        Perfil perfil = buscarPorId(id);

        return converterResponse(perfil);
    }


    @PreAuthorize("hasAnyRole('ADMINISTRADOR', 'MASTER')")
    public PerfilResponse buscarRespostaPorNome(TipoPerfil nome) {

        Perfil perfil = buscarPorNome(nome);

        return converterResponse(perfil);
    }



}
