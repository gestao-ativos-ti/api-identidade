package br.com.kyndryl.api_identidade.services;

import br.com.kyndryl.api_identidade.dtos.PermissaoResponse;
import br.com.kyndryl.api_identidade.entities.Permissao;
import br.com.kyndryl.api_identidade.entities.Usuario;
import br.com.kyndryl.api_identidade.exceptions.RecursoNaoEncontradoException;
import br.com.kyndryl.api_identidade.repositories.PermissaoRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.UUID;

@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class PermissaoService {

    private final PermissaoRepository permissaoRepository;

    public List<Permissao> listarTodas() {
        return permissaoRepository.findAll();
    }

    public Permissao buscarPorId(UUID id){
        return permissaoRepository.findById(id).orElseThrow(() ->
                new RecursoNaoEncontradoException(
                        "Permissão não encontrada."
                ));
    }

    public Permissao buscarPorNome(String nome){
        return permissaoRepository.findByNome(nome)
                .orElseThrow(() ->
                        new RecursoNaoEncontradoException(
                                "Permissão não encontrada."
                        ));
    }

    private PermissaoResponse converterResponse(Permissao permissao) {

        return new PermissaoResponse(

                permissao.getId(),

                permissao.getNome(),

                permissao.getDescricao()
        );
    }

    @PreAuthorize("hasRole('MASTER')")
    public List<PermissaoResponse> listarRespostas() {

        return listarTodas()
                .stream()
                .map(this::converterResponse)
                .toList();
    }

    @PreAuthorize("hasRole('MASTER')")
    public PermissaoResponse buscarRespostaPorId(UUID id) {

        Permissao permissao = buscarPorId(id);

        return converterResponse(permissao);
    }

    @PreAuthorize("hasRole('MASTER')")
    public PermissaoResponse buscarRespostaPorNome(String nome) {

        Permissao permissao = buscarPorNome(nome);

        return converterResponse(permissao);
    }

}
