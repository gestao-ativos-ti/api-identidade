package br.com.kyndryl.api_identidade.services;

import br.com.kyndryl.api_identidade.dtos.UsuarioRequest;
import br.com.kyndryl.api_identidade.dtos.UsuarioResponse;
import br.com.kyndryl.api_identidade.entities.Perfil;
import br.com.kyndryl.api_identidade.entities.Usuario;
import br.com.kyndryl.api_identidade.enums.TipoPerfil;
import br.com.kyndryl.api_identidade.repositories.UsuarioRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderThreadLocalAccessor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import br.com.kyndryl.api_identidade.dtos.UsuarioUpdateRequest;
import org.springframework.security.access.AccessDeniedException;
import br.com.kyndryl.api_identidade.exceptions.RecursoNaoEncontradoException;
import br.com.kyndryl.api_identidade.exceptions.RegraNegocioException;
import br.com.kyndryl.api_identidade.exceptions.ConflitoException;

import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class UsuarioService {

    private final UsuarioRepository usuarioRepository;
    private final PerfilService perfilService;
    private final PasswordEncoder passwordEncoder;

    @Transactional
    @PreAuthorize("hasAnyRole('ADMINISTRADOR','MASTER')")
    public UsuarioResponse cadastrar(UsuarioRequest request) {

        if (usuarioRepository.existsByLogin(request.login())) {

            throw new ConflitoException(
                    "Já existe um usuário com este login."
            );
        }

        validarAtribuicaoPerfis(request.perfis());

        Usuario usuario = new Usuario();

        usuario.setNome(request.nome());
        usuario.setMatricula(request.matricula());
        usuario.setEmail(request.email());
        usuario.setLogin(request.login());

        usuario.setSenhaHash(
                passwordEncoder.encode(request.senha())
        );

        usuario.setAtivo(true);

        Set<Perfil> perfis = request.perfis()
                .stream()
                .map(perfilService::buscarPorNome)
                .collect(Collectors.toSet());

        usuario.setPerfis(perfis);

        return converterResponse(
                usuarioRepository.save(usuario)
        );
    }

    // Listar todos os usuários
    @PreAuthorize("hasAnyRole('ADMINISTRADOR','MASTER')")
    public List<UsuarioResponse> listarTodos(){
        return usuarioRepository.findAll()
                .stream()
                .map(this::converterResponse)
                .toList();
    }

    //Buscar usuário pelo ID
    @PreAuthorize("hasAnyRole('ADMINISTRADOR', 'MASTER')")
    public UsuarioResponse buscarPorId(UUID id){

        return converterResponse(buscarEntidade(id));
    }

    //Buscar usuário pelo login
    @PreAuthorize("hasAnyRole('ADMINISTRADOR', 'MASTER')")
    public UsuarioResponse buscarPorLogin(String login){

        Usuario usuario = usuarioRepository
                .findByLogin(login)
                .orElseThrow(() -> new IllegalArgumentException(
                   "Usuário não encontrado."
                ));

        return converterResponse(usuario);
    }

    //Buscar entidade internamente
    private Usuario buscarEntidade(UUID id){

        return usuarioRepository.findById(id)
                .orElseThrow(() ->
                        new RecursoNaoEncontradoException(
                                "Usuário não encontrado."
                        ));
    }

    //verificar se o usuário possui perfil Master
    private boolean possuiPerfilMaster(Usuario usuario) {
        return usuario.getPerfis()
                .stream()
                .anyMatch(perfil ->
                        perfil.getNome() == TipoPerfil.MASTER);
    }

    //Impedir atribuição indevida de privilégios
    private void validarAtribuicaoPerfis(Set<TipoPerfil> perfis){

        var autenticacao = SecurityContextHolder
                .getContext()
                .getAuthentication();

        boolean master = autenticacao != null
        && autenticacao.getAuthorities()
                .stream()
                .anyMatch(authority -> authority.getAuthority().equals("ROLE_MASTER")
                );
        if(!master && (
                perfis.contains(TipoPerfil.MASTER) || perfis.contains(TipoPerfil.ADMINISTRADOR))){
            throw new AccessDeniedException(
                    "Sem permissão para atribuir esses perfis."
            );
        }
    }


    //Converter Entity para DIO
    private UsuarioResponse converterResponse(Usuario usuario){

        Set<TipoPerfil> perfis = usuario.getPerfis()
                .stream()
                .map(Perfil::getNome)
                .collect(Collectors.toSet());

        return new UsuarioResponse(
                usuario.getId(),
                usuario.getNome(),
                usuario.getMatricula(),
                usuario.getEmail(),
                usuario.getLogin(),
                usuario.getAtivo(),
                usuario.getDataCriacao(),
                perfis
        );

    }


    @Transactional
    @PreAuthorize("hasAnyRole('ADMINISTRADOR', 'MASTER')")
    public UsuarioResponse atualizar(
            UUID id,
            UsuarioUpdateRequest request) {

        Usuario usuario = buscarEntidade(id);

        if (possuiPerfilMaster(usuario)
                && !usuarioAutenticadoEhMaster()) {

            throw new AccessDeniedException(
                    "Somente o MASTER pode atualizar outro MASTER."
            );
        }

        usuario.setNome(request.nome());
        usuario.setMatricula(request.matricula());
        usuario.setEmail(request.email());

        Usuario usuarioAtualizado =
                usuarioRepository.save(usuario);

        return converterResponse(usuarioAtualizado);
    }

    private boolean usuarioAutenticadoEhMaster() {

        var authentication =
                SecurityContextHolder.getContext()
                        .getAuthentication();

        return authentication != null
                && authentication.getAuthorities()
                .stream()
                .anyMatch(authority ->
                        authority.getAuthority()
                                .equals("ROLE_MASTER"));
    }

    @Transactional
    @PreAuthorize("hasRole('MASTER')")
    public UsuarioResponse ativar(UUID id) {

        Usuario usuario = buscarEntidade(id);

        usuario.setAtivo(true);

        return converterResponse(
                usuarioRepository.save(usuario)
        );
    }

    @Transactional
    @PreAuthorize("hasRole('MASTER')")
    public UsuarioResponse desativar(UUID id) {

        Usuario usuario = buscarEntidade(id);

        if (possuiPerfilMaster(usuario)) {

            throw new RegraNegocioException(
                    "Não é permitido desativar um usuário MASTER."
            );
        }

        usuario.setAtivo(false);

        return converterResponse(
                usuarioRepository.save(usuario)
        );
    }

    @Transactional
    @PreAuthorize("hasRole('MASTER')")
    public UsuarioResponse atribuirPerfil(
            UUID usuarioId,
            TipoPerfil tipoPerfil) {

        Usuario usuario = buscarEntidade(usuarioId);

        Perfil perfil =
                perfilService.buscarPorNome(tipoPerfil);

        boolean possuiPerfil = usuario.getPerfis()
                .stream()
                .anyMatch(p -> p.getNome() == tipoPerfil);

        if (!possuiPerfil) {

            usuario.getPerfis().add(perfil);
        }

        return converterResponse(
                usuarioRepository.save(usuario)
        );
    }

    @Transactional
    @PreAuthorize("hasRole('MASTER')")
    public UsuarioResponse removerPerfil(
            UUID usuarioId,
            TipoPerfil tipoPerfil) {

        Usuario usuario = buscarEntidade(usuarioId);

        boolean possuiPerfil = usuario.getPerfis()
                .stream()
                .anyMatch(perfil ->
                        perfil.getNome() == tipoPerfil);

        if (!possuiPerfil) {

            throw new RegraNegocioException(
                    "O usuário não possui o perfil informado."
            );
        }

        if (tipoPerfil == TipoPerfil.MASTER) {

            throw new RegraNegocioException(
                    "Não é permitido remover o perfil MASTER."
            );
        }

        if (usuario.getPerfis().size() <= 1) {

            throw new RegraNegocioException(
                    "O usuário deve possuir pelo menos um perfil."
            );
        }

        usuario.getPerfis().removeIf(
                perfil -> perfil.getNome() == tipoPerfil
        );

        return converterResponse(
                usuarioRepository.save(usuario)
        );
    }

}
