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

        if (usuarioRepository.existsByLogin(request.login())){

            throw new IllegalArgumentException(
              "Login já cadastrado."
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
                .orElseThrow(() -> new IllegalArgumentException(
                   "Usuario não encontrado: " + id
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




}
