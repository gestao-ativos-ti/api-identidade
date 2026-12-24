package br.com.kyndryl.api_identidade.services;

import br.com.kyndryl.api_identidade.dtos.UsuarioRequest;
import br.com.kyndryl.api_identidade.dtos.UsuarioResponse;
import br.com.kyndryl.api_identidade.dtos.UsuarioUpdateRequest;

import br.com.kyndryl.api_identidade.entities.Perfil;
import br.com.kyndryl.api_identidade.entities.Usuario;

import br.com.kyndryl.api_identidade.enums.TipoPerfil;

import br.com.kyndryl.api_identidade.repositories.UsuarioRepository;

import br.com.kyndryl.api_identidade.exceptions.RecursoNaoEncontradoException;
import br.com.kyndryl.api_identidade.exceptions.RegraNegocioException;
import br.com.kyndryl.api_identidade.exceptions.ConflitoException;

import lombok.RequiredArgsConstructor;

import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import br.com.kyndryl.api_identidade.dtos.AlterarSenhaRequest;

import org.springframework.security.oauth2.jwt.Jwt;

import java.nio.charset.StandardCharsets;
import java.util.Objects;

@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class UsuarioService {

    private final UsuarioRepository usuarioRepository;
    private final PerfilService perfilService;
    private final PasswordEncoder passwordEncoder;

    // 1. Cadastrar usuário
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

    // 2. Listar todos os usuários
    @PreAuthorize("hasAnyRole('ADMINISTRADOR','MASTER')")
    public List<UsuarioResponse> listarTodos() {

        return usuarioRepository.findAll()
                .stream()
                .map(this::converterResponse)
                .toList();
    }

    // 3. Buscar usuário pelo ID
    @PreAuthorize("hasAnyRole('ADMINISTRADOR','MASTER')")
    public UsuarioResponse buscarPorId(UUID id) {

        return converterResponse(buscarEntidade(id));
    }

    // 4. Buscar usuário pelo login
    @PreAuthorize("hasAnyRole('ADMINISTRADOR','MASTER')")
    public UsuarioResponse buscarPorLogin(String login) {

        Usuario usuario = usuarioRepository
                .findByLogin(login)
                .orElseThrow(() ->
                        new RecursoNaoEncontradoException(
                                "Usuário não encontrado."
                        )
                );

        return converterResponse(usuario);
    }

    // 5. Atualizar informações cadastrais
    @Transactional
    @PreAuthorize("hasAnyRole('ADMINISTRADOR','MASTER')")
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

        // Alterações cadastrais não invalidam sessões

        return converterResponse(
                usuarioRepository.save(usuario)
        );
    }

    // 6. Ativar usuário
    @Transactional
    @PreAuthorize("hasRole('MASTER')")
    public UsuarioResponse ativar(UUID id) {

        Usuario usuario = buscarEntidade(id);

        if (!Boolean.TRUE.equals(usuario.getAtivo())) {

            usuario.setAtivo(true);

            // Invalidar todos os tokens anteriores
            usuario.invalidarSessoes();

            usuarioRepository.save(usuario);
        }

        return converterResponse(usuario);
    }

    // 7. Desativar usuário
    @Transactional
    @PreAuthorize("hasRole('MASTER')")
    public UsuarioResponse desativar(UUID id) {

        Usuario usuario = buscarEntidade(id);

        if (possuiPerfilMaster(usuario)) {

            throw new RegraNegocioException(
                    "Não é permitido desativar um usuário MASTER."
            );
        }

        if (Boolean.TRUE.equals(usuario.getAtivo())) {

            usuario.setAtivo(false);

            // Invalidar todos os tokens anteriores
            usuario.invalidarSessoes();

            usuarioRepository.save(usuario);
        }

        return converterResponse(usuario);
    }

    // 8. Atribuir perfil ao usuário
    @Transactional
    @PreAuthorize("hasRole('MASTER')")
    public UsuarioResponse atribuirPerfil(
            UUID usuarioId,
            TipoPerfil tipoPerfil) {

        Usuario usuario = buscarEntidade(usuarioId);

        Perfil perfil = perfilService.buscarPorNome(tipoPerfil);

        boolean possuiPerfil = usuario.getPerfis()
                .stream()
                .anyMatch(p -> p.getNome() == tipoPerfil);

        if (!possuiPerfil) {

            usuario.getPerfis().add(perfil);

            // Invalidar tokens com os perfis anteriores
            usuario.invalidarSessoes();

            usuarioRepository.save(usuario);
        }

        return converterResponse(usuario);
    }

    // 9. Remover perfil do usuário
    @Transactional
    @PreAuthorize("hasRole('MASTER')")
    public UsuarioResponse removerPerfil(
            UUID usuarioId,
            TipoPerfil tipoPerfil) {

        Usuario usuario = buscarEntidade(usuarioId);

        boolean possuiPerfil = usuario.getPerfis()
                .stream()
                .anyMatch(perfil ->
                        perfil.getNome() == tipoPerfil
                );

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

        // Invalidar tokens que possuem as autoridades antigas
        usuario.invalidarSessoes();

        return converterResponse(
                usuarioRepository.save(usuario)
        );
    }

    // 10. Buscar entidade internamente
    private Usuario buscarEntidade(UUID id) {

        return usuarioRepository.findById(id)
                .orElseThrow(() ->
                        new RecursoNaoEncontradoException(
                                "Usuário não encontrado."
                        )
                );
    }

    // 11. Verificar se o usuário possui perfil MASTER
    private boolean possuiPerfilMaster(Usuario usuario) {

        return usuario.getPerfis()
                .stream()
                .anyMatch(perfil ->
                        perfil.getNome() == TipoPerfil.MASTER
                );
    }

    // 12. Verificar se o usuário autenticado é MASTER
    private boolean usuarioAutenticadoEhMaster() {

        var authentication = SecurityContextHolder
                .getContext()
                .getAuthentication();

        return authentication != null
                && authentication.getAuthorities()
                .stream()
                .anyMatch(authority ->
                        authority.getAuthority()
                                .equals("ROLE_MASTER")
                );
    }

    // 13. Impedir atribuição indevida de privilégios
    private void validarAtribuicaoPerfis(Set<TipoPerfil> perfis) {

        if (!usuarioAutenticadoEhMaster()
                && (perfis.contains(TipoPerfil.MASTER)
                || perfis.contains(TipoPerfil.ADMINISTRADOR))) {

            throw new AccessDeniedException(
                    "Sem permissão para atribuir esses perfis."
            );
        }
    }

    // 14. Converter Entity para DTO
    private UsuarioResponse converterResponse(Usuario usuario) {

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
    // Alterar a senha do próprio usuário autenticado
    @Transactional
    @PreAuthorize("isAuthenticated()")
    public void alterarMinhaSenha(AlterarSenhaRequest request) {

        // 1. Recuperar a autenticação atual
        var autenticacao = SecurityContextHolder
                .getContext()
                .getAuthentication();

        // 2. Recuperar o JWT autenticado
        if (autenticacao == null
                || !(autenticacao.getPrincipal() instanceof Jwt jwt)) {

            throw new AccessDeniedException(
                    "Usuário não autenticado."
            );
        }

        // 3. Recuperar o identificador do usuário
        UUID usuarioId = UUID.fromString(
                jwt.getClaimAsString("usuario_id")
        );

        // 4. Buscar o usuário no banco de dados
        Usuario usuario = buscarEntidade(usuarioId);

        // 5. Confirmar que o usuário continua ativo
        if (!Boolean.TRUE.equals(usuario.getAtivo())) {

            throw new AccessDeniedException(
                    "Usuário inativo."
            );
        }

        // 6. Confirmar a versão atual da sessão
        Object versaoToken = jwt.getClaim("versao_sessao");

        if (!(versaoToken instanceof Number versao)
                || !Objects.equals(
                usuario.getVersaoSessao(),
                versao.longValue())) {

            throw new AccessDeniedException(
                    "Sessão desatualizada. Realize um novo login."
            );
        }

        // 7. Verificar a confirmação da nova senha
        if (!request.novaSenha().equals(
                request.confirmarSenha())) {

            throw new RegraNegocioException(
                    "A nova senha e sua confirmação não correspondem."
            );
        }

        // 8. Validar o tamanho mínimo da nova senha
        // Validar o tamanho mínimo da nova senha
        if (request.novaSenha().codePointCount(
                0, request.novaSenha().length()) < 8) {

            throw new RegraNegocioException(
                    "A nova senha deve possuir pelo menos 8 caracteres."
            );
        }

// Validar a complexidade da nova senha
        if (!request.novaSenha().matches(
                "^(?=.*[a-z])(?=.*[A-Z])(?=.*[0-9])(?=.*\\p{Punct}).+$")) {

            throw new RegraNegocioException(
                    "A senha deve possuir pelo menos uma letra maiúscula, "
                            + "uma letra minúscula, um número "
                            + "e um caractere especial."
            );
        }

        // 9. Respeitar o limite de entrada do BCrypt
        if (request.novaSenha()
                .getBytes(StandardCharsets.UTF_8).length > 72
                || request.senhaAtual()
                .getBytes(StandardCharsets.UTF_8).length > 72) {

            throw new RegraNegocioException(
                    "A senha não pode ultrapassar 72 bytes."
            );
        }

        // 10. Verificar a senha atual
        if (!passwordEncoder.matches(
                request.senhaAtual(),
                usuario.getSenhaHash())) {

            throw new RegraNegocioException(
                    "A senha atual está incorreta."
            );
        }

        // 11. Impedir reutilização da senha atual
        if (passwordEncoder.matches(
                request.novaSenha(),
                usuario.getSenhaHash())) {

            throw new RegraNegocioException(
                    "A nova senha deve ser diferente da senha atual."
            );
        }

        // 12. Gerar o hash da nova senha
        usuario.setSenhaHash(
                passwordEncoder.encode(request.novaSenha())
        );

        // 13. Invalidar todos os tokens anteriores
        usuario.invalidarSessoes();

        // 14. Persistir a alteração
        usuarioRepository.save(usuario);
    }


}