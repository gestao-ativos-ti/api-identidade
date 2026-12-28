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
import br.com.kyndryl.api_identidade.enums.TipoEventoAuditoria;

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
    private final AuditoriaService auditoriaService;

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
                .sorted()
                .map(perfilService::buscarPorNomeParaAtualizacao)
                .collect(Collectors.toSet());

        usuario.setPerfis(perfis);

        // Persistir o novo usuário
        Usuario usuarioSalvo = usuarioRepository.save(usuario);

// Registrar o cadastro na auditoria
        auditoriaService.registrarOperacao(
                TipoEventoAuditoria.CADASTRO_USUARIO,
                "USUARIO",
                usuarioSalvo.getId(),
                "Novo usuário cadastrado."
        );

// Retornar os dados do usuário cadastrado
        return converterResponse(usuarioSalvo);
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

        // Impedir alterações indevidas em usuários MASTER
        if (possuiPerfilMaster(usuario)
                && !usuarioAutenticadoEhMaster()) {

            throw new AccessDeniedException(
                    "Somente o MASTER pode atualizar outro MASTER."
            );
        }

        // Verificar se houve alteração nos dados cadastrais
        boolean houveAlteracao =
                !Objects.equals(usuario.getNome(), request.nome())
                        || !Objects.equals(
                        usuario.getMatricula(),
                        request.matricula()
                )
                        || !Objects.equals(
                        usuario.getEmail(),
                        request.email()
                );

        // Evitar atualizações desnecessárias
        if (!houveAlteracao) {
            return converterResponse(usuario);
        }

        // Atualizar informações cadastrais
        usuario.setNome(request.nome());
        usuario.setMatricula(request.matricula());
        usuario.setEmail(request.email());

        // Persistir as alterações
        Usuario usuarioAtualizado =
                usuarioRepository.save(usuario);

        // Registrar a atualização na auditoria
        auditoriaService.registrarOperacao(
                TipoEventoAuditoria.ATUALIZACAO_USUARIO,
                "USUARIO",
                usuarioAtualizado.getId(),
                "Dados cadastrais do usuário atualizados."
        );

        // Alterações cadastrais não invalidam sessões
        return converterResponse(usuarioAtualizado);
    }

    // 6. Ativar usuário
    @Transactional
    @PreAuthorize("hasRole('MASTER')")
    public UsuarioResponse ativar(UUID id) {

        // Buscar o usuário
        Usuario usuario = buscarEntidade(id);

        // Verificar se o usuário está desativado
        if (!Boolean.TRUE.equals(usuario.getAtivo())) {

            // Ativar o usuário
            usuario.setAtivo(true);

            // Invalidar sessões anteriores
            usuario.invalidarSessoes();

            // Persistir as alterações
            usuarioRepository.save(usuario);

            // Registrar a ativação na auditoria
            auditoriaService.registrarOperacao(
                    TipoEventoAuditoria.ATIVACAO_USUARIO,
                    "USUARIO",
                    usuario.getId(),
                    "Usuário ativado com sucesso."
            );
        }

        return converterResponse(usuario);
    }

    // 7. Desativar usuário
    @Transactional
    @PreAuthorize("hasRole('MASTER')")
    public UsuarioResponse desativar(UUID id) {

        // Buscar o usuário
        Usuario usuario = buscarEntidade(id);

        // Impedir a desativação de usuários MASTER
        if (possuiPerfilMaster(usuario)) {

            throw new RegraNegocioException(
                    "Não é permitido desativar um usuário MASTER."
            );
        }

        // Verificar se o usuário está ativo
        if (Boolean.TRUE.equals(usuario.getAtivo())) {

            // Desativar o usuário
            usuario.setAtivo(false);

            // Invalidar todas as sessões anteriores
            usuario.invalidarSessoes();

            // Persistir as alterações
            usuarioRepository.save(usuario);

            // Registrar a desativação na auditoria
            auditoriaService.registrarOperacao(
                    TipoEventoAuditoria.DESATIVACAO_USUARIO,
                    "USUARIO",
                    usuario.getId(),
                    "Usuário desativado com sucesso."
            );
        }

        return converterResponse(usuario);
    }

    // 8. Atribuir perfil ao usuário
    @Transactional
    @PreAuthorize("hasRole('MASTER')")
    public UsuarioResponse atribuirPerfil(
            UUID usuarioId,
            TipoPerfil tipoPerfil) {

        Perfil perfil =
                perfilService.buscarPorNomeParaAtualizacao(tipoPerfil);

        Usuario usuario = buscarEntidade(usuarioId);

        boolean possuiPerfil = usuario.getPerfis()
                .stream()
                .anyMatch(p -> p.getNome() == tipoPerfil);

        if (!possuiPerfil) {

            // Atribuir o novo perfil
            usuario.getPerfis().add(perfil);

            // Invalidar as sessões anteriores
            usuario.invalidarSessoes();

            // Persistir as alterações
            usuarioRepository.save(usuario);

            // Registrar a atribuição na auditoria
            auditoriaService.registrarOperacao(
                    TipoEventoAuditoria.ATRIBUICAO_PERFIL,
                    "USUARIO",
                    usuario.getId(),
                    "Perfil " + tipoPerfil.name()
                            + " atribuído ao usuário."
            );
        }

        return converterResponse(usuario);
    }

    // 9. Remover perfil do usuário
    @Transactional
    @PreAuthorize("hasRole('MASTER')")
    public UsuarioResponse removerPerfil(
            UUID usuarioId,
            TipoPerfil tipoPerfil) {

        perfilService.buscarPorNomeParaAtualizacao(tipoPerfil);

        Usuario usuario = buscarEntidade(usuarioId);

        // Verificar se o usuário possui o perfil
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

        // Impedir a remoção do perfil MASTER
        if (tipoPerfil == TipoPerfil.MASTER) {

            throw new RegraNegocioException(
                    "Não é permitido remover o perfil MASTER."
            );
        }

        // Garantir pelo menos um perfil
        if (usuario.getPerfis().size() <= 1) {

            throw new RegraNegocioException(
                    "O usuário deve possuir pelo menos um perfil."
            );
        }

        // Remover o perfil informado
        boolean removido = usuario.getPerfis().removeIf(
                perfil -> perfil.getNome() == tipoPerfil
        );

        if (removido) {

            // Invalidar tokens com autoridades antigas
            usuario.invalidarSessoes();

            // Persistir as alterações
            usuarioRepository.save(usuario);

            // Registrar a remoção na auditoria
            auditoriaService.registrarOperacao(
                    TipoEventoAuditoria.REMOCAO_PERFIL,
                    "USUARIO",
                    usuario.getId(),
                    "Perfil " + tipoPerfil.name()
                            + " removido do usuário."
            );
        }

        return converterResponse(usuario);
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
    private void validarAtribuicaoPerfis(
            Set<TipoPerfil> perfis) {

        // Impedir usuários sem perfil válido
        if (perfis == null
                || perfis.isEmpty()
                || perfis.stream().anyMatch(Objects::isNull)) {

            throw new RegraNegocioException(
                    "O usuário deve possuir pelo menos um perfil válido."
            );
        }

        // Impedir atribuição indevida de privilégios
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
        // 15. Registrar a alteração de senha na auditoria
        auditoriaService.registrarOperacao(
                TipoEventoAuditoria.ALTERACAO_SENHA,
                "USUARIO",
                usuario.getId(),
                "Senha alterada pelo próprio usuário."
        );
    }


}