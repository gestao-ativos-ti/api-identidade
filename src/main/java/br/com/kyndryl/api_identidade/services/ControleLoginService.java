package br.com.kyndryl.api_identidade.services;

import br.com.kyndryl.api_identidade.configurations.LoginSecurityProperties;

import br.com.kyndryl.api_identidade.entities.ControleLogin;
import br.com.kyndryl.api_identidade.entities.Usuario;

import br.com.kyndryl.api_identidade.enums.ResultadoControleLogin;

import br.com.kyndryl.api_identidade.repositories.ControleLoginRepository;
import br.com.kyndryl.api_identidade.repositories.UsuarioRepository;

import lombok.RequiredArgsConstructor;

import org.springframework.stereotype.Service;

import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class ControleLoginService {

    private final ControleLoginRepository controleLoginRepository;

    private final UsuarioRepository usuarioRepository;

    private final LoginSecurityProperties loginSecurityProperties;

    // 1. Verificar se a conta está bloqueada

    public boolean estaBloqueado(String login) {

        Optional<UUID> usuarioId =
                usuarioRepository.buscarIdPorLogin(login);

        if (usuarioId.isEmpty()) {
            return false;
        }

        return controleLoginRepository
                .findById(usuarioId.get())
                .map(controle ->
                        controle.estaBloqueado(Instant.now())
                )
                .orElse(false);
    }

    // 2. Registrar uma tentativa de login incorreta

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public ResultadoControleLogin registrarFalha(String login) {

        // Buscar o identificador do usuário
        Optional<UUID> usuarioId =
                usuarioRepository.buscarIdPorLogin(login);

        // Não criar controles para usuários inexistentes
        if (usuarioId.isEmpty()) {

            return ResultadoControleLogin.USUARIO_NAO_ENCONTRADO;
        }

        // Bloquear o usuário para coordenar tentativas simultâneas
        Optional<Usuario> usuario =
                usuarioRepository.buscarPorIdParaControleLogin(
                        usuarioId.get()
                );

        if (usuario.isEmpty()) {

            return ResultadoControleLogin.USUARIO_NAO_ENCONTRADO;
        }

        // Recuperar ou criar o controle de login
        ControleLogin controle = controleLoginRepository
                .buscarParaAtualizacao(usuarioId.get())
                .orElseGet(() ->
                        new ControleLogin(usuarioId.get())
                );

        Instant agora = Instant.now();

        // Impedir que novas tentativas prolonguem o bloqueio
        if (controle.estaBloqueado(agora)) {

            return ResultadoControleLogin.CONTA_BLOQUEADA;
        }

        // Registrar a tentativa malsucedida
        controle.registrarFalha(

                agora,

                loginSecurityProperties.getJanelaObservacao(),

                loginSecurityProperties.getMaxTentativas(),

                loginSecurityProperties.getDuracaoBloqueio()
        );

        // Persistir o controle atualizado
        controleLoginRepository.save(controle);

        // Verificar se o limite foi atingido
        if (controle.estaBloqueado(agora)) {

            return ResultadoControleLogin.BLOQUEIO_APLICADO;
        }

        return ResultadoControleLogin.FALHA_REGISTRADA;
    }

    // 3. Confirmar login e limpar tentativas anteriores

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public boolean confirmarLogin(
            UUID usuarioId,
            Long versaoSessao
    ) {

        // Recuperar o usuário com bloqueio pessimista
        Optional<Usuario> resultado =
                usuarioRepository.buscarPorIdParaControleLogin(
                        usuarioId
                );

        if (resultado.isEmpty()) {
            return false;
        }

        Usuario usuario = resultado.get();

        // Confirmar que o usuário continua ativo
        if (!Boolean.TRUE.equals(usuario.getAtivo())) {
            return false;
        }

        // Verificar se a sessão continua atualizada
        if (!Objects.equals(
                usuario.getVersaoSessao(),
                versaoSessao
        )) {

            return false;
        }

        Optional<ControleLogin> resultadoControle =
                controleLoginRepository
                        .buscarParaAtualizacao(usuarioId);

        // Usuário sem histórico de falhas
        if (resultadoControle.isEmpty()) {
            return true;
        }

        ControleLogin controle = resultadoControle.get();

        // Verificar novamente o bloqueio antes de autorizar o login
        if (controle.estaBloqueado(Instant.now())) {
            return false;
        }

        // Limpar tentativas anteriores
        controle.limparTentativas();

        controleLoginRepository.save(controle);

        return true;
    }
}