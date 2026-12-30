package br.com.kyndryl.api_identidade.entities;

import jakarta.persistence.*;

import lombok.Getter;
import lombok.NoArgsConstructor;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "controle_login")
@Getter
@NoArgsConstructor
public class ControleLogin {

    // Identificador do usuário
    @Id
    @Column(name = "usuario_id", nullable = false)
    private UUID usuarioId;

    // Quantidade de tentativas malsucedidas
    @Column(name = "tentativas_falhas", nullable = false)
    private int tentativasFalhas = 0;

    // Início da janela de observação
    @Column(name = "inicio_janela")
    private Instant inicioJanela;

    // Data da última tentativa malsucedida
    @Column(name = "ultima_falha")
    private Instant ultimaFalha;

    // Data limite do bloqueio temporário
    @Column(name = "bloqueado_ate")
    private Instant bloqueadoAte;

    // Controle de concorrência
    @Version
    @Column(name = "versao_registro", nullable = false)
    private Long versaoRegistro;

    // Construtor para inicializar o controle
    public ControleLogin(UUID usuarioId) {

        this.usuarioId = usuarioId;
    }

    // Verificar se a conta continua bloqueada
    public boolean estaBloqueado(Instant agora) {

        return bloqueadoAte != null
                && agora.isBefore(bloqueadoAte);
    }

    // Registrar uma tentativa malsucedida
    public void registrarFalha(
            Instant agora,
            java.time.Duration janelaObservacao,
            int maxTentativas,
            java.time.Duration duracaoBloqueio
    ) {

        // Não prolongar um bloqueio existente
        if (estaBloqueado(agora)) {
            return;
        }

        // Reiniciar o controle caso o bloqueio tenha expirado
        // ou a janela de observação tenha encerrado
        if (bloqueadoAte != null
                || inicioJanela == null
                || !agora.isBefore(
                inicioJanela.plus(janelaObservacao)
        )) {

            limparTentativas();

            inicioJanela = agora;
        }

        // Incrementar o contador de falhas
        tentativasFalhas++;

        ultimaFalha = agora;

        // Aplicar bloqueio ao atingir o limite
        if (tentativasFalhas >= maxTentativas) {

            bloqueadoAte = agora.plus(duracaoBloqueio);
        }
    }

    // Limpar o controle após autenticação bem-sucedida
    public void limparTentativas() {

        tentativasFalhas = 0;

        inicioJanela = null;

        ultimaFalha = null;

        bloqueadoAte = null;
    }
}