package br.com.kyndryl.api_identidade.entities;

import br.com.kyndryl.api_identidade.enums.TipoEventoAuditoria;
import br.com.kyndryl.api_identidade.enums.ResultadoAuditoria;

import jakarta.persistence.*;

import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(
        name = "eventos_auditoria",
        indexes = {

                @Index(
                        name = "idx_auditoria_data",
                        columnList = "data_evento"
                ),

                @Index(
                        name = "idx_auditoria_usuario",
                        columnList = "usuario_id"
                ),

                @Index(
                        name = "idx_auditoria_tipo",
                        columnList = "tipo_evento"
                )
        }
)
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class EventoAuditoria {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Enumerated(EnumType.STRING)
    @Column(
            name = "tipo_evento",
            nullable = false,
            length = 50,
            updatable = false
    )
    private TipoEventoAuditoria tipoEvento;

    @Enumerated(EnumType.STRING)
    @Column(
            nullable = false,
            length = 20,
            updatable = false
    )
    private ResultadoAuditoria resultado;

    @Column(
            name = "usuario_id",
            updatable = false
    )
    private UUID usuarioId;

    @Column(
            name = "usuario_login",
            length = 50,
            updatable = false
    )
    private String usuarioLogin;

    @Column(
            name = "login_informado",
            length = 150,
            updatable = false
    )
    private String loginInformado;

    @Column(
            name = "tipo_recurso",
            length = 50,
            updatable = false
    )
    private String tipoRecurso;

    @Column(
            name = "recurso_id",
            updatable = false
    )
    private UUID recursoId;

    @Column(
            nullable = false,
            length = 500,
            updatable = false
    )
    private String descricao;

    @Column(
            name = "data_evento",
            nullable = false,
            updatable = false
    )
    private Instant dataEvento;

    // Construtor utilizado para registrar um novo evento

    public EventoAuditoria(
            TipoEventoAuditoria tipoEvento,
            ResultadoAuditoria resultado,
            UUID usuarioId,
            String usuarioLogin,
            String loginInformado,
            String tipoRecurso,
            UUID recursoId,
            String descricao
    ) {

        this.tipoEvento = tipoEvento;
        this.resultado = resultado;
        this.usuarioId = usuarioId;
        this.usuarioLogin = usuarioLogin;
        this.loginInformado = loginInformado;
        this.tipoRecurso = tipoRecurso;
        this.recursoId = recursoId;
        this.descricao = descricao;
        this.dataEvento = Instant.now();
    }
}