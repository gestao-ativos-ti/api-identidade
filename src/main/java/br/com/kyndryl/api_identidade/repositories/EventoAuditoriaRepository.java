package br.com.kyndryl.api_identidade.repositories;

import br.com.kyndryl.api_identidade.entities.EventoAuditoria;
import br.com.kyndryl.api_identidade.enums.TipoEventoAuditoria;
import br.com.kyndryl.api_identidade.enums.ResultadoAuditoria;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.repository.Repository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;

import java.time.Instant;
import java.util.UUID;

public interface EventoAuditoriaRepository
        extends Repository<EventoAuditoria, UUID>,
        JpaSpecificationExecutor<EventoAuditoria> {

    // Registrar um evento de auditoria
    <S extends EventoAuditoria> S save(S evento);

    // Consultar eventos com paginação
    Page<EventoAuditoria> findAll(Pageable pageable);

    // Consultar eventos por usuário
    Page<EventoAuditoria> findByUsuarioId(
            UUID usuarioId,
            Pageable pageable
    );

    // Consultar eventos por tipo
    Page<EventoAuditoria> findByTipoEvento(
            TipoEventoAuditoria tipoEvento,
            Pageable pageable
    );

    // Consultar eventos por resultado
    Page<EventoAuditoria> findByResultado(
            ResultadoAuditoria resultado,
            Pageable pageable
    );

    // Consultar eventos por período
    Page<EventoAuditoria> findByDataEventoBetween(
            Instant inicio,
            Instant fim,
            Pageable pageable
    );
}