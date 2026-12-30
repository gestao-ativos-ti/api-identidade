package br.com.kyndryl.api_identidade.dtos;

import br.com.kyndryl.api_identidade.enums.TipoEventoAuditoria;
import br.com.kyndryl.api_identidade.enums.ResultadoAuditoria;

import java.time.Instant;
import java.util.UUID;

public record AuditoriaResponse(

        UUID id,

        TipoEventoAuditoria tipoEvento,

        ResultadoAuditoria resultado,

        UUID usuarioId,

        String usuarioLogin,

        String loginInformado,

        String tipoRecurso,

        UUID recursoId,

        String descricao,

        Instant dataEvento

) {
}