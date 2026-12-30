package br.com.kyndryl.api_identidade.controllers;

import br.com.kyndryl.api_identidade.dtos.AuditoriaResponse;
import br.com.kyndryl.api_identidade.dtos.PaginaResponse;

import br.com.kyndryl.api_identidade.enums.TipoEventoAuditoria;
import br.com.kyndryl.api_identidade.enums.ResultadoAuditoria;

import br.com.kyndryl.api_identidade.services.AuditoriaConsultaService;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;

import lombok.RequiredArgsConstructor;

import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.ResponseEntity;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.UUID;

@RestController
@RequestMapping("/api/auditoria")
@RequiredArgsConstructor

@Tag(
        name = "Auditoria",
        description = "Consulta do histórico de eventos de segurança"
)
public class AuditoriaController {

    private final AuditoriaConsultaService auditoriaConsultaService;

    // Consultar eventos de auditoria

    @GetMapping
    @Operation(
            summary = "Consultar eventos de auditoria",
            description = """
                    Permite consultar o histórico de segurança
                    utilizando filtros dinâmicos, paginação
                    e ordenação por data.
                    Requer a permissão CONSULTAR_AUDITORIA.
                    """
    )
    public ResponseEntity<PaginaResponse<AuditoriaResponse>> consultar(

            @RequestParam(required = false)
            TipoEventoAuditoria tipoEvento,

            @RequestParam(required = false)
            ResultadoAuditoria resultado,

            @RequestParam(required = false)
            UUID usuarioId,

            @RequestParam(required = false)
            String login,

            @RequestParam(required = false)
            UUID recursoId,

            @RequestParam(required = false)
            @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME)
            Instant inicio,

            @RequestParam(required = false)
            @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME)
            Instant fim,

            @RequestParam(defaultValue = "0")
            int page,

            @RequestParam(defaultValue = "20")
            int size

    ) {

        PaginaResponse<AuditoriaResponse> resposta =
                auditoriaConsultaService.consultar(
                        tipoEvento,
                        resultado,
                        usuarioId,
                        login,
                        recursoId,
                        inicio,
                        fim,
                        page,
                        size
                );

        return ResponseEntity.ok(resposta);
    }
}