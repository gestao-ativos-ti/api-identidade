
package br.com.kyndryl.api_identidade.controllers;

import br.com.kyndryl.api_identidade.dtos.PermissaoResponse;
import br.com.kyndryl.api_identidade.services.PermissaoService;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;

import lombok.RequiredArgsConstructor;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/permissoes")
@RequiredArgsConstructor
@SecurityRequirement(name = "bearerAuth")
@Tag(
        name = "Permissões",
        description = "Consulta das permissões do sistema"
)
public class PermissaoController {

    private final PermissaoService permissaoService;

    // 1. Listar todas as permissões
    @GetMapping
    @Operation(summary = "Listar todas as permissões")
    public ResponseEntity<List<PermissaoResponse>> listarTodas() {

        return ResponseEntity.ok(
                permissaoService.listarRespostas()
        );
    }

    // 2. Buscar permissão pelo ID
    @GetMapping("/{id}")
    @Operation(summary = "Buscar permissão pelo ID")
    public ResponseEntity<PermissaoResponse> buscarPorId(
            @PathVariable UUID id
    ) {

        return ResponseEntity.ok(
                permissaoService.buscarRespostaPorId(id)
        );
    }

    // 3. Buscar permissão pelo nome
    @GetMapping("/nome/{nome}")
    @Operation(summary = "Buscar permissão pelo nome")
    public ResponseEntity<PermissaoResponse> buscarPorNome(
            @PathVariable String nome
    ) {

        return ResponseEntity.ok(
                permissaoService.buscarRespostaPorNome(nome)
        );
    }
}
