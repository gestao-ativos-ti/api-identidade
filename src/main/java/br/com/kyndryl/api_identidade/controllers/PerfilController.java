
package br.com.kyndryl.api_identidade.controllers;

import br.com.kyndryl.api_identidade.dtos.PerfilResponse;
import br.com.kyndryl.api_identidade.enums.TipoPerfil;
import br.com.kyndryl.api_identidade.services.PerfilService;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;

import lombok.RequiredArgsConstructor;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/perfis")
@RequiredArgsConstructor
@SecurityRequirement(name = "bearerAuth")
@Tag(
        name = "Perfis",
        description = "Gerenciamento de perfis e permissões"
)
public class PerfilController {

    private final PerfilService perfilService;

    // 1. Listar todos os perfis
    @GetMapping
    @Operation(summary = "Listar todos os perfis")
    public ResponseEntity<List<PerfilResponse>> listarTodos() {

        return ResponseEntity.ok(
                perfilService.listarRespostas()
        );
    }

    // 2. Buscar perfil pelo ID
    @GetMapping("/{id}")
    @Operation(summary = "Buscar perfil pelo ID")
    public ResponseEntity<PerfilResponse> buscarPorId(
            @PathVariable UUID id
    ) {

        return ResponseEntity.ok(
                perfilService.buscarRespostaPorId(id)
        );
    }

    // 3. Buscar perfil pelo nome
    @GetMapping("/nome/{nome}")
    @Operation(summary = "Buscar perfil pelo nome")
    public ResponseEntity<PerfilResponse> buscarPorNome(
            @PathVariable TipoPerfil nome
    ) {

        return ResponseEntity.ok(
                perfilService.buscarRespostaPorNome(nome)
        );
    }

    // 4. Atribuir permissão ao perfil
    @PostMapping("/{perfilId}/permissoes/{permissaoId}")
    @Operation(summary = "Atribuir permissão ao perfil")
    public ResponseEntity<Void> atribuirPermissao(
            @PathVariable UUID perfilId,
            @PathVariable UUID permissaoId
    ) {

        perfilService.atribuirPermissao(
                perfilId,
                permissaoId
        );

        return ResponseEntity.noContent().build();
    }

    // 5. Remover permissão do perfil
    @DeleteMapping("/{perfilId}/permissoes/{permissaoId}")
    @Operation(summary = "Remover permissão do perfil")
    public ResponseEntity<Void> removerPermissao(
            @PathVariable UUID perfilId,
            @PathVariable UUID permissaoId
    ) {

        perfilService.removerPermissao(
                perfilId,
                permissaoId
        );

        return ResponseEntity.noContent().build();
    }
}
