
package br.com.kyndryl.api_identidade.controllers;

import br.com.kyndryl.api_identidade.dtos.UsuarioRequest;
import br.com.kyndryl.api_identidade.dtos.UsuarioResponse;
import br.com.kyndryl.api_identidade.services.UsuarioService;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;

import jakarta.validation.Valid;

import lombok.RequiredArgsConstructor;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/usuarios")
@RequiredArgsConstructor
@SecurityRequirement(name = "bearerAuth")
@Tag(
        name = "Usuários",
        description = "Operações de gerenciamento de usuários"
)
public class UsuarioController {

    private final UsuarioService usuarioService;

    // 1. Cadastrar usuário
    @PostMapping
    @Operation(summary = "Cadastrar um novo usuário")
    public ResponseEntity<UsuarioResponse> cadastrar(
            @RequestBody @Valid UsuarioRequest request
    ) {

        UsuarioResponse response = usuarioService.cadastrar(request);

        return ResponseEntity
                .status(HttpStatus.CREATED)
                .body(response);
    }

    // 2. Listar todos os usuários
    @GetMapping
    @Operation(summary = "Listar todos os usuários")
    public ResponseEntity<List<UsuarioResponse>> listarTodos() {

        return ResponseEntity.ok(
                usuarioService.listarTodos()
        );
    }

    // 3. Buscar usuário pelo ID
    @GetMapping("/{id}")
    @Operation(summary = "Buscar usuário pelo ID")
    public ResponseEntity<UsuarioResponse> buscarPorId(
            @PathVariable UUID id
    ) {

        return ResponseEntity.ok(
                usuarioService.buscarPorId(id)
        );
    }

    // 4. Buscar usuário pelo login
    @GetMapping("/login/{login}")
    @Operation(summary = "Buscar usuário pelo login")
    public ResponseEntity<UsuarioResponse> buscarPorLogin(
            @PathVariable String login
    ) {

        return ResponseEntity.ok(
                usuarioService.buscarPorLogin(login)
        );
    }
}
