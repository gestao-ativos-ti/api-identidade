package br.com.kyndryl.api_identidade.controllers;

import br.com.kyndryl.api_identidade.dtos.LoginRequest;
import br.com.kyndryl.api_identidade.dtos.LoginResponse;

import br.com.kyndryl.api_identidade.services.AuthService;
import br.com.kyndryl.api_identidade.services.TokenRevogadoService;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;

import jakarta.validation.Valid;

import lombok.RequiredArgsConstructor;

import org.springframework.http.ResponseEntity;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import br.com.kyndryl.api_identidade.dtos.AlterarSenhaRequest;
import br.com.kyndryl.api_identidade.services.UsuarioService;

import org.springframework.web.bind.annotation.PatchMapping;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
@Tag(
        name = "Autenticação",
        description = "Operações de autenticação e encerramento de sessões"
)
public class AuthController {

    private final AuthService authService;
    private final TokenRevogadoService tokenRevogadoService;
    private final UsuarioService usuarioService;

    // 1. Autenticar usuário
    @PostMapping("/login")
    @Operation(
            summary = "Autenticar usuário",
            description = "Valida as credenciais e gera um token JWT"
    )
    public ResponseEntity<LoginResponse> login(
            @RequestBody @Valid LoginRequest request
    ) {

        LoginResponse response = authService.autenticar(request);

        return ResponseEntity.ok(response);
    }

    // 2. Revogar token e encerrar sessão
    @PostMapping("/logout")
    @Operation(
            summary = "Encerrar sessão",
            description = "Revoga o token JWT utilizado na requisição"
    )
    public ResponseEntity<Void> logout(
            @AuthenticationPrincipal Jwt jwt
    ) {

        tokenRevogadoService.revogar(jwt);

        return ResponseEntity.noContent().build();
    }

    @PatchMapping("/alterar-senha")
    @Operation(
            summary = "Alterar senha",
            description = "Altera a senha do usuário autenticado "
                    + "e invalida suas sessões anteriores"
    )
    public ResponseEntity<Void> alterarSenha(
            @RequestBody @Valid AlterarSenhaRequest request) {

        usuarioService.alterarMinhaSenha(request);

        return ResponseEntity.noContent().build();
    }
}