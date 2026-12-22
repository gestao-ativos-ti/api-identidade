package br.com.kyndryl.api_identidade.dtos;

import jakarta.validation.constraints.NotBlank;

public record LoginRequest(

        @NotBlank(message = "O login é obrigatório")
        String login,

        @NotBlank(message = "A senha é obrigatória")
        String senha
) {
    @Override
    public String toString() {
        return "LoginRequest[credenciais protegidas]";
    }
}
