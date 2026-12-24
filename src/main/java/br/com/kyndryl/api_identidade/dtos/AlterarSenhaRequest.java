package br.com.kyndryl.api_identidade.dtos;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import jakarta.validation.constraints.Pattern;

public record AlterarSenhaRequest(

        @NotBlank(message = "Informe a senha atual.")
        @Size(max = 72)
        String senhaAtual,

        @NotBlank(message = "Informe a nova senha.")
        @Size(
                min = 8,
                max = 72,
                message = "A senha deve possuir entre 8 e 72 caracteres."
        )
        @Pattern(
                regexp = "^(?=.*[a-z])(?=.*[A-Z])(?=.*[0-9])(?=.*\\p{Punct}).+$",
                message = "A senha deve possuir pelo menos uma letra "
                        + "maiúscula, uma letra minúscula, um número "
                        + "e um caractere especial."
        )
        String novaSenha,

        @NotBlank(message = "Confirme a nova senha.")
        @Size(max = 72)
        String confirmarSenha

) {

    @Override
    public String toString() {

        return "AlterarSenhaRequest[credenciais protegidas]";
    }
}