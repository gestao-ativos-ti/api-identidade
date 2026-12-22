
package br.com.kyndryl.api_identidade.dtos;

import br.com.kyndryl.api_identidade.enums.TipoPerfil;
import jakarta.validation.constraints.*;

import java.util.Set;

public record UsuarioRequest(

        @NotBlank(message = "O nome é obrigatório")
        @Size(max = 150)
        String nome,

        @Size(max = 30)
        String matricula,

        @Email(message = "E-mail inválido")
        @Size(max = 150)
        String email,

        @NotBlank(message = "O login é obrigatório")
        @Size(max = 50)
        String login,

        @NotBlank(message = "A senha é obrigatória")
        @Size(min = 8)
        String senha,

        @NotEmpty(message = "Informe pelo menos um perfil")
        Set<@NotNull TipoPerfil> perfis

) {
    @Override
    public String toString() {
        return "UsuarioRequest[dados protegidos]";
    }
}
