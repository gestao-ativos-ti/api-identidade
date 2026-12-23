
package br.com.kyndryl.api_identidade.dtos;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record UsuarioUpdateRequest(

        @NotBlank
        @Size(max = 150)
        String nome,

        @Size(max = 30)
        String matricula,

        @Email
        @Size(max = 150)
        String email

) {
}
