package br.com.kyndryl.api_identidade.dtos;

import br.com.kyndryl.api_identidade.enums.TipoPerfil;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

public record UsuarioResponse(

        UUID id,
        String nome,
        String matricula,
        String email,
        String login,
        Boolean ativo,
        Instant dataCriacao,
        Set<TipoPerfil> perfis

) {

}
