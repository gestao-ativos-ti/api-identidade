package br.com.kyndryl.api_identidade.dtos;

import br.com.kyndryl.api_identidade.enums.TipoPerfil;

import java.util.Set;
import java.util.UUID;

public record PerfilResponse(
        UUID id,

        TipoPerfil nome,

        String descricao,

        Set<String> permissoes

) {
}
