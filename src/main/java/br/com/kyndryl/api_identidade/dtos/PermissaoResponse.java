package br.com.kyndryl.api_identidade.dtos;

import java.util.UUID;

public record PermissaoResponse(

        UUID id,
        String nome,
        String descricao
) {
}
