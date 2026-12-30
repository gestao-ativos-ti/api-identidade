package br.com.kyndryl.api_identidade.dtos;

import org.springframework.data.domain.Page;

import java.util.List;

public record PaginaResponse<T>(

        List<T> conteudo,

        int paginaAtual,

        int tamanhoPagina,

        long totalElementos,

        int totalPaginas,

        boolean primeiraPagina,

        boolean ultimaPagina

) {

    // Converter uma página do Spring Data
    // em uma resposta paginada da aplicação

    public static <T> PaginaResponse<T> de(Page<T> pagina) {

        return new PaginaResponse<>(

                pagina.getContent(),

                pagina.getNumber(),

                pagina.getSize(),

                pagina.getTotalElements(),

                pagina.getTotalPages(),

                pagina.isFirst(),

                pagina.isLast()
        );
    }
}