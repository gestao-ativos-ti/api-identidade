package br.com.kyndryl.api_identidade.security;

import br.com.kyndryl.api_identidade.exceptions.ApiError;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import lombok.RequiredArgsConstructor;

import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;

import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Map;

@Component
@RequiredArgsConstructor
public class SecurityErrorWriter {

    private final JsonMapper jsonMapper;

    // Construir e retornar uma resposta de erro padronizada
    public void escrever(
            HttpServletRequest request,
            HttpServletResponse response,
            HttpStatus status,
            String mensagem
    ) throws IOException {

        // Verificar se a resposta já foi confirmada
        if (response.isCommitted()) {
            return;
        }

        // Definir o código de status HTTP
        response.setStatus(status.value());

        // Definir o formato da resposta
        response.setContentType(
                MediaType.APPLICATION_JSON_VALUE
        );

        response.setCharacterEncoding(
                StandardCharsets.UTF_8.name()
        );

        // Construir o objeto de erro padronizado
        ApiError erro = new ApiError(
                Instant.now(),
                status.value(),
                status.getReasonPhrase(),
                mensagem,
                request.getRequestURI(),
                Map.of()
        );

        // Converter o objeto ApiError em JSON
        jsonMapper.writeValue(
                response.getOutputStream(),
                erro
        );
    }
}