package br.com.kyndryl.api_identidade.configurations;

import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;

import lombok.Getter;
import lombok.Setter;

import org.springframework.boot.context.properties.ConfigurationProperties;

import org.springframework.stereotype.Component;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;

@Getter
@Setter
@Component
@Validated
@ConfigurationProperties(prefix = "app.login")
public class LoginSecurityProperties {

    // Quantidade máxima de tentativas incorretas
    @Min(1)
    private int maxTentativas;

    // Período de observação das tentativas
    @NotNull
    private Duration janelaObservacao;

    // Tempo de bloqueio da conta
    @NotNull
    private Duration duracaoBloqueio;

    // Validar se as durações são positivas
    @jakarta.validation.constraints.AssertTrue(
            message = "Os períodos de controle de login devem ser positivos."
    )
    public boolean isDuracoesValidas() {

        return janelaObservacao != null
                && janelaObservacao.isPositive()
                && duracaoBloqueio != null
                && duracaoBloqueio.isPositive();
    }
}