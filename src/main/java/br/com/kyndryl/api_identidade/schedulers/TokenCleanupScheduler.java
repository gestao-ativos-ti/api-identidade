package br.com.kyndryl.api_identidade.schedulers;

import br.com.kyndryl.api_identidade.services.TokenRevogadoService;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;

import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.util.concurrent.TimeUnit;

@Slf4j
@Component
@RequiredArgsConstructor
public class TokenCleanupScheduler {

    private final TokenRevogadoService tokenRevogadoService;

    @Scheduled(
            fixedDelayString = "${app.jwt.cleanup-interval-seconds:3600}",
            initialDelayString = "${app.jwt.cleanup-initial-delay-seconds:10}",
            timeUnit = TimeUnit.SECONDS
    )
    public void executarLimpeza() {

        int quantidade =
                tokenRevogadoService.limparTokensExpirados();

        if (quantidade > 0) {

            log.info(
                    "Limpeza de tokens revogados concluída. "
                            + "Registros removidos: {}",
                    quantidade
            );
        }
    }
}