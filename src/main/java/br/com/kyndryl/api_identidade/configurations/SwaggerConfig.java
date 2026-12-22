
package br.com.kyndryl.api_identidade.configurations;

import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Contact;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.security.SecurityScheme;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class SwaggerConfig {

    @Bean
    public OpenAPI customOpenAPI() {

        return new OpenAPI()
                .info(new Info()
                        .title("API de Identidade - Gestão de Ativos de TI")
                        .version("v1")
                        .description("""
                            API REST desenvolvida com Java, Spring Boot,
                            Spring Security e PostgreSQL.

                            Microsserviço responsável pelo gerenciamento
                            de usuários, autenticação JWT, autorização,
                            perfis e permissões de acesso ao sistema
                            de gestão de estoque e patrimônio de TI.
                            """)
                        .contact(new Contact()
                                .name("Edson Junior - Desenvolvedor")
                        )
                )
                .components(new Components()
                        .addSecuritySchemes("bearerAuth",
                                new SecurityScheme()
                                        .type(SecurityScheme.Type.HTTP)
                                        .scheme("bearer")
                                        .bearerFormat("JWT")
                        )
                );
    }
}
