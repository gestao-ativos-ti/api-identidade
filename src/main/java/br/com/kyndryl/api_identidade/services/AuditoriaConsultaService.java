package br.com.kyndryl.api_identidade.services;

import br.com.kyndryl.api_identidade.dtos.AuditoriaResponse;
import br.com.kyndryl.api_identidade.dtos.PaginaResponse;

import br.com.kyndryl.api_identidade.entities.EventoAuditoria;

import br.com.kyndryl.api_identidade.enums.TipoEventoAuditoria;
import br.com.kyndryl.api_identidade.enums.ResultadoAuditoria;

import br.com.kyndryl.api_identidade.exceptions.RegraNegocioException;

import br.com.kyndryl.api_identidade.repositories.EventoAuditoriaRepository;

import jakarta.persistence.criteria.Predicate;

import lombok.RequiredArgsConstructor;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;

import org.springframework.security.access.prepost.PreAuthorize;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class AuditoriaConsultaService {

    private final EventoAuditoriaRepository eventoAuditoriaRepository;
    private final AuditoriaService auditoriaService;

    // 1. Consultar eventos de auditoria

    @Transactional
    @PreAuthorize("hasAuthority('CONSULTAR_AUDITORIA')")
    public PaginaResponse<AuditoriaResponse> consultar(

            TipoEventoAuditoria tipoEvento,
            ResultadoAuditoria resultado,
            UUID usuarioId,
            String login,
            UUID recursoId,
            Instant inicio,
            Instant fim,
            int page,
            int size
    ) {

        // Validar os parâmetros recebidos
        validarParametros(inicio, fim, page, size);

        // Configurar paginação e ordenação
        Pageable pageable = PageRequest.of(
                page,
                size,
                Sort.by(
                        Sort.Order.desc("dataEvento"),
                        Sort.Order.desc("id")
                )
        );

        // Construir os filtros dinamicamente
        Specification<EventoAuditoria> filtros =
                criarFiltros(
                        tipoEvento,
                        resultado,
                        usuarioId,
                        login,
                        recursoId,
                        inicio,
                        fim
                );

        // Consultar o banco de dados
        Page<EventoAuditoria> eventos =
                eventoAuditoriaRepository.findAll(
                        filtros,
                        pageable
                );

        // Converter as entidades para DTOs
        Page<AuditoriaResponse> respostas =
                eventos.map(this::converterResponse);

        // Registrar quem consultou a auditoria
        auditoriaService.registrarOperacao(
                TipoEventoAuditoria.CONSULTA_AUDITORIA,
                "AUDITORIA",
                null,
                "Consulta ao histórico de auditoria."
        );

        // Retornar os resultados paginados
        return PaginaResponse.de(respostas);
    }

    // 2. Validar parâmetros de consulta

    private void validarParametros(
            Instant inicio,
            Instant fim,
            int page,
            int size
    ) {

        if (page < 0) {

            throw new RegraNegocioException(
                    "O número da página não pode ser negativo."
            );
        }

        if (size < 1 || size > 100) {

            throw new RegraNegocioException(
                    "O tamanho da página deve estar entre 1 e 100."
            );
        }

        if ((long) page * size > Integer.MAX_VALUE) {

            throw new RegraNegocioException(
                    "O número da página excede o limite permitido."
            );
        }

        if (inicio != null
                && fim != null
                && inicio.isAfter(fim)) {

            throw new RegraNegocioException(
                    "A data inicial não pode ser posterior à data final."
            );
        }
    }

    // 3. Construir filtros dinâmicos

    private Specification<EventoAuditoria> criarFiltros(

            TipoEventoAuditoria tipoEvento,
            ResultadoAuditoria resultado,
            UUID usuarioId,
            String login,
            UUID recursoId,
            Instant inicio,
            Instant fim
    ) {

        return (root, query, criteriaBuilder) -> {

            List<Predicate> predicados = new ArrayList<>();

            // Filtrar por tipo de evento
            if (tipoEvento != null) {

                predicados.add(
                        criteriaBuilder.equal(
                                root.get("tipoEvento"),
                                tipoEvento
                        )
                );
            }

            // Filtrar por resultado
            if (resultado != null) {

                predicados.add(
                        criteriaBuilder.equal(
                                root.get("resultado"),
                                resultado
                        )
                );
            }

            // Filtrar pelo responsável autenticado
            if (usuarioId != null) {

                predicados.add(
                        criteriaBuilder.equal(
                                root.get("usuarioId"),
                                usuarioId
                        )
                );
            }

            // Filtrar pelo login autenticado ou informado
            if (login != null && !login.isBlank()) {

                String loginNormalizado =
                        login.strip().toLowerCase(Locale.ROOT);

                predicados.add(
                        criteriaBuilder.or(

                                criteriaBuilder.equal(
                                        criteriaBuilder.lower(
                                                root.<String>get("usuarioLogin")
                                        ),
                                        loginNormalizado
                                ),

                                criteriaBuilder.equal(
                                        criteriaBuilder.lower(
                                                root.<String>get("loginInformado")
                                        ),
                                        loginNormalizado
                                )
                        )
                );
            }

            // Filtrar pelo recurso afetado
            if (recursoId != null) {

                predicados.add(
                        criteriaBuilder.equal(
                                root.get("recursoId"),
                                recursoId
                        )
                );
            }

            // Filtrar pela data inicial
            if (inicio != null) {

                predicados.add(
                        criteriaBuilder.greaterThanOrEqualTo(
                                root.<Instant>get("dataEvento"),
                                inicio
                        )
                );
            }

            // Filtrar pela data final
            if (fim != null) {

                predicados.add(
                        criteriaBuilder.lessThanOrEqualTo(
                                root.<Instant>get("dataEvento"),
                                fim
                        )
                );
            }

            // Combinar os filtros utilizando AND
            return criteriaBuilder.and(
                    predicados.toArray(new Predicate[0])
            );
        };
    }

    // 4. Converter Entity para DTO

    private AuditoriaResponse converterResponse(
            EventoAuditoria evento
    ) {

        return new AuditoriaResponse(

                evento.getId(),
                evento.getTipoEvento(),
                evento.getResultado(),
                evento.getUsuarioId(),
                evento.getUsuarioLogin(),
                evento.getLoginInformado(),
                evento.getTipoRecurso(),
                evento.getRecursoId(),
                evento.getDescricao(),
                evento.getDataEvento()
        );
    }
}