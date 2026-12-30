package br.com.kyndryl.api_identidade.repositories;

import br.com.kyndryl.api_identidade.entities.ControleLogin;

import jakarta.persistence.LockModeType;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;

import org.springframework.data.repository.query.Param;

import java.util.Optional;
import java.util.UUID;

public interface ControleLoginRepository
        extends JpaRepository<ControleLogin, UUID> {

    // Buscar o controle de login com bloqueio pessimista
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
            SELECT c
            FROM ControleLogin c
            WHERE c.usuarioId = :usuarioId
            """)
    Optional<ControleLogin> buscarParaAtualizacao(
            @Param("usuarioId") UUID usuarioId
    );
}