package br.com.kyndryl.api_identidade.repositories;

import br.com.kyndryl.api_identidade.entities.Perfil;
import br.com.kyndryl.api_identidade.enums.TipoPerfil;

import jakarta.persistence.LockModeType;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;
import java.util.UUID;

public interface PerfilRepository
        extends JpaRepository<Perfil, UUID> {

    // Buscar perfil normalmente
    Optional<Perfil> findByNome(TipoPerfil nome);

    // Buscar perfil pelo ID com bloqueio pessimista
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
           SELECT p
           FROM Perfil p
           WHERE p.id = :id
           """)
    Optional<Perfil> buscarPorIdParaAtualizacao(
            @Param("id") UUID id
    );

    // Buscar perfil pelo nome com bloqueio pessimista
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
           SELECT p
           FROM Perfil p
           WHERE p.nome = :nome
           """)
    Optional<Perfil> buscarPorNomeParaAtualizacao(
            @Param("nome") TipoPerfil nome
    );
}