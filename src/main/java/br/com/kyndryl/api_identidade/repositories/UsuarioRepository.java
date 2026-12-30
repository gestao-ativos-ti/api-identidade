package br.com.kyndryl.api_identidade.repositories;

import br.com.kyndryl.api_identidade.entities.Usuario;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.Lock;


import java.util.List;

import java.util.Optional;
import java.util.UUID;

public interface UsuarioRepository extends JpaRepository<Usuario, UUID> {

    Optional<Usuario> findByLogin(String login);

    boolean existsByLogin(String login);

    @Query("""
       SELECT DISTINCT u
       FROM Usuario u
       JOIN u.perfis p
       WHERE p.id = :perfilId
       """)
    List<Usuario> buscarUsuariosPorPerfil(
            @Param("perfilId") UUID perfilId
    );

    // Buscar somente o UUID do usuário pelo login
    @Query("""
        SELECT u.id
        FROM Usuario u
        WHERE u.login = :login
        """)
    Optional<UUID> buscarIdPorLogin(
            @Param("login") String login
    );

    // Buscar usuário com bloqueio para controle de login
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
        SELECT u
        FROM Usuario u
        WHERE u.id = :id
        """)
    Optional<Usuario> buscarPorIdParaControleLogin(
            @Param("id") UUID id
    );

}
